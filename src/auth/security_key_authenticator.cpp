#include "auth/security_key_authenticator.h"

#include "auth/fido_device.h"
#include "auth/pam_helper_protocol.h"
#include "core/deferred_call.h"
#include "core/inotify/inotify.h"
#include "core/log.h"
#include "i18n/i18n.h"

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <poll.h>
#include <string_view>
#include <sys/eventfd.h>
#include <unistd.h>
#include <utility>

namespace {
  constexpr Logger kLog("security-key");

  // A new hidraw node gets its uaccess ACL a moment after it appears.
  constexpr auto kHotplugSettleDelay = std::chrono::milliseconds(500);

  void clearPin(std::string& pin) {
    volatile char* ptr = pin.empty() ? nullptr : pin.data();
    for (std::size_t i = 0; i < pin.size(); ++i) {
      ptr[i] = '\0';
    }
    pin.clear();
  }

  [[nodiscard]] int pollRetrying(pollfd* fds, nfds_t count, int timeoutMs) {
    int rc = -1;
    do {
      rc = ::poll(fds, count, timeoutMs);
    } while (rc < 0 && errno == EINTR);
    return rc;
  }

  // Blocks until a hidraw node comes, goes or changes permissions; false if cancelled.
  [[nodiscard]] bool waitForHidraw(int cancelFd, Inotify& devWatch) {
    while (true) {
      pollfd fds[2] = {
          {.fd = cancelFd, .events = POLLIN, .revents = 0},
          {.fd = devWatch.fd(), .events = POLLIN, .revents = 0},
      };
      if (pollRetrying(fds, 2, -1) < 0 || fds[0].revents != 0) {
        return false;
      }
      bool hidraw = false;
      devWatch.drain([&hidraw](const inotify_event* event) {
        if ((event->mask & IN_Q_OVERFLOW) != 0
            || (event->len > 0 && std::string_view(event->name).starts_with("hidraw"))) {
          hidraw = true;
        }
      });
      if (!hidraw) {
        continue;
      }
      pollfd cancel{.fd = cancelFd, .events = POLLIN, .revents = 0};
      if (pollRetrying(&cancel, 1, static_cast<int>(kHotplugSettleDelay.count())) != 0) {
        return false;
      }
      return true;
    }
  }
} // namespace

SecurityKeyAuthenticator::~SecurityKeyAuthenticator() { stop(); }

void SecurityKeyAuthenticator::setEventCallback(EventCallback callback) { m_onEvent = std::move(callback); }

void SecurityKeyAuthenticator::start() { startWorker(First::Probe, {}); }

void SecurityKeyAuthenticator::watch() { startWorker(First::Watch, {}); }

void SecurityKeyAuthenticator::answer(std::string pin) { startWorker(First::Answer, std::move(pin)); }

void SecurityKeyAuthenticator::startWorker(First first, std::string pin) {
  stop();
  if (!PamAuthenticator::securityKeyServiceAvailable()) {
    clearPin(pin);
    return;
  }
  m_cancelFd = ::eventfd(0, EFD_CLOEXEC);
  if (m_cancelFd < 0) {
    kLog.warn("eventfd failed; security key unlock disabled");
    clearPin(pin);
    return;
  }
  m_token = std::make_shared<int>(0);
  // Pre-translated on the main thread: PAM runs on the worker.
  PamAuthenticator::Messages messages{
      .startFailed = i18n::tr("auth.pam.start-failed"),
      .userUnavailable = i18n::tr("auth.pam.user-unavailable"),
      .authenticationFailed = i18n::tr("auth.pam.authentication-failed"),
  };
  m_worker = std::thread([this, cancelFd = m_cancelFd, messages = std::move(messages),
                          token = std::weak_ptr<void>(m_token), first, pin = std::move(pin)]() mutable {
    run(cancelFd, messages, token, first, pin);
    clearPin(pin);
  });
}

void SecurityKeyAuthenticator::stop() {
  m_token.reset();
  if (m_worker.joinable()) {
    const std::uint64_t one = 1;
    if (::write(m_cancelFd, &one, sizeof(one)) < 0) {
      kLog.warn("failed to signal security key worker eventfd: errno={}", errno);
    }
    m_worker.join();
  }
  if (m_cancelFd >= 0) {
    ::close(m_cancelFd);
    m_cancelFd = -1;
  }
}

void SecurityKeyAuthenticator::post(const std::weak_ptr<void>& token, Event event) {
  DeferredCall::callLater([this, token, event]() {
    if (!token.expired() && m_onEvent) {
      m_onEvent(event);
    }
  });
}

void SecurityKeyAuthenticator::run(
    int cancelFd, const PamAuthenticator::Messages& messages, const std::weak_ptr<void>& token, First first,
    std::string& pin
) {
  // Watched before anything else, so a key that comes or goes meanwhile is not missed.
  Inotify devWatch;
  const bool hotplug = devWatch.watch("/dev", IN_CREATE | IN_DELETE | IN_ATTRIB).has_value();
  if (!hotplug) {
    kLog.warn("cannot watch /dev; security keys plugged in later are ignored");
  }

  const auto probe = [&]() {
    if (!fido_device::connected()) {
      post(token, Event::KeyGone);
      return true;
    }
    std::string none;
    return attempt(cancelFd, messages, token, PamAuthenticator::Mode::SecurityKeyProbe, none);
  };

  if (first == First::Answer && !attempt(cancelFd, messages, token, PamAuthenticator::Mode::SecurityKeyAnswer, pin)) {
    return;
  }
  if (first == First::Probe && !probe()) {
    return;
  }
  while (hotplug && waitForHidraw(cancelFd, devWatch)) {
    devWatch.drain();
    if (!probe()) {
      return;
    }
  }
}

bool SecurityKeyAuthenticator::attempt(
    int cancelFd, const PamAuthenticator::Messages& messages, const std::weak_ptr<void>& token,
    PamAuthenticator::Mode mode, std::string& pin
) {
  const bool answering = mode == PamAuthenticator::Mode::SecurityKeyAnswer;
  PamAuthenticator::Helper helper;
  const bool spawned = PamAuthenticator::spawnHelper(helper, pin, mode);
  // The helper has it now (or never will): one attempt per PIN.
  clearPin(pin);
  if (!spawned) {
    kLog.warn("could not start the PAM helper");
    post(token, answering ? Event::AnswerFailed : Event::KeyGone);
    return true;
  }

  bool touch = false;
  bool pinWanted = false;
  bool pinRejected = false;
  bool offered = false;
  const auto readInfo = [&]() {
    char buf[16];
    const ssize_t n = ::read(helper.infoFd, buf, sizeof(buf));
    for (ssize_t k = 0; k < n; ++k) {
      switch (buf[k]) {
      case pam_helper::kInfoTouch:
        if (!touch) {
          post(token, Event::Touch);
        }
        touch = true;
        break;
      case pam_helper::kInfoPinWanted:
        pinWanted = true;
        break;
      case pam_helper::kInfoPinRejected:
        pinRejected = true;
        break;
      case pam_helper::kInfoKeyOffered:
        offered = true;
        break;
      default:
        break;
      }
    }
    return n > 0;
  };

  while (true) {
    pollfd fds[3] = {
        {.fd = cancelFd, .events = POLLIN, .revents = 0},
        {.fd = helper.resultFd, .events = POLLIN, .revents = 0},
        {.fd = helper.infoFd, .events = POLLIN, .revents = 0},
    };
    if (pollRetrying(fds, 3, -1) < 0 || fds[0].revents != 0) {
      PamAuthenticator::cancelHelper(helper);
      return false;
    }
    // What was asked comes before the result: written first, and read first here.
    if (fds[2].revents != 0 && !readInfo()) {
      // EOF: the helper is exiting; keep waiting on the result only.
      ::close(helper.infoFd);
      helper.infoFd = -1;
      continue;
    }
    if (fds[1].revents != 0 && fds[2].revents == 0) {
      break;
    }
  }

  const PamAuthenticator::Result result = PamAuthenticator::finishHelper(helper, messages);
  if (result.success) {
    kLog.info("unlocked with a security key");
    post(token, Event::Unlocked);
    return false;
  }
  kLog.debug(
      "security key {} ended (touch={} pinWanted={} pinRejected={} offered={}): {}", answering ? "answer" : "probe",
      touch, pinWanted, pinRejected, offered, result.message
  );
  if (pinWanted) {
    post(token, Event::PinRequired);
  } else if (offered) {
    post(token, Event::KeyOffered);
  } else if (pinRejected) {
    post(token, Event::PinRejected);
  } else if (answering) {
    post(token, Event::AnswerFailed);
  } else {
    post(token, touch ? Event::TouchEnded : Event::KeyGone);
  }
  return true;
}
