#pragma once

#include "auth/pam_authenticator.h"

#include <functional>
#include <memory>
#include <string>
#include <thread>

// Unlocks with a FIDO2 security key through the PAM service set with -Dpam_service_security_key
// (pam_u2f, pam_systemd_home), which noctalia-pam-helper runs in the background.
//
// While it runs, it follows keys being plugged in and out, and probes the service to find out
// whether the one plugged in is the user's. A probe never sends a PIN and never holds up a password
// check. Answering (with the PIN, or empty for a key that only wants a touch) is up to the caller.
class SecurityKeyAuthenticator {
public:
  enum class Event {
    Unlocked,
    // Probes. A key of the user's is plugged in:
    PinRequired, // and wants its PIN (also after an empty answer to a key that wants one)
    KeyOffered,  // and may want its PIN: only an answer will tell
    Touch,       // and waits for a touch (also while an answer is being checked)
    TouchEnded,  // and is not waiting for a touch any more
    // No key, or none of the user's.
    KeyGone,
    // Answers.
    PinRejected,
    AnswerFailed, // a wrong PIN and a touch that never came may look the same
  };
  using EventCallback = std::function<void(Event)>;

  SecurityKeyAuthenticator() = default;
  ~SecurityKeyAuthenticator();

  SecurityKeyAuthenticator(const SecurityKeyAuthenticator&) = delete;
  SecurityKeyAuthenticator& operator=(const SecurityKeyAuthenticator&) = delete;

  void setEventCallback(EventCallback callback);

  // Each of these replaces whatever was running, whose events no longer arrive.
  void start(); // probe now, then whenever a key comes or goes
  void watch(); // the same, without the first probe
  void answer(std::string pin);
  void stop();
  [[nodiscard]] bool active() const noexcept { return m_worker.joinable(); }

private:
  enum class First { Probe, Answer, Watch };

  void startWorker(First first, std::string pin);
  void
  run(int cancelFd, const PamAuthenticator::Messages& messages, const std::weak_ptr<void>& token, First first,
      std::string& pin);
  // False once cancelled or unlocked: nothing more to do.
  [[nodiscard]] bool attempt(
      int cancelFd, const PamAuthenticator::Messages& messages, const std::weak_ptr<void>& token,
      PamAuthenticator::Mode mode, std::string& pin
  );
  void post(const std::weak_ptr<void>& token, Event event);

  EventCallback m_onEvent;
  std::thread m_worker;
  // Wakes the worker up to stop it.
  int m_cancelFd = -1;
  // Replaced on every start; events from an older run are dropped.
  std::shared_ptr<void> m_token;
};
