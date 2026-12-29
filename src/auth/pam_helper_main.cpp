// noctalia-pam-helper: runs the PAM conversation for the lock screen.
//
// Kept as a separate, minimal executable so distributions whose PAM stack
// needs extra privileges for unprivileged password checks (e.g. setgid for
// pam_tcb's password-check helper) can grant them to this helper alone, never
// to the shell. It only authenticates the invoking user, against a service
// fixed at build time: NOCTALIA_PAM_SERVICE, or with --security-key-* the
// optional NOCTALIA_PAM_SECURITY_KEY_SERVICE (see pam_helper_protocol.h).

#include "auth/pam_helper_protocol.h"

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

#ifndef NOCTALIA_PAM_SERVICE
#error "NOCTALIA_PAM_SERVICE must be defined"
#endif

namespace {

  void secureClear(std::string& value) {
    volatile char* ptr = value.empty() ? nullptr : value.data();
    for (std::size_t i = 0; i < value.size(); ++i) {
      ptr[i] = '\0';
    }
    value.clear();
  }

  struct PamConversationData {
    const char* password = nullptr;
    bool passwordSent = false;
    // The security key service: only PIN prompts are answered, and never with an empty PIN.
    bool securityKey = false;
    // Find out whether a key can be used, without holding systemd-homed up (see the protocol).
    bool probe = false;
    // kInfoFd when the shell passed one, else -1.
    int infoFd = -1;
    int replyFd = -1;
  };

  // Best effort: the shell may have stopped listening.
  void sendInfo(const PamConversationData& data, char byte) {
    if (data.infoFd >= 0) {
      [[maybe_unused]] const ssize_t written = ::write(data.infoFd, &byte, 1);
    }
  }

  [[nodiscard]] bool writeReply(int fd, pam_helper::Status status, int pamRc) {
    const auto statusByte = static_cast<std::uint8_t>(status);
    const auto rc = static_cast<std::int32_t>(pamRc);
    return pam_helper::writeAll(fd, &pam_helper::kProtocolVersion, sizeof(pam_helper::kProtocolVersion))
        && pam_helper::writeAll(fd, &statusByte, sizeof(statusByte))
        && pam_helper::writeAll(fd, &rc, sizeof(rc));
  }

  // Refusing a message does not stop pam_systemd_home, which ignores the answer and goes on to the
  // key: only leaving does. Nothing was authenticated and no session opened, so nothing to undo.
  [[noreturn]] void stopProbe(const PamConversationData& data) {
    sendInfo(data, pam_helper::kInfoKeyOffered);
    const bool replied = writeReply(data.replyFd, pam_helper::Status::Failed, PAM_CONV_ERR);
    ::_exit(replied ? pam_helper::kExitFailure : pam_helper::kExitProtocolError);
  }

  struct PamHandle {
    pam_handle_t* h = nullptr;
    int lastRc = PAM_SUCCESS;

    PamHandle() = default;
    PamHandle(const PamHandle&) = delete;
    PamHandle& operator=(const PamHandle&) = delete;

    ~PamHandle() {
      if (h != nullptr) {
        pam_end(h, lastRc);
      }
    }
  };

  void freeReplies(pam_response* replies, int count) {
    for (int j = 0; j < count; ++j) {
      if (replies[j].resp != nullptr) {
        std::free(replies[j].resp);
      }
    }
    std::free(replies);
  }

  int pamConversation(int numMsg, const pam_message** msg, pam_response** response, void* appdataPtr) {
    if (numMsg <= 0 || msg == nullptr || response == nullptr || appdataPtr == nullptr) {
      return PAM_CONV_ERR;
    }

    auto* data = static_cast<PamConversationData*>(appdataPtr);
    auto* replies = static_cast<pam_response*>(std::calloc(static_cast<std::size_t>(numMsg), sizeof(pam_response)));
    if (replies == nullptr) {
      return PAM_BUF_ERR;
    }

    for (int i = 0; i < numMsg; ++i) {
      if (msg[i] == nullptr) {
        freeReplies(replies, i);
        return PAM_CONV_ERR;
      }

      const std::string_view text = msg[i]->msg != nullptr ? msg[i]->msg : "";

      switch (msg[i]->msg_style) {
      case PAM_PROMPT_ECHO_OFF:
        if (data->securityKey && !pam_helper::isPinPrompt(text)) {
          freeReplies(replies, i);
          return PAM_CONV_ERR;
        }
        // Hand the password out once: a module that keeps re-prompting after a
        // failure must not get it again, or the stack loops forever (#4294).
        if (data->passwordSent) {
          if (data->securityKey) {
            sendInfo(*data, pam_helper::kInfoPinRejected);
          }
          freeReplies(replies, i);
          return PAM_CONV_ERR;
        }
        // An empty PIN would still reach the key and use up one of its
        // retries: refuse the prompt, and tell the shell to ask for the PIN.
        if (data->securityKey && (data->password == nullptr || data->password[0] == '\0')) {
          sendInfo(*data, pam_helper::kInfoPinWanted);
          freeReplies(replies, i);
          return PAM_CONV_ERR;
        }
        replies[i].resp = ::strdup(data->password != nullptr ? data->password : "");
        data->passwordSent = true;
        break;
      case PAM_PROMPT_ECHO_ON:
        replies[i].resp = ::strdup("");
        break;
      case PAM_TEXT_INFO:
        if (data->securityKey) {
          if (data->probe && pam_helper::isHomedTokenMessage(text)) {
            stopProbe(*data);
          }
          sendInfo(*data, pam_helper::kInfoTouch);
        }
        replies[i].resp = nullptr;
        break;
      case PAM_ERROR_MSG:
        replies[i].resp = nullptr;
        break;
      default:
        freeReplies(replies, i + 1);
        return PAM_CONV_ERR;
      }

      if ((msg[i]->msg_style == PAM_PROMPT_ECHO_OFF || msg[i]->msg_style == PAM_PROMPT_ECHO_ON)
          && replies[i].resp == nullptr) {
        freeReplies(replies, i + 1);
        return PAM_BUF_ERR;
      }
    }

    *response = replies;
    return PAM_SUCCESS;
  }

  [[nodiscard]] std::string currentUsername() {
    const uid_t uid = getuid();
    passwd pwd{};
    passwd* result = nullptr;
    std::vector<char> buf(4096);

    while (true) {
      const int rc = getpwuid_r(uid, &pwd, buf.data(), buf.size(), &result);
      if (rc == 0 && result != nullptr) {
        return std::string(result->pw_name != nullptr ? result->pw_name : "");
      }
      if (rc != ERANGE) {
        return {};
      }
      buf.resize(buf.size() * 2);
      if (buf.size() > 1 << 20) {
        return {};
      }
    }
  }

  struct Outcome {
    pam_helper::Status status = pam_helper::Status::Failed;
    int pamRc = PAM_SUCCESS;
  };

  [[nodiscard]] Outcome authenticate(const char* service, PamConversationData& convData) {
    const std::string user = currentUsername();
    if (user.empty()) {
      return Outcome{.status = pam_helper::Status::UserUnavailable, .pamRc = PAM_USER_UNKNOWN};
    }

    const pam_conv conv = {
        .conv = &pamConversation,
        .appdata_ptr = &convData,
    };

    PamHandle pamh;
    const int startRc = pam_start(service, user.c_str(), &conv, &pamh.h);
    if (startRc != PAM_SUCCESS || pamh.h == nullptr) {
      return Outcome{.status = pam_helper::Status::StartFailed, .pamRc = startRc};
    }

    int rc = pam_authenticate(pamh.h, 0);
    if (rc == PAM_SUCCESS) {
      // An unprivileged locker can't read the shadow database for the account
      // stack: pam_unix reports PAM_AUTHINFO_UNAVAIL, pam_tcb reports
      // PAM_CRED_INSUFFICIENT. pam_authenticate already proved identity.
      const int acctRc = pam_acct_mgmt(pamh.h, 0);
      if (acctRc != PAM_SUCCESS && acctRc != PAM_AUTHINFO_UNAVAIL && acctRc != PAM_CRED_INSUFFICIENT) {
        rc = acctRc;
      }
    }
    pamh.lastRc = rc;

    if (rc == PAM_SUCCESS) {
      // A credential-provider failure must not reject an otherwise valid unlock.
      pamh.lastRc = pam_setcred(pamh.h, PAM_REFRESH_CRED);
    }

    return Outcome{.status = rc == PAM_SUCCESS ? pam_helper::Status::Success : pam_helper::Status::Failed, .pamRc = rc};
  }

  // PAM modules and their children may print to stdout, so replies go to a private copy of it.
  [[nodiscard]] int takeReplyFd() {
    const int replyFd = ::fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (replyFd < 0) {
      return -1;
    }
    const int devNull = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (devNull < 0 || ::dup2(devNull, STDOUT_FILENO) < 0) {
      return -1;
    }
    (void)::close(devNull);
    return replyFd;
  }

} // namespace

int main(int argc, char* argv[]) {
  const char* service = NOCTALIA_PAM_SERVICE;
  PamConversationData convData;
  if (argc == 2
      && (std::strcmp(argv[1], pam_helper::kSecurityKeyProbeArg) == 0
          || std::strcmp(argv[1], pam_helper::kSecurityKeyAnswerArg) == 0)) {
#ifdef NOCTALIA_PAM_SECURITY_KEY_SERVICE
    service = NOCTALIA_PAM_SECURITY_KEY_SERVICE;
    convData.securityKey = true;
    convData.probe = std::strcmp(argv[1], pam_helper::kSecurityKeyProbeArg) == 0;
    // Only if the shell passed one: never write to an unrelated fd 3.
    if (::fcntl(pam_helper::kInfoFd, F_GETFD) >= 0) {
      convData.infoFd = pam_helper::kInfoFd;
    }
#else
    return pam_helper::kExitProtocolError;
#endif
  } else if (argc != 1) {
    return pam_helper::kExitProtocolError;
  }

  const int replyFd = takeReplyFd();
  if (replyFd < 0) {
    return pam_helper::kExitProtocolError;
  }

  std::uint8_t version = 0;
  if (!pam_helper::readAll(STDIN_FILENO, &version, sizeof(version))) {
    return pam_helper::kExitProtocolError;
  }
  if (version != pam_helper::kProtocolVersion) {
    (void)pam_helper::writeAll(replyFd, &pam_helper::kProtocolVersion, sizeof(pam_helper::kProtocolVersion));
    return pam_helper::kExitProtocolError;
  }

  std::uint32_t len = 0;
  if (!pam_helper::readAll(STDIN_FILENO, &len, sizeof(len)) || len > pam_helper::kMaxPasswordBytes) {
    return pam_helper::kExitProtocolError;
  }
  std::string password(len, '\0');
  if (len > 0 && !pam_helper::readAll(STDIN_FILENO, password.data(), len)) {
    secureClear(password);
    return pam_helper::kExitProtocolError;
  }

  convData.password = password.c_str();
  convData.replyFd = replyFd;
  const Outcome outcome = authenticate(service, convData);
  secureClear(password);

  if (!writeReply(replyFd, outcome.status, outcome.pamRc)) {
    return pam_helper::kExitProtocolError;
  }
  return outcome.status == pam_helper::Status::Success ? pam_helper::kExitSuccess : pam_helper::kExitFailure;
}
