#pragma once

#include <string>
#include <string_view>
#include <sys/types.h>

class PamAuthenticator {
public:
  struct [[nodiscard]] Result {
    bool success = false;
    std::string message;
  };

  // Pre-translated texts: authentication runs off the main thread.
  struct Messages {
    std::string startFailed;
    std::string userUnavailable;
    std::string authenticationFailed;
  };

  // A running noctalia-pam-helper the caller waits on with poll() and may cancel.
  struct Helper {
    pid_t pid = -1;
    // Readable once the helper has replied (or died).
    int resultFd = -1;
    // What the security key service asks (pam_helper::kInfo*); not for a password.
    int infoFd = -1;
    bool sentOk = false;
    std::string path;
  };

  Result authenticateCurrentUser(std::string_view password, const Messages& messages) const;

  // Password: the lock screen's service. The others: the security key one
  // (-Dpam_service_security_key), see pam_helper_protocol.h.
  enum class Mode { Password, SecurityKeyProbe, SecurityKeyAnswer };

  // Starts the helper and hands it the password (or the key's PIN).
  [[nodiscard]] static bool spawnHelper(Helper& helper, std::string_view secret, Mode mode);
  // Reads the reply and reaps the helper.
  [[nodiscard]] static Result finishHelper(Helper& helper, const Messages& messages);
  // Kills and reaps the helper, discarding its reply.
  static void cancelHelper(Helper& helper);

  // Whether noctalia was built with a security key PAM service.
  [[nodiscard]] static constexpr bool securityKeyServiceAvailable() {
#ifdef NOCTALIA_PAM_SECURITY_KEY
    return true;
#else
    return false;
#endif
  }

  static std::string currentUsername();
};
