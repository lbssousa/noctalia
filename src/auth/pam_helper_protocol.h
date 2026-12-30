#pragma once

// Wire format between the shell and noctalia-pam-helper.
//
// shell -> helper (stdin):  u8 version, u32 length, password bytes
// helper -> shell (stdout): u8 version, u8 Status, i32 PAM return code
//   (written on a private copy of stdout; the helper points fd 1 at /dev/null)
//
// Both sides lead with kProtocolVersion so a running shell and a helper from
// a newer package fail cleanly instead of misreading each other. On a version
// mismatch the helper replies with its version only. The helper exits 0 on
// success, 1 on a reported failure and 2 on a protocol error.
//
// With kSecurityKeyProbeArg or kSecurityKeyAnswerArg (only in builds with
// -Dpam_service_security_key), the helper runs that service instead of the
// lock screen one. The "password" sent is then the key's PIN, if any, and the
// helper writes one byte to kInfoFd for what the stack asks:
//
//   kInfoTouch         a key waits for a touch
//   kInfoPinWanted     a PIN prompt with no PIN in hand. Refused: an empty PIN
//                      would still use up one of the key's retries
//   kInfoPinRejected   a second PIN prompt: the PIN sent was wrong
//   kInfoKeyOffered    probe only, see below
//
// Any other prompt (a password) is refused: this service answers for keys only.
//
// A probe finds out whether a key can be used, before anyone asked to use it.
// pam_u2f may wait for a touch then: nothing else is held up. systemd-homed is
// different: it runs one operation at a time per account, so a probe waiting
// for a touch there would hold up a password typed meanwhile. The probe stops
// at homed's first message about the security token (kInfoKeyOffered), which
// comes before homed talks to the key, and does not tell whether a PIN is due.
//
// Both services are fixed at build time; the shell only picks one of them.

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <unistd.h>

namespace pam_helper {

  constexpr std::uint8_t kProtocolVersion = 1;
  constexpr std::size_t kMaxPasswordBytes = 64 * 1024;

  enum class Status : std::uint8_t {
    Success = 0,
    Failed = 1,
    UserUnavailable = 2,
    StartFailed = 3,
  };

  constexpr Status kLastStatus = Status::StartFailed;

  constexpr int kExitSuccess = 0;
  constexpr int kExitFailure = 1;
  constexpr int kExitProtocolError = 2;

  constexpr const char* kSecurityKeyProbeArg = "--security-key-probe";
  constexpr const char* kSecurityKeyAnswerArg = "--security-key-answer";
  constexpr int kInfoFd = 3;
  constexpr char kInfoTouch = 't';
  constexpr char kInfoPinWanted = 'p';
  constexpr char kInfoPinRejected = 'r';
  constexpr char kInfoKeyOffered = 'k';

  // The helper never calls setlocale(), so the modules' own prompts arrive in English: pam_u2f's
  // "Please enter the PIN: ", pam_systemd_home's "Security token PIN: ".
  [[nodiscard]] inline bool isPinPrompt(std::string_view text) {
    const auto letter = [](char ch) { return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'); };
    for (std::size_t at = text.find("PIN"); at != std::string_view::npos; at = text.find("PIN", at + 1)) {
      if ((at == 0 || !letter(text[at - 1])) && (at + 3 >= text.size() || !letter(text[at + 3]))) {
        return true;
      }
    }
    return false;
  }

  // pam_systemd_home: "Please confirm presence on security token of user %s.", "Please verify user on
  // security token of user %s."
  [[nodiscard]] inline bool isHomedTokenMessage(std::string_view text) {
    return text.starts_with("Please ") && text.find(" security token of user ") != std::string_view::npos;
  }

  [[nodiscard]] inline bool writeAll(int fd, const void* data, std::size_t len) {
    const auto* bytes = static_cast<const std::uint8_t*>(data);
    std::size_t remaining = len;
    while (remaining > 0) {
      const ssize_t n = ::write(fd, bytes, remaining);
      if (n > 0) {
        bytes += static_cast<std::size_t>(n);
        remaining -= static_cast<std::size_t>(n);
      } else if (n < 0 && errno == EINTR) {
        continue;
      } else {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] inline bool readAll(int fd, void* data, std::size_t len) {
    auto* bytes = static_cast<std::uint8_t*>(data);
    std::size_t remaining = len;
    while (remaining > 0) {
      const ssize_t n = ::read(fd, bytes, remaining);
      if (n > 0) {
        bytes += static_cast<std::size_t>(n);
        remaining -= static_cast<std::size_t>(n);
      } else if (n < 0 && errno == EINTR) {
        continue;
      } else {
        return false;
      }
    }
    return true;
  }

} // namespace pam_helper
