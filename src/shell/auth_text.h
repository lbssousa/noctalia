#pragma once

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <string>
#include <string_view>

// Text helpers shared by the authentication surfaces (polkit and secret prompts, lock screen).
namespace auth_text {

  // Paths, fingerprints and key IDs have no spaces to wrap at: break their long runs.
  inline std::string wrapLongRuns(const std::string& text, std::size_t maxRun = 48) {
    std::string out;
    out.reserve(text.size() + text.size() / maxRun);
    std::size_t run = 0;
    for (char ch : text) {
      const bool breakable = std::isspace(static_cast<unsigned char>(ch)) != 0 || ch == '/' || ch == ':' || ch == '-';
      out.push_back(ch);
      if (breakable) {
        run = 0;
        continue;
      }
      ++run;
      if (run >= maxRun) {
        out.push_back('\n');
        run = 0;
      }
    }
    return out;
  }

  // What a PAM info/error message asks the user to do, beyond typing.
  enum class AuthCue { None, Fingerprint, SecurityKey };

  // pam_fprintd prompts and errors (gettext: English or the system locale, here
  // pt_BR) and the pam_u2f cue ("Please touch the FIDO authenticator.", not translated).
  inline AuthCue classifyPamMessage(std::string_view text) {
    std::string lower(text);
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char ch) {
      return static_cast<char>(std::tolower(ch));
    });
    const auto contains = [&lower](std::string_view needle) { return lower.find(needle) != std::string::npos; };
    if (contains("finger") || contains("dedo") || contains("impressão digital")) {
      return AuthCue::Fingerprint;
    }
    if (contains("touch the") || contains("fido") || contains("security key") || contains("toque")) {
      return AuthCue::SecurityKey;
    }
    return AuthCue::None;
  }

  // pam_u2f's PIN prompt ("Please enter the PIN: ", not translated): a key registered with
  // its PIN required (+pin, or pinverification=1) is plugged in.
  inline bool isSecurityKeyPinPrompt(std::string_view text) {
    std::string lower(text);
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char ch) {
      return static_cast<char>(std::tolower(ch));
    });
    return lower.find("enter the pin") != std::string::npos;
  }

} // namespace auth_text
