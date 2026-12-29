#pragma once

#include <cstdint>

namespace lockscreen {

  // What the login box shows of the security key.
  struct KeyPromptView {
    bool pinField = false; // the field asks for the key's PIN instead of the password
    bool toggle = false;   // a button switches between the key and the password
    bool touch = false;    // a touch on the key unlocks, next to the password field

    bool operator==(const KeyPromptView&) const = default;
  };

  // Which secret the lock screen's only field asks for, kept free of Wayland and PAM so it is testable.
  // The password and the PIN go to different PAM services: text typed for one must never reach the
  // other (a password sent as a PIN uses up one of the key's few retries, a PIN sent as a password
  // counts for pam_faillock), so whoever calls drops the text whenever the field changes.
  class KeyPrompt {
  public:
    enum class Toggle : std::uint8_t {
      Nothing,
      FieldChanged,
      WaitForTouch, // the key only wants a touch: start waiting for one again
    };

    // A new lock: whatever was chosen in the last one is forgotten.
    void beginLock() noexcept { *this = {}; }

    // A key that takes a PIN is plugged in. The field turns to it unless it is in use, or the
    // password was asked for. `pinRequired`: known to want one (else a touch may be enough).
    // Returns whether the field changed.
    bool onKeyOffered(bool pinRequired, bool fieldInUse);
    // A key that needs no PIN waits for a touch, or stopped waiting.
    bool onTouch(bool waiting);
    // Unplugged, not the user's, or not followed any more. Returns whether the field changed.
    bool onKeyGone();
    // The button, or Escape on an empty PIN field.
    Toggle toggle();

    [[nodiscard]] bool pinField() const noexcept { return m_pinField; }
    // An empty PIN would be pointless: the key is known to want one.
    [[nodiscard]] bool pinRequired() const noexcept { return m_pinRequired; }
    [[nodiscard]] KeyPromptView view() const noexcept;

  private:
    enum class Key : std::uint8_t { None, Pin, Touch };

    bool setPinField(bool pinField);

    Key m_key = Key::None;
    bool m_pinField = false;
    bool m_pinRequired = false;
    bool m_touchWaiting = false;
    // "Use password" for the key plugged in now: probing it again does not take the field back.
    bool m_passwordChosen = false;
  };

} // namespace lockscreen
