#include "shell/lockscreen/lockscreen_key_prompt.h"

namespace lockscreen {

  bool KeyPrompt::setPinField(bool pinField) {
    const bool changed = m_pinField != pinField;
    m_pinField = pinField;
    return changed;
  }

  bool KeyPrompt::onKeyOffered(bool pinRequired, bool fieldInUse) {
    m_key = Key::Pin;
    m_pinRequired = pinRequired;
    m_touchWaiting = false;
    return !m_passwordChosen && !fieldInUse && setPinField(true);
  }

  bool KeyPrompt::onTouch(bool waiting) {
    m_key = Key::Touch;
    m_pinRequired = false;
    m_touchWaiting = waiting;
    return setPinField(false);
  }

  bool KeyPrompt::onKeyGone() {
    m_key = Key::None;
    m_pinRequired = false;
    m_touchWaiting = false;
    m_passwordChosen = false;
    return setPinField(false);
  }

  KeyPrompt::Toggle KeyPrompt::toggle() {
    switch (m_key) {
    case Key::None:
      return Toggle::Nothing;
    case Key::Touch:
      return m_touchWaiting ? Toggle::Nothing : Toggle::WaitForTouch;
    case Key::Pin:
      break;
    }
    m_passwordChosen = m_pinField;
    setPinField(!m_pinField);
    return Toggle::FieldChanged;
  }

  KeyPromptView KeyPrompt::view() const noexcept {
    return KeyPromptView{
        .pinField = m_pinField,
        .toggle = m_key == Key::Pin || (m_key == Key::Touch && !m_touchWaiting),
        .touch = m_key == Key::Touch && m_touchWaiting,
    };
  }

} // namespace lockscreen
