#include "shell/lockscreen/lockscreen_key_prompt.h"
#include "tests/test_check.h"

using lockscreen::KeyPrompt;
using lockscreen::KeyPromptView;

namespace {

  void keyTakesTheFreeField() {
    KeyPrompt p;
    TEST_CHECK(p.view() == KeyPromptView{});
    TEST_CHECK(p.toggle() == KeyPrompt::Toggle::Nothing);
    TEST_CHECK(p.onKeyOffered(true, false));
    TEST_CHECK((p.view() == KeyPromptView{.pinField = true, .toggle = true}));
    TEST_CHECK(p.pinRequired());
    // Probed again (another hidraw node came): nothing changes, so a PIN being typed is kept.
    TEST_CHECK(!p.onKeyOffered(true, true));
    TEST_CHECK(p.pinField());
  }

  // Half a password must not end up in the PIN field: the button is offered instead.
  void typedPasswordKeepsTheField() {
    KeyPrompt p;
    TEST_CHECK(!p.onKeyOffered(true, true));
    TEST_CHECK((p.view() == KeyPromptView{.toggle = true}));
    TEST_CHECK(p.toggle() == KeyPrompt::Toggle::FieldChanged);
    TEST_CHECK(p.pinField());
  }

  void chosenPasswordStays() {
    KeyPrompt p;
    TEST_CHECK(p.onKeyOffered(true, false));
    TEST_CHECK(p.toggle() == KeyPrompt::Toggle::FieldChanged);
    TEST_CHECK(!p.pinField());
    TEST_CHECK(!p.onKeyOffered(true, false));
    TEST_CHECK(!p.pinField());
    // Back to the key by the button, and then nothing was chosen any more.
    TEST_CHECK(p.toggle() == KeyPrompt::Toggle::FieldChanged);
    TEST_CHECK(p.pinField());

    // Unplugged and plugged in again: that asks for the key.
    TEST_CHECK(p.toggle() == KeyPrompt::Toggle::FieldChanged);
    TEST_CHECK(!p.onKeyGone());
    TEST_CHECK(p.onKeyOffered(true, false));

    // So does a new lock.
    TEST_CHECK(p.toggle() == KeyPrompt::Toggle::FieldChanged);
    p.beginLock();
    TEST_CHECK(p.onKeyOffered(true, false));
  }

  void unpluggedKeyGivesTheFieldBack() {
    KeyPrompt p;
    TEST_CHECK(p.onKeyOffered(true, false));
    TEST_CHECK(p.onKeyGone());
    TEST_CHECK(p.view() == KeyPromptView{});
    TEST_CHECK(!p.onKeyGone());
  }

  void touchOnlyKeyLeavesThePassword() {
    KeyPrompt p;
    TEST_CHECK(!p.onTouch(true));
    TEST_CHECK((p.view() == KeyPromptView{.touch = true}));
    TEST_CHECK(p.toggle() == KeyPrompt::Toggle::Nothing);
    TEST_CHECK(!p.onTouch(false));
    TEST_CHECK((p.view() == KeyPromptView{.toggle = true}));
    TEST_CHECK(p.toggle() == KeyPrompt::Toggle::WaitForTouch);
    TEST_CHECK(!p.pinField());
  }

  void pinOnlyKnownOnceAsked() {
    KeyPrompt p;
    TEST_CHECK(p.onKeyOffered(false, false));
    TEST_CHECK(!p.pinRequired());
    TEST_CHECK(!p.onKeyOffered(true, false));
    TEST_CHECK(p.pinRequired());
  }

} // namespace

int main() {
  keyTakesTheFreeField();
  typedPasswordKeepsTheField();
  chosenPasswordStays();
  unpluggedKeyGivesTheFieldBack();
  touchOnlyKeyLeavesThePassword();
  pinOnlyKnownOnceAsked();
  return 0;
}
