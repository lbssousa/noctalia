#include "auth/fido_device.h"
#include "auth/pam_helper_protocol.h"
#include "tests/test_check.h"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

  namespace fs = std::filesystem;
  using Bytes = std::vector<std::uint8_t>;

  // The start of a YubiKey's two HID interfaces.
  const Bytes kFido{0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, 0x09, 0x20, 0x15, 0x00, 0xC0};
  const Bytes kKeyboard{0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0xC0};

  void descriptors() {
    TEST_CHECK(fido_device::isFidoReportDescriptor(kFido));
    TEST_CHECK(!fido_device::isFidoReportDescriptor(kKeyboard));
    TEST_CHECK(!fido_device::isFidoReportDescriptor({}));
    // The same bytes as the data of another item (a 4-byte logical maximum) are not a usage page.
    TEST_CHECK(!fido_device::isFidoReportDescriptor(Bytes{0x27, 0x06, 0xD0, 0xF1, 0x00, 0xC0}));
    // After a long item, and in the 4-byte form.
    TEST_CHECK(fido_device::isFidoReportDescriptor(Bytes{0xFE, 0x02, 0x10, 0x00, 0x00, 0x06, 0xD0, 0xF1}));
    TEST_CHECK(fido_device::isFidoReportDescriptor(Bytes{0x07, 0xD0, 0xF1, 0x00, 0x00}));
    // Cut short.
    TEST_CHECK(!fido_device::isFidoReportDescriptor(Bytes{0x06, 0xD0}));
    TEST_CHECK(!fido_device::isFidoReportDescriptor(Bytes{0x06}));
    TEST_CHECK(!fido_device::isFidoReportDescriptor(Bytes{0xFE}));
  }

  void addDevice(const fs::path& root, const std::string& name, const Bytes& descriptor) {
    fs::create_directories(root / name / "device");
    std::ofstream out(root / name / "device" / "report_descriptor", std::ios::binary);
    out.write(reinterpret_cast<const char*>(descriptor.data()), static_cast<std::streamsize>(descriptor.size()));
  }

  void devices() {
    const fs::path root = fs::temp_directory_path() / ("noctalia-hidraw-test-" + std::to_string(::getpid()));
    TEST_CHECK(!fido_device::connected(root)); // no such directory
    fs::create_directories(root / "hidraw0");  // no descriptor
    TEST_CHECK(!fido_device::connected(root));
    addDevice(root, "hidraw1", kKeyboard);
    TEST_CHECK(!fido_device::connected(root));
    addDevice(root, "hidraw2", kFido);
    TEST_CHECK(fido_device::connected(root));
    fs::remove_all(root);
  }

  void prompts() {
    using pam_helper::isHomedTokenMessage;
    using pam_helper::isPinPrompt;
    TEST_CHECK(isPinPrompt("Please enter the PIN: "));
    TEST_CHECK(isPinPrompt("Security token PIN: "));
    TEST_CHECK(isPinPrompt("Sorry, retry security token PIN: "));
    TEST_CHECK(!isPinPrompt("Password: "));
    TEST_CHECK(!isPinPrompt("Try again with password: "));
    TEST_CHECK(!isPinPrompt("Recovery key: "));
    TEST_CHECK(!isPinPrompt("SPINNING PINE: "));
    TEST_CHECK(isHomedTokenMessage("Please confirm presence on security token of user ana."));
    TEST_CHECK(isHomedTokenMessage("Please verify user on security token of user ana."));
    TEST_CHECK(!isHomedTokenMessage("Please touch the FIDO authenticator."));
  }

} // namespace

int main() {
  descriptors();
  devices();
  prompts();
  return 0;
}
