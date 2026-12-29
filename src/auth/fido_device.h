#pragma once

#include <cstdint>
#include <filesystem>
#include <span>

namespace fido_device {

  // Whether a HID report descriptor declares the FIDO usage page (0xF1D0).
  [[nodiscard]] bool isFidoReportDescriptor(std::span<const std::uint8_t> descriptor);

  // Whether a FIDO security key is plugged in. Reads sysfs only: the key is neither opened nor asked
  // anything, and nothing here says whose key it is.
  [[nodiscard]] bool connected(const std::filesystem::path& hidrawClass = "/sys/class/hidraw");

} // namespace fido_device
