#include "auth/fido_device.h"

#include <cstddef>
#include <fstream>
#include <iterator>
#include <system_error>
#include <vector>

namespace fido_device {

  bool isFidoReportDescriptor(std::span<const std::uint8_t> descriptor) {
    constexpr std::uint8_t kLongItem = 0xFE;
    constexpr std::uint8_t kUsagePage = 0x04; // global item, tag 0, without the size bits
    constexpr std::uint32_t kFidoUsagePage = 0xF1D0;

    std::size_t at = 0;
    while (at < descriptor.size()) {
      const std::uint8_t prefix = descriptor[at];
      if (prefix == kLongItem) {
        if (at + 1 >= descriptor.size()) {
          return false;
        }
        at += std::size_t{3} + descriptor[at + 1];
        continue;
      }
      const std::size_t sizeBits = prefix & 0x03U;
      const std::size_t size = sizeBits == 3 ? 4 : sizeBits;
      if (at + size >= descriptor.size() && size > 0) {
        return false;
      }
      if ((prefix & 0xFCU) == kUsagePage) {
        std::uint32_t value = 0;
        for (std::size_t i = 0; i < size; ++i) {
          value |= static_cast<std::uint32_t>(descriptor[at + 1 + i]) << (8U * i);
        }
        if (value == kFidoUsagePage) {
          return true;
        }
      }
      at += 1 + size;
    }
    return false;
  }

  bool connected(const std::filesystem::path& hidrawClass) {
    std::error_code ec;
    std::filesystem::directory_iterator it(hidrawClass, ec);
    for (; !ec && it != std::filesystem::directory_iterator{}; it.increment(ec)) {
      std::ifstream file(it->path() / "device" / "report_descriptor", std::ios::binary);
      if (!file) {
        continue;
      }
      const std::vector<char> raw{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
      const std::vector<std::uint8_t> bytes(raw.begin(), raw.end());
      if (isFidoReportDescriptor(bytes)) {
        return true;
      }
    }
    return false;
  }

} // namespace fido_device
