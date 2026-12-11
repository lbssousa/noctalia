#include "shell/settings/fingerprint_fill.h"

#include <cmath>
#include <cstdio>
#include <print>
#include <string_view>

using settings::FingerprintFill;

namespace {

  bool expect(bool condition, std::string_view message) {
    if (!condition) {
      std::println(stderr, "fingerprint_fill_test: {}", message);
    }
    return condition;
  }

} // namespace

int main() {
  bool ok = true;
  const auto& ridges = FingerprintFill::ridges();
  ok &= expect(ridges.size() == 5, "five ridges");

  // Lengths of the same centre lines in Omarchy's enrollment view, core first.
  constexpr float kExpected[] = {8.82F, 23.25F, 52.72F, 19.81F, 12.11F};
  float sum = 0.0F;
  for (std::size_t i = 0; i < ridges.size() && i < 5; ++i) {
    const auto& ridge = ridges[i];
    ok &= expect(ridge.xs.size() == ridge.ys.size() && ridge.xs.size() == ridge.lengths.size(), "parallel arrays");
    ok &= expect(ridge.xs.size() > 2, "ridge has points");
    const float length = ridge.lengths.back();
    if (std::fabs(length - kExpected[i]) > 0.25F) {
      std::println(stderr, "fingerprint_fill_test: ridge {} length {} (expected {})", i, length, kExpected[i]);
      ok = false;
    }
    for (std::size_t p = 0; p < ridge.xs.size(); ++p) {
      ok &= expect(
          ridge.xs[p] >= 0.0F && ridge.xs[p] <= 24.0F && ridge.ys[p] >= 0.0F && ridge.ys[p] <= 24.0F,
          "points on the 24-unit grid"
      );
      if (p > 0) {
        ok &= expect(ridge.lengths[p] >= ridge.lengths[p - 1], "cumulative length grows");
      }
    }
    sum += length;
  }
  ok &= expect(std::fabs(FingerprintFill::totalLength() - sum) < 1e-3F, "total is the sum of the ridges");

  FingerprintFill fill;
  fill.setProgress(1.5F);
  ok &= expect(fill.progress() == 1.0F, "progress clamps high");
  fill.setProgress(-1.0F);
  ok &= expect(fill.progress() == 0.0F, "progress clamps low");

  return ok ? 0 : 1;
}
