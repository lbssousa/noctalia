#include "shell/settings/fingerprint_fill.h"

#include "render/backend/render_backend.h"
#include "render/core/mat3.h"
#include "render/core/render_styles.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdlib>
#include <string_view>

namespace settings {

  namespace {

    // The five ridges, core first, as absolute SVG paths (M and C only) on the 24-unit grid of the
    // Material Design fingerprint icon. Same centre lines as Omarchy's fingerprint enrollment view.
    constexpr std::array<std::string_view, 5> kRidgePaths = {
        "M11.94 14.66C11.94 16.25 12.75 17.7 14.1 18.63C14.9 19.17 15.85 19.44 16.92 19.44C17.2 19.44 17.6 19.4 18.05 "
        "19.33",
        "M9.75 21.29C8.9 20.4 8.45 19.9 7.83 18.8C7.2 17.65 6.84 16.2 6.84 14.66C6.84 11.96 9.15 9.77 12 9.77C14.85 "
        "9.77 "
        "17.16 11.96 17.16 14.66",
        "M14.91 21.5C13.4 21.08 12.4 20.5 11.4 19.5C10.1 18.2 9.39 16.5 9.39 14.66C9.39 13.3 10.55 12.22 11.97 "
        "12.22C13.39 12.22 14.55 13.3 14.55 14.66C14.55 16 15.7 17.1 17.13 17.1C18.56 17.1 19.71 16 19.71 14.66C19.71 "
        "10.6 16.25 7.33 12 7.33C8.95 7.33 6.2 9.03 4.94 11.65C4.5 12.55 4.3 13.55 4.3 14.66C4.3 15.5 4.4 16.8 5 18.4",
        "M3.5 9.22C4.45 7.9 5.65 6.85 7.07 6.1C10.1 4.55 14 4.55 17 6.1C18.4 6.85 19.6 7.9 20.5 9.22",
        "M6.2 3.97C7.9 3 9.9 2.5 12.01 2.5C14.1 2.5 15.9 2.95 17.81 3.97",
    };

    // Points per cubic segment: about one per half grid unit, enough that the capsules drawn
    // between them read as a smooth stroke at enrollment size.
    constexpr int kSamplesPerCurve = 10;
    constexpr float kStrokeWidth = 1.0F; // grid units

    FingerprintFill::Ridge parseRidge(std::string_view path) {
      std::vector<float> numbers;
      std::string buffer(path);
      const char* p = buffer.c_str();
      while (*p != '\0') {
        if ((*p >= '0' && *p <= '9') || *p == '-' || *p == '.') {
          char* end = nullptr;
          numbers.push_back(std::strtof(p, &end));
          p = end;
        } else {
          ++p;
        }
      }

      FingerprintFill::Ridge ridge;
      if (numbers.size() < 2) {
        return ridge;
      }
      float x = numbers[0];
      float y = numbers[1];
      ridge.xs.push_back(x);
      ridge.ys.push_back(y);
      ridge.lengths.push_back(0.0F);
      // After the M, every six numbers are one C: two control points and the end point.
      for (std::size_t i = 2; i + 5 < numbers.size(); i += 6) {
        const float x1 = numbers[i];
        const float y1 = numbers[i + 1];
        const float x2 = numbers[i + 2];
        const float y2 = numbers[i + 3];
        const float x3 = numbers[i + 4];
        const float y3 = numbers[i + 5];
        for (int s = 1; s <= kSamplesPerCurve; ++s) {
          const float t = static_cast<float>(s) / static_cast<float>(kSamplesPerCurve);
          const float u = 1.0F - t;
          const float px = u * u * u * x + 3.0F * u * u * t * x1 + 3.0F * u * t * t * x2 + t * t * t * x3;
          const float py = u * u * u * y + 3.0F * u * u * t * y1 + 3.0F * u * t * t * y2 + t * t * t * y3;
          const float step = std::hypot(px - ridge.xs.back(), py - ridge.ys.back());
          ridge.xs.push_back(px);
          ridge.ys.push_back(py);
          ridge.lengths.push_back(ridge.lengths.back() + step);
        }
        x = x3;
        y = y3;
      }
      return ridge;
    }

  } // namespace

  const std::vector<FingerprintFill::Ridge>& FingerprintFill::ridges() {
    static const std::vector<Ridge> parsed = [] {
      std::vector<Ridge> out;
      out.reserve(kRidgePaths.size());
      for (const auto path : kRidgePaths) {
        out.push_back(parseRidge(path));
      }
      return out;
    }();
    return parsed;
  }

  float FingerprintFill::totalLength() {
    static const float total = [] {
      float sum = 0.0F;
      for (const auto& ridge : ridges()) {
        sum += ridge.lengths.empty() ? 0.0F : ridge.lengths.back();
      }
      return sum;
    }();
    return total;
  }

  FingerprintFill::FingerprintFill() { setHitTestVisible(false); }

  void FingerprintFill::setProgress(float progress) {
    progress = std::clamp(progress, 0.0F, 1.0F);
    if (progress == m_progress) {
      return;
    }
    m_progress = progress;
    markPaintDirty();
  }

  void FingerprintFill::setLit(ColorSpec color) {
    m_lit = color;
    markPaintDirty();
  }

  void FingerprintFill::setTrack(ColorSpec color) {
    m_track = color;
    markPaintDirty();
  }

  void FingerprintFill::draw(RenderBackend& backend, const CustomDrawContext& context) const {
    const float side = std::min(context.width, context.height);
    if (side <= 0.0F) {
      return;
    }
    const float unit = side / 24.0F;
    const float stroke = kStrokeWidth * unit;
    const float originX = (context.width - side) * 0.5F;
    const float originY = (context.height - side) * 0.5F;

    // Each piece of a ridge is a capsule: a rounded rect one stroke tall whose round ends overlap
    // the next piece's, so the pieces join without seams. Both colors are opaque, so the overlaps
    // don't show.
    const auto capsule = [&](float ax, float ay, float bx, float by, const Color& color) {
      const float x0 = originX + ax * unit;
      const float y0 = originY + ay * unit;
      const float dx = (bx - ax) * unit;
      const float dy = (by - ay) * unit;
      const float length = std::hypot(dx, dy);
      RoundedRectStyle style{.fill = color};
      style.radius = Radii(stroke * 0.5F);
      backend.drawRect(
          context.surfaceWidth, context.surfaceHeight, length + stroke, stroke, style,
          context.transform
              * Mat3::translation(x0, y0)
              * Mat3::rotation(std::atan2(dy, dx))
              * Mat3::translation(-stroke * 0.5F, -stroke * 0.5F)
      );
    };

    Color track = resolveColorSpec(m_track);
    Color lit = resolveColorSpec(m_lit);
    track.a *= context.opacity;
    lit.a *= context.opacity;

    float before = 0.0F; // ridge length ahead of the current ridge, core first
    const float litTotal = m_progress * totalLength();
    for (const auto& ridge : ridges()) {
      const std::size_t n = ridge.xs.size();
      for (std::size_t i = 1; i < n; ++i) {
        capsule(ridge.xs[i - 1], ridge.ys[i - 1], ridge.xs[i], ridge.ys[i], track);
      }
      const float litHere = litTotal - before;
      for (std::size_t i = 1; i < n && litHere > 0.0F; ++i) {
        const float start = ridge.lengths[i - 1];
        if (start >= litHere) {
          break;
        }
        const float end = ridge.lengths[i];
        float bx = ridge.xs[i];
        float by = ridge.ys[i];
        if (end > litHere && end > start) {
          const float t = (litHere - start) / (end - start);
          bx = ridge.xs[i - 1] + (bx - ridge.xs[i - 1]) * t;
          by = ridge.ys[i - 1] + (by - ridge.ys[i - 1]) * t;
        }
        capsule(ridge.xs[i - 1], ridge.ys[i - 1], bx, by, lit);
      }
      before += n > 0 ? ridge.lengths.back() : 0.0F;
    }
  }

} // namespace settings
