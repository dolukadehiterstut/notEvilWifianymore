#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "newa/detect/detector.hpp"
#include "newa/detect/state.hpp"

namespace newa {

// ET-008: a burst of many unique BSSIDs or SSIDs in a short window (beacon
// flood). Deduplicated by rule + scope so one flood produces one alert.
class Et008Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;
  void on_tick(std::uint64_t now_ms, DetectorContext& context) override;

 private:
  std::size_t count_prefix(std::string_view prefix, std::uint64_t now_ms,
                           std::uint64_t window) noexcept;

  TimedState<std::uint8_t> entries_{8192U};
  std::uint64_t last_alert_ = 0;
  bool has_alert_ = false;
};

}  // namespace newa
