#pragma once

#include <cstdint>
#include <string_view>

#include "newa/detect/detector.hpp"
#include "newa/detect/state.hpp"

namespace newa {

// ET-005: two interleaved sequence counters under one BSSID indicate BSSID
// cloning (e.g. a rogue AP replaying a legitimate BSSID).
class Et005Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;
  void on_tick(std::uint64_t now_ms, DetectorContext& context) override;

 private:
  struct SequenceState {
    std::uint16_t last = 0;
    bool have_last = false;
    std::uint8_t anomalies = 0;
    std::uint64_t first_anomaly = 0;
  };

  TimedState<SequenceState> sequences_{4096U};
};

}  // namespace newa
