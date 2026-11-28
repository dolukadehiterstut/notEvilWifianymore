#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>

#include "newa/detect/detector.hpp"
#include "newa/detect/state.hpp"

namespace newa {

// ET-006: KARMA/MANA behaviour -- one BSSID answers probe requests for an
// unusual number of different SSIDs in a short window.
class Et006Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;
  void on_tick(std::uint64_t now_ms, DetectorContext& context) override;

 private:
  struct ProbeState {
    std::map<std::string, std::uint64_t, std::less<>> ssids;
    std::uint64_t last_alert = 0;
    bool has_alert = false;
  };

  TimedState<ProbeState> probes_{2048U};
};

}  // namespace newa
