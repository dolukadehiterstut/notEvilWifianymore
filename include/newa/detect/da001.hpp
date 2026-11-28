#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>

#include "newa/detect/detector.hpp"
#include "newa/detect/state.hpp"

namespace newa {

// DA-001: deauthentication/disassociation rate per (src,dst) and per BSSID in
// a sliding window.
class Da001Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;
  void on_tick(std::uint64_t now_ms, DetectorContext& context) override;

 private:
  static void prune(std::map<std::string, SlidingWindow>& map, std::uint64_t now_ms,
                    DetectorContext& context) noexcept;

  std::map<std::string, SlidingWindow> pair_windows_;
  std::map<std::string, SlidingWindow> bssid_windows_;
};

}  // namespace newa
