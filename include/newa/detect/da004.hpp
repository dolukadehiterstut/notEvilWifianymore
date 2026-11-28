#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>

#include "newa/detect/detector.hpp"
#include "newa/detect/state.hpp"

namespace newa {

// DA-004: repeated suspicious reason codes from the same BSSID. Certain codes
// (unspecified, class-2 violations, disassociation due to inactivity) recur in
// deauther tooling far more than in healthy networks.
class Da004Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;
  void on_tick(std::uint64_t now_ms, DetectorContext& context) override;

 private:
  static bool suspicious(std::uint16_t reason) noexcept;

  std::map<std::string, SlidingWindow> reasons_;
};

}  // namespace newa
