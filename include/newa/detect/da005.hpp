#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>

#include "newa/detect/detector.hpp"
#include "newa/detect/state.hpp"

namespace newa {

// DA-005: deauth burst followed by a new, unlearned AP with the same SSID.
// This chain is the strongest practical signal of an evil-twin attack in
// progress and is emitted as CRITICAL.
class Da005Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;
  void on_tick(std::uint64_t now_ms, DetectorContext& context) override;

 private:
  std::map<std::string, SlidingWindow> bursts_;
  std::map<std::string, std::uint64_t> last_burst_;
};

}  // namespace newa
