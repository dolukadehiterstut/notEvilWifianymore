#pragma once

#include <string_view>

#include "newa/detect/detector.hpp"

namespace newa {

// ET-001: an unknown BSSID advertises an SSID that exists in our baseline and
// offers protection (so it is not an incidental open guest network).
class Et001Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;
};

}  // namespace newa
