#pragma once

#include <string>
#include <string_view>

#include "newa/detect/detector.hpp"

namespace newa {

// ET-002: same SSID, different security posture. Covers open/WPA2/WPA3
// downgrades and unexpected WPA2/WPA3 transition-mode operation.
class Et002Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;

 private:
  static SecurityMode security_from_string(const std::string& text) noexcept;
  static unsigned int rank(SecurityMode mode) noexcept;
};

}  // namespace newa
