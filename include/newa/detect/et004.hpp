#pragma once

#include <string_view>

#include "newa/detect/detector.hpp"

namespace newa {

// ET-004: a learned BSSID changes its beacon fingerprint. The explanation
// lists the concrete IE/rate/capability fields that differ.
class Et004Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;
};

}  // namespace newa
