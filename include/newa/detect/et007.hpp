#pragma once

#include <string_view>

#include "newa/detect/detector.hpp"

namespace newa {

// ET-007: a newly observed AP with a known SSID is far stronger than every
// learned AP for that SSID -- typical of a rogue AP placed close to clients.
class Et007Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;
};

}  // namespace newa
