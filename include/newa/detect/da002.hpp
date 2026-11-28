#pragma once

#include <string_view>

#include "newa/detect/detector.hpp"

namespace newa {

// DA-002: broadcast deauthentication/disassociation frames.
class Da002Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;
};

}  // namespace newa
