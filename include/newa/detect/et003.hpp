#pragma once

#include <string>
#include <string_view>

#include "newa/detect/detector.hpp"

namespace newa {

// ET-003: a learned BSSID is heard on a frequency it was never learned on.
class Et003Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;

 private:
  static std::string frequencies(const ApBaseline& ap);
};

}  // namespace newa
