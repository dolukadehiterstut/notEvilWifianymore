#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>

#include "newa/detect/detector.hpp"

namespace newa {

// DA-003: deauth/disassoc whose sequence number is far from the last beacon
// sequence heard from that BSSID, i.e. a different transmitter is spoofing it.
class Da003Detector final : public IDetector {
 public:
  std::string_view id() const noexcept override;
  std::string_view description() const noexcept override;
  void on_frame(const FrameEvent& event, DetectorContext& context) override;

 private:
  std::map<std::string, std::pair<std::uint16_t, std::uint64_t>> beacon_sequences_;
};

}  // namespace newa
