#include "newa/detect/et003.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace newa {

std::string_view Et003Detector::id() const noexcept { return "ET-003"; }

std::string_view Et003Detector::description() const noexcept {
  return "Known BSSID on an unexpected channel";
}

std::string Et003Detector::frequencies(const ApBaseline& ap) {
  std::string result;
  for (const std::uint16_t value : ap.frequencies_mhz) {
    if (!result.empty()) {
      result += ", ";
    }
    result += std::to_string(value);
  }
  return result.empty() ? "none" : result;
}

void Et003Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr ||
      (event.kind != FrameKind::Beacon && event.kind != FrameKind::ProbeResponse)) {
    return;
  }
  const ApBaseline* ap = context.baseline().find_ap(event.frame->dot11.address2);
  if (ap == nullptr || ap->frequencies_mhz.empty()) {
    return;
  }
  const std::uint16_t frequency = event.frame->channel_frequency_mhz;
  if (frequency == 0U) {
    return;
  }
  if (std::find(ap->frequencies_mhz.begin(), ap->frequencies_mhz.end(), frequency) !=
      ap->frequencies_mhz.end()) {
    return;
  }
  Alert alert;
  alert.rule = std::string(id());
  alert.severity = Severity::Medium;
  alert.confidence = 0.72;
  alert.explanation = "Learned BSSID " + event.bssid + " (SSID '" + ap->ssid +
                      "') is transmitting on " + std::to_string(frequency) +
                      " MHz; learned channels: " + frequencies(*ap);
  alert.recommended_action =
      "Check whether the AP was reconfigured legitimately; a cloned BSSID on a new "
      "channel can indicate a rogue transmitter.";
  context.emit(event, std::move(alert));
}

}  // namespace newa
