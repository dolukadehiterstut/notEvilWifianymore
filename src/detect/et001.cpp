#include "newa/detect/et001.hpp"

#include <string>
#include <string_view>
#include <utility>

namespace newa {

std::string_view Et001Detector::id() const noexcept { return "ET-001"; }

std::string_view Et001Detector::description() const noexcept {
  return "Unknown BSSID advertising a protected SSID";
}

void Et001Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr ||
      (event.kind != FrameKind::Beacon && event.kind != FrameKind::ProbeResponse) ||
      event.ssid.empty()) {
    return;
  }
  if (!context.baseline().knows_ssid(event.ssid)) {
    return;
  }
  if (context.baseline().find_ap(event.frame->dot11.address2) != nullptr) {
    return;
  }
  const SecurityMode security = event.frame->ies.security.mode;
  if (security == SecurityMode::Open || security == SecurityMode::Unknown) {
    return;
  }
  Alert alert;
  alert.rule = std::string(id());
  alert.severity = Severity::High;
  alert.confidence = 0.86;
  alert.explanation = "Unlearned BSSID " + event.bssid + " advertises protected SSID '" +
                      event.ssid + "' with security " + std::string(to_string(security));
  alert.recommended_action =
      "Verify the AP physically; compare its BSSID, channel and fingerprint with "
      "the baseline. Do not connect to it until confirmed.";
  context.emit(event, std::move(alert));
}

}  // namespace newa
