#include "newa/detect/et007.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace newa {

std::string_view Et007Detector::id() const noexcept { return "ET-007"; }

std::string_view Et007Detector::description() const noexcept {
  return "New same-SSID AP is much stronger than baseline";
}

void Et007Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr || event.kind != FrameKind::Beacon ||
      event.frame->rssi_dbm <= -127 || event.ssid.empty()) {
    return;
  }
  if (context.baseline().find_ap(event.frame->dot11.address2) != nullptr) {
    return;
  }
  const std::vector<const ApBaseline*> known = context.baseline().by_ssid(event.ssid);
  if (known.empty()) {
    return;
  }
  int strongest = -128;
  for (const ApBaseline* ap : known) {
    strongest = std::max(strongest, static_cast<int>(ap->rssi_max));
  }
  const int delta = static_cast<int>(event.frame->rssi_dbm) - strongest;
  if (delta < static_cast<int>(context.config().rssi_delta_threshold)) {
    return;
  }
  Alert alert;
  alert.rule = std::string(id());
  alert.severity = Severity::Medium;
  alert.confidence = 0.68;
  alert.explanation = "New BSSID " + event.bssid + " for SSID '" + event.ssid + "' is " +
                      std::to_string(delta) +
                      " dBm stronger than the strongest baseline AP (" +
                      std::to_string(strongest) + " dBm)";
  alert.recommended_action =
      "Locate the transmitter physically; strong unexpected APs can overlay a "
      "legitimate network.";
  alert.rssi_dbm = event.frame->rssi_dbm;
  context.emit(event, std::move(alert));
}

}  // namespace newa
