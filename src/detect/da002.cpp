#include "newa/detect/da002.hpp"

#include <string>
#include <string_view>
#include <utility>

namespace newa {

std::string_view Da002Detector::id() const noexcept { return "DA-002"; }

std::string_view Da002Detector::description() const noexcept {
  return "Broadcast deauthentication/disassociation";
}

void Da002Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr ||
      (event.kind != FrameKind::Deauthentication &&
       event.kind != FrameKind::Disassociation)) {
    return;
  }
  if (!is_broadcast(event.frame->dot11.address1)) {
    return;
  }
  Alert alert;
  alert.rule = std::string(id());
  alert.severity = Severity::High;
  alert.confidence = 0.92;
  alert.explanation = std::string(to_string(event.kind)) +
                      " sent to broadcast address from " + event.src + " (BSSID " +
                      event.bssid + ", reason " +
                      std::to_string(event.frame->dot11.reason_code) + ")";
  alert.recommended_action =
      "Broadcast deauth disrupts every client on the channel; locate the "
      "transmitter and verify PMF settings on the protected SSID.";
  context.emit(event, std::move(alert));
}

}  // namespace newa
