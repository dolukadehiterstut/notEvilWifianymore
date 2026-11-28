#include "newa/detect/et002.hpp"

#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace newa {

std::string_view Et002Detector::id() const noexcept { return "ET-002"; }

std::string_view Et002Detector::description() const noexcept {
  return "Same SSID with different security or transition mode";
}

SecurityMode Et002Detector::security_from_string(const std::string& text) noexcept {
  if (text == "open") return SecurityMode::Open;
  if (text == "WPA") return SecurityMode::Wpa;
  if (text == "WPA2") return SecurityMode::Wpa2;
  if (text == "WPA3") return SecurityMode::Wpa3;
  if (text == "WPA2/WPA3") return SecurityMode::Transition;
  if (text == "OWE") return SecurityMode::Owe;
  return SecurityMode::Unknown;
}

unsigned int Et002Detector::rank(SecurityMode mode) noexcept {
  switch (mode) {
    case SecurityMode::Open: return 0U;
    case SecurityMode::Wpa: return 1U;
    case SecurityMode::Wpa2: return 2U;
    case SecurityMode::Wpa3:
    case SecurityMode::Transition:
    case SecurityMode::Owe: return 3U;
    case SecurityMode::Unknown: break;
  }
  return 2U;
}

void Et002Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr ||
      (event.kind != FrameKind::Beacon && event.kind != FrameKind::ProbeResponse) ||
      event.ssid.empty()) {
    return;
  }
  const std::vector<const ApBaseline*> known = context.baseline().by_ssid(event.ssid);
  if (known.empty()) {
    return;
  }
  const SecurityMode observed = event.frame->ies.security.mode;
  for (const ApBaseline* ap : known) {
    if (ap->bssid == event.frame->dot11.address2) {
      continue;
    }
    const SecurityMode expected = security_from_string(ap->security);
    if (expected == observed || expected == SecurityMode::Unknown ||
        observed == SecurityMode::Unknown) {
      continue;
    }
    const bool downgrade = rank(observed) < rank(expected);
    const bool transition_abuse =
        observed == SecurityMode::Transition && expected != SecurityMode::Transition;
    if (!downgrade && !transition_abuse) {
      continue;
    }
    Alert alert;
    alert.rule = std::string(id());
    alert.severity = downgrade ? Severity::High : Severity::Medium;
    alert.confidence = downgrade ? 0.88 : 0.65;
    alert.explanation = "SSID '" + event.ssid + "' from " + event.bssid + " uses " +
                        std::string(to_string(observed)) + " but baseline BSSID " +
                        to_string(ap->bssid) + " uses " +
                        std::string(to_string(expected)) +
                        (downgrade ? " (security downgrade)"
                                   : " (unexpected transition mode)");
    alert.recommended_action =
        "Confirm the legitimate AP configuration; a weaker security posture on the "
        "same SSID is a classic evil-twin lure.";
    context.emit(event, std::move(alert));
    return;
  }
}

}  // namespace newa
