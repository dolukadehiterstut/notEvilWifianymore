#include "newa/detect/et004.hpp"

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace newa {

std::string_view Et004Detector::id() const noexcept { return "ET-004"; }

std::string_view Et004Detector::description() const noexcept {
  return "Beacon fingerprint mismatch for a known BSSID";
}

void Et004Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr || event.kind != FrameKind::Beacon || !event.frame->has_ies) {
    return;
  }
  const ApBaseline* ap = context.baseline().find_ap(event.frame->dot11.address2);
  if (ap == nullptr || ap->fingerprint == event.frame->ies.fingerprint) {
    return;
  }
  const std::vector<std::string> differences =
      fingerprint_diff(ap->features, event.frame->ies.features);
  if (differences.empty()) {
    return;
  }
  std::string explanation = "Beacon fingerprint changed for " + event.bssid + ": ";
  const std::size_t limit = std::min<std::size_t>(5U, differences.size());
  for (std::size_t i = 0; i < limit; ++i) {
    if (i != 0U) {
      explanation += "; ";
    }
    explanation += differences[i];
  }
  if (differences.size() > limit) {
    explanation += "; +" + std::to_string(differences.size() - limit) + " more";
  }
  Alert alert;
  alert.rule = std::string(id());
  alert.severity = differences.size() >= 3U ? Severity::High : Severity::Medium;
  alert.confidence = differences.size() >= 3U ? 0.85 : 0.7;
  alert.explanation = std::move(explanation);
  alert.recommended_action =
      "A firmware change can alter IEs; if unexpected, treat as a cloned BSSID "
      "with different hardware or configuration.";
  context.emit(event, std::move(alert));
}

}  // namespace newa
