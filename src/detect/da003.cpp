#include "newa/detect/da003.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <utility>

namespace newa {

std::string_view Da003Detector::id() const noexcept { return "DA-003"; }

std::string_view Da003Detector::description() const noexcept {
  return "Deauth sequence number inconsistent with beacon stream";
}

void Da003Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr) {
    return;
  }
  if ((event.kind == FrameKind::Beacon || event.kind == FrameKind::ProbeResponse) &&
      !event.bssid.empty()) {
    auto& entry = beacon_sequences_[event.bssid];
    entry = std::make_pair(event.frame->dot11.sequence, event.now_ms);
    if (beacon_sequences_.size() > context.config().maximum_tracked_entries) {
      beacon_sequences_.clear();
    }
    return;
  }
  if (event.kind != FrameKind::Deauthentication &&
      event.kind != FrameKind::Disassociation) {
    return;
  }
  const auto found = beacon_sequences_.find(event.bssid);
  if (found == beacon_sequences_.end() ||
      (event.now_ms >= found->second.second &&
       event.now_ms - found->second.second > 30000U)) {
    return;
  }
  const int delta = std::abs(static_cast<int>(event.frame->dot11.sequence) -
                             static_cast<int>(found->second.first));
  const int wrapped = std::min(delta, 4096 - delta);
  if (wrapped <= 64) {
    return;  // within wrap-around tolerance
  }
  Alert alert;
  alert.rule = std::string(id());
  alert.severity = Severity::High;
  alert.confidence = 0.78;
  alert.explanation = std::string(to_string(event.kind)) + " from BSSID " + event.bssid +
                      " uses sequence " +
                      std::to_string(event.frame->dot11.sequence) +
                      " while its beacons used " +
                      std::to_string(found->second.first) + " (delta " +
                      std::to_string(delta) + ")";
  alert.recommended_action =
      "Sequence discontinuity indicates a second radio spoofing the AP's "
      "BSSID; correlate with RSSI and TSF.";
  context.emit(event, std::move(alert));
}

}  // namespace newa
