#include "newa/detect/et006.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace newa {

std::string_view Et006Detector::id() const noexcept { return "ET-006"; }

std::string_view Et006Detector::description() const noexcept {
  return "KARMA/MANA: one BSSID answers probes for many SSIDs";
}

void Et006Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr || event.kind != FrameKind::ProbeResponse ||
      event.ssid.empty()) {
    return;
  }
  ProbeState& state = probes_.touch(event.bssid, event.now_ms).value;
  const std::uint64_t window = context.config().karma_window_ms;
  for (auto it = state.ssids.begin(); it != state.ssids.end();) {
    if (event.now_ms >= it->second && event.now_ms - it->second >= window) {
      it = state.ssids.erase(it);
    } else {
      ++it;
    }
  }
  state.ssids[event.ssid] = event.now_ms;
  if (state.ssids.size() < context.config().karma_ssid_threshold) {
    return;
  }
  if (state.has_alert && event.now_ms >= state.last_alert &&
      event.now_ms - state.last_alert < window) {
    return;
  }
  state.has_alert = true;
  state.last_alert = event.now_ms;
  Alert alert;
  alert.rule = std::string(id());
  alert.severity = Severity::High;
  alert.confidence = 0.82;
  alert.explanation = "BSSID " + event.bssid + " answered probes for " +
                      std::to_string(state.ssids.size()) + " distinct SSIDs in " +
                      std::to_string(window) + " ms";
  alert.recommended_action =
      "A KARMA-style AP responds to any probe. Confirm whether this is an "
      "intentional mesh or hotspot deployment before escalation.";
  context.emit(event, std::move(alert));
}

void Et006Detector::on_tick(std::uint64_t now_ms, DetectorContext& context) {
  probes_.prune(now_ms, context.config().karma_window_ms * 2U,
                context.config().prune_batch);
}

}  // namespace newa
