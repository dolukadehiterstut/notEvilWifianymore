#include "newa/detect/da005.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace newa {

std::string_view Da005Detector::id() const noexcept { return "DA-005"; }

std::string_view Da005Detector::description() const noexcept {
  return "Deauth burst then rogue AP on same SSID";
}

void Da005Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr) {
    return;
  }
  if (event.kind == FrameKind::Deauthentication ||
      event.kind == FrameKind::Disassociation) {
    if (event.bssid.empty()) {
      return;
    }
    const std::uint64_t window = context.config().deauth_window_ms;
    auto found = bursts_.find(event.bssid);
    if (found == bursts_.end()) {
      found = bursts_.emplace(event.bssid, SlidingWindow(window)).first;
    }
    found->second.add(event.now_ms);
    const std::uint32_t count = found->second.count(event.now_ms);
    if (count >= context.config().deauth_burst_threshold) {
      last_burst_[event.bssid] = event.now_ms;
    }
    return;
  }
  if ((event.kind != FrameKind::Beacon && event.kind != FrameKind::ProbeResponse) ||
      event.ssid.empty()) {
    return;
  }
  if (context.baseline().find_ap(event.frame->dot11.address2) != nullptr) {
    return;
  }

  // Deauth frames carry no SSID IE, so correlate by the BSSID they claim to
  // come from and match it against the learned APs for the observed SSID.
  std::uint64_t burst_time = 0U;
  for (const ApBaseline* ap : context.baseline().by_ssid(event.ssid)) {
    auto burst = last_burst_.find(to_string(ap->bssid));
    if (burst == last_burst_.end()) {
      continue;
    }
    if (event.now_ms >= burst->second &&
        event.now_ms - burst->second > context.config().correlation_window_ms) {
      last_burst_.erase(burst);
      continue;
    }
    burst_time = burst->second;
    last_burst_.erase(burst);
    break;
  }
  if (burst_time == 0U) {
    return;
  }

  Alert alert;
  alert.rule = std::string(id());
  alert.severity = Severity::Critical;
  alert.confidence = 0.95;
  alert.explanation =
      "Deauthentication burst against SSID '" + event.ssid + "' was followed " +
      std::to_string(event.now_ms - burst_time) + " ms later by unlearned BSSID " +
      event.bssid + " advertising the same SSID";
  alert.recommended_action =
      "Treat as an active evil-twin attack: verify the legitimate AP, warn "
      "affected clients and investigate the rogue transmitter.";
  context.emit(event, std::move(alert));
}

void Da005Detector::on_tick(std::uint64_t now_ms, DetectorContext& context) {
  for (auto it = last_burst_.begin(); it != last_burst_.end();) {
    if (now_ms >= it->second &&
        now_ms - it->second > context.config().correlation_window_ms * 2U) {
      it = last_burst_.erase(it);
    } else {
      ++it;
    }
  }
  if (bursts_.size() > context.config().maximum_tracked_entries) {
    bursts_.clear();
  }
  if (last_burst_.size() > context.config().maximum_tracked_entries) {
    last_burst_.clear();
  }
}

}  // namespace newa
