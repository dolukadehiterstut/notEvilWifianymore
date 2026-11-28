#include "newa/detect/da004.hpp"

#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <utility>

namespace newa {

std::string_view Da004Detector::id() const noexcept { return "DA-004"; }

std::string_view Da004Detector::description() const noexcept {
  return "Repeated suspicious deauth reason codes";
}

bool Da004Detector::suspicious(std::uint16_t reason) noexcept {
  static const std::set<std::uint16_t> kCodes{1U,  2U,  3U,  4U,  5U,  6U,  7U,
                                              8U,  15U, 16U, 17U, 23U, 24U};
  return kCodes.find(reason) != kCodes.end();
}

void Da004Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr ||
      (event.kind != FrameKind::Deauthentication &&
       event.kind != FrameKind::Disassociation)) {
    return;
  }
  const std::uint16_t reason = event.frame->dot11.reason_code;
  if (!suspicious(reason)) {
    return;
  }
  const std::uint64_t window = context.config().deauth_window_ms;
  // Count all suspicious deauth frames per BSSID. Attack tools cycle through
  // several reason codes, so a per-code counter would miss the burst.
  const std::string key = event.bssid;
  auto found = reasons_.find(key);
  if (found == reasons_.end()) {
    found = reasons_.emplace(key, SlidingWindow(window)).first;
  }
  found->second.add(event.now_ms);
  const std::uint32_t count = found->second.count(event.now_ms);
  if (count < context.config().deauth_rate_threshold) {
    return;
  }
  Alert alert;
  alert.rule = std::string(id());
  alert.severity = Severity::Medium;
  alert.confidence = 0.70;
  alert.explanation = "BSSID " + event.bssid + " sent " + std::to_string(count) +
                      " suspicious deauth/disassoc frames in " +
                      std::to_string(window) + " ms (latest reason " +
                      std::to_string(reason) + ")";
  alert.recommended_action =
      "Inspect client logs for repeated disassociations; reason 1 and 6/7/8 "
      "are common in attack tooling.";
  context.emit(event, std::move(alert));
}

void Da004Detector::on_tick(std::uint64_t now_ms, DetectorContext& context) {
  for (auto it = reasons_.begin(); it != reasons_.end();) {
    const std::uint64_t oldest = it->second.oldest(now_ms);
    if (oldest == 0U || (now_ms >= oldest && now_ms - oldest >= 60000U)) {
      it = reasons_.erase(it);
    } else {
      ++it;
    }
  }
  if (reasons_.size() > context.config().maximum_tracked_entries) {
    reasons_.clear();
  }
}

}  // namespace newa
