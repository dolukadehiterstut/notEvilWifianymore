#include "newa/detect/da001.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace newa {

std::string_view Da001Detector::id() const noexcept { return "DA-001"; }

std::string_view Da001Detector::description() const noexcept {
  return "Deauth/disassoc rate threshold per client pair and BSSID";
}

void Da001Detector::prune(std::map<std::string, SlidingWindow>& map,
                          std::uint64_t now_ms, DetectorContext& context) noexcept {
  for (auto it = map.begin(); it != map.end();) {
    const std::uint64_t oldest = it->second.oldest(now_ms);
    if (oldest == 0U || (now_ms >= oldest && now_ms - oldest >= 60000U)) {
      it = map.erase(it);
    } else {
      ++it;
    }
  }
  if (map.size() > context.config().maximum_tracked_entries) {
    map.clear();
  }
}

void Da001Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr ||
      (event.kind != FrameKind::Deauthentication &&
       event.kind != FrameKind::Disassociation)) {
    return;
  }
  const std::uint64_t window = context.config().deauth_window_ms;
  const std::uint32_t threshold = context.config().deauth_rate_threshold;
  const std::string pair_key = event.src + '\x1f' + event.dst;
  auto pair = pair_windows_.find(pair_key);
  if (pair == pair_windows_.end()) {
    pair = pair_windows_.emplace(pair_key, SlidingWindow(window)).first;
  }
  pair->second.add(event.now_ms);
  const std::uint32_t pair_count = pair->second.count(event.now_ms);

  auto bssid = bssid_windows_.find(event.bssid);
  if (bssid == bssid_windows_.end()) {
    bssid = bssid_windows_.emplace(event.bssid, SlidingWindow(window)).first;
  }
  bssid->second.add(event.now_ms);
  const std::uint32_t bssid_count = bssid->second.count(event.now_ms);

  if (pair_count < threshold && bssid_count < threshold) {
    return;
  }
  Alert alert;
  alert.rule = std::string(id());
  alert.severity = Severity::High;
  alert.confidence = 0.88;
  alert.explanation = std::string(to_string(event.kind)) + " flood from " + event.src +
                      " to " + event.dst + ": " + std::to_string(pair_count) +
                      " frames for this client pair and " +
                      std::to_string(bssid_count) + " for BSSID " + event.bssid +
                      " in " + std::to_string(window) + " ms (reason " +
                      std::to_string(event.frame->dot11.reason_code) + ")";
  alert.recommended_action =
      "Verify whether clients are being disconnected; 802.11w/PMF protects "
      "against unauthenticated management frames where supported.";
  context.emit(event, std::move(alert));
}

void Da001Detector::on_tick(std::uint64_t now_ms, DetectorContext& context) {
  prune(pair_windows_, now_ms, context);
  prune(bssid_windows_, now_ms, context);
}

}  // namespace newa
