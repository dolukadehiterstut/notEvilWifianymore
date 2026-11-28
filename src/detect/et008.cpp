#include "newa/detect/et008.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace newa {

std::string_view Et008Detector::id() const noexcept { return "ET-008"; }

std::string_view Et008Detector::description() const noexcept {
  return "Beacon flood: many unique BSSIDs or SSIDs";
}

std::size_t Et008Detector::count_prefix(std::string_view prefix, std::uint64_t now_ms,
                                        std::uint64_t window) noexcept {
  std::size_t count = 0U;
  for (const auto& [key, entry] : entries_.entries()) {
    if (key.compare(0U, prefix.size(), prefix) != 0) {
      continue;
    }
    if (now_ms >= entry.last_seen && now_ms - entry.last_seen < window) {
      ++count;
    }
  }
  return count;
}

void Et008Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr || event.kind != FrameKind::Beacon) {
    return;
  }
  const std::uint64_t window = context.config().beacon_flood_window_ms;
  entries_.touch("b:" + event.bssid, event.now_ms);
  if (!event.ssid.empty()) {
    entries_.touch("s:" + event.ssid, event.now_ms);
  }
  const std::size_t unique_bssids = count_prefix("b:", event.now_ms, window);
  const std::size_t unique_ssids = count_prefix("s:", event.now_ms, window);
  const bool flooded = unique_bssids >= context.config().beacon_flood_bssids ||
                       unique_ssids >= context.config().beacon_flood_ssids;
  if (!flooded || (has_alert_ && event.now_ms >= last_alert_ &&
                   event.now_ms - last_alert_ < window)) {
    return;
  }
  has_alert_ = true;
  last_alert_ = event.now_ms;
  Alert alert;
  alert.rule = std::string(id());
  alert.severity = Severity::High;
  alert.confidence = 0.83;
  alert.explanation = "Observed " + std::to_string(unique_bssids) +
                      " unique BSSIDs and " + std::to_string(unique_ssids) +
                      " unique SSIDs within " + std::to_string(window) + " ms";
  alert.recommended_action =
      "Check for a beacon-flooding device; use channel and OUI evidence to "
      "isolate the source.";
  context.emit(event, std::move(alert));
}

void Et008Detector::on_tick(std::uint64_t now_ms, DetectorContext& context) {
  entries_.prune(now_ms, context.config().beacon_flood_window_ms * 2U,
                 context.config().prune_batch);
}

}  // namespace newa
