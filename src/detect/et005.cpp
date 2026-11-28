#include "newa/detect/et005.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace newa {

std::string_view Et005Detector::id() const noexcept { return "ET-005"; }

std::string_view Et005Detector::description() const noexcept {
  return "Sequence-number anomaly for one BSSID (cloning)";
}

void Et005Detector::on_frame(const FrameEvent& event, DetectorContext& context) {
  if (event.frame == nullptr ||
      (event.kind != FrameKind::Beacon && event.kind != FrameKind::ProbeResponse)) {
    return;
  }
  SequenceState& entry = sequences_.touch(event.bssid, event.now_ms).value;
  const std::uint16_t sequence = event.frame->dot11.sequence;
  if (entry.have_last) {
    const int delta = static_cast<int>(sequence) - static_cast<int>(entry.last);
    const int limit = static_cast<int>(context.config().sequence_backstep_threshold);
    const bool discontinuity = delta < -limit || delta > (4096 - limit);
    if (discontinuity) {
      if (entry.anomalies == 0U) {
        entry.first_anomaly = event.now_ms;
      }
      ++entry.anomalies;
      if (entry.anomalies >= context.config().sequence_anomaly_count &&
          event.now_ms >= entry.first_anomaly &&
          event.now_ms - entry.first_anomaly <= context.config().sequence_window_ms) {
        Alert alert;
        alert.rule = std::string(id());
        alert.severity = Severity::High;
        alert.confidence = 0.80;
        alert.explanation =
            "BSSID " + event.bssid + " produced " + std::to_string(entry.anomalies) +
            " sequence discontinuities in " +
            std::to_string(event.now_ms - entry.first_anomaly) + " ms (last " +
            std::to_string(entry.last) + " -> " + std::to_string(sequence) + ")";
        alert.recommended_action =
            "Compare beacon TSF and fingerprint: interleaved counters commonly mean "
            "two radios are claiming the same BSSID.";
        context.emit(event, std::move(alert));
        entry.anomalies = 0U;
        entry.first_anomaly = event.now_ms;
      }
    }
  }
  entry.last = sequence;
  entry.have_last = true;
}

void Et005Detector::on_tick(std::uint64_t now_ms, DetectorContext& context) {
  sequences_.prune(now_ms, context.config().sequence_window_ms * 2U,
                   context.config().prune_batch);
}

}  // namespace newa
