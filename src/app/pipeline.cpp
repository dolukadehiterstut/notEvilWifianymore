#include "newa/app/pipeline.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "newa/core/log.hpp"

namespace newa {

Pipeline::Pipeline(Baseline baseline, DetectorConfig detector_config, AlertPolicy policy,
                   std::string client_salt, EvidenceConfig evidence, RuleSet rules)
    : baseline_(std::move(baseline)),
      view_(baseline_),
      detector_config_(with_rule_thresholds(detector_config, rules)),
      policy_(policy),
      alerts_(policy),
      client_salt_(std::move(client_salt)),
      evidence_config_(std::move(evidence)),
      evidence_(std::make_unique<EvidenceRing>(evidence_config_)),
      trust_(view_) {
  alerts_.set_rules(std::make_shared<RuleSet>(std::move(rules)));
  rebuild_detectors();
  install_enricher();
}

void Pipeline::rebuild_detectors() {
  detectors_ = make_default_detectors();
}

void Pipeline::install_enricher() {
  alerts_.set_enricher([this](Alert& alert) { enrich(alert); });
}

void Pipeline::enrich(Alert& alert) {
  const TrustResult result = trust_.score(alert.bssid, alert.timestamp_ms);
  alert.trust_score = result.score;
  alert.explanation += " [trust " + result.factors + "]";
  trust_.note_alert(alert.bssid, alert.severity);

  if (!evidence_config_.enabled || alert.id.empty()) {
    return;
  }
  std::string error;
  alert.evidence_ref =
      evidence_->write_for_alert(alert.id, frame_link_type_, &error);
  if (!error.empty()) {
    log_warn("cannot write evidence for {}: {}", alert.id, error);
  }
}

void Pipeline::add_output(std::shared_ptr<IOutput> output) {
  if (output) {
    alerts_.add_sink(std::make_shared<AlertSinkAdapter>(output));
    outputs_.push_back(std::move(output));
  }
}

void Pipeline::process(const Frame& frame, std::uint64_t now_ms, ByteView captured_bytes) {
  frame_link_type_ = frame.meta.link_type;
  if (evidence_config_.enabled && !captured_bytes.empty()) {
    EvidenceFrame evidence_frame;
    evidence_frame.link_type = frame.meta.link_type;
    evidence_frame.timestamp_us = frame.meta.timestamp_us;
    evidence_frame.interface_name = frame.meta.interface_name;
    evidence_frame.bytes.assign(captured_bytes.begin(), captured_bytes.end());
    evidence_->record(std::move(evidence_frame));
  }

  for (const auto& output : outputs_) {
    output->on_frame(frame);
  }
  const FrameEvent event = make_frame_event(frame, client_salt_, now_ms, raw_macs_);
  if (!event.bssid.empty() &&
      (frame.kind == FrameKind::Beacon || frame.kind == FrameKind::ProbeResponse)) {
    trust_.observe(event.bssid, event.ssid, std::string(to_string(frame.ies.security.mode)),
                   frame.ies.fingerprint, frame.rssi_dbm, frame.dot11.timestamp, now_ms);
  }
  DetectorContext context(view_, detector_config_, alerts_, now_ms);
  for (const auto& detector : detectors_) {
    detector->on_frame(event, context);
  }
}

void Pipeline::on_stats(const std::vector<InterfaceStats>& stats) {
  for (const auto& output : outputs_) {
    output->on_stats(stats);
  }
}

void Pipeline::tick(std::uint64_t now_ms) {
  alerts_.tick(now_ms);
  DetectorContext context(view_, detector_config_, alerts_, now_ms);
  for (const auto& detector : detectors_) {
    detector->on_tick(now_ms, context);
  }
}

void Pipeline::update_runtime(const DetectorConfig& detector_config, const AlertPolicy& policy,
                              const RuleSet& rules, std::string_view client_salt, bool raw_macs,
                              const EvidenceConfig& evidence) {
  // Build every heap-owned replacement before committing. If an allocation
  // throws, the live pipeline keeps the previous validated configuration.
  auto replacement_rules = std::make_shared<RuleSet>(rules);
  auto replacement_evidence = std::make_unique<EvidenceRing>(evidence);
  auto replacement_detectors = make_default_detectors();
  const DetectorConfig replacement_config = with_rule_thresholds(detector_config, rules);
  std::string replacement_salt(client_salt);
  EvidenceConfig replacement_evidence_config = evidence;

  detector_config_ = replacement_config;
  policy_ = policy;
  alerts_.set_policy(policy_);
  alerts_.set_rules(std::move(replacement_rules));
  client_salt_ = std::move(replacement_salt);
  raw_macs_ = raw_macs;
  evidence_config_ = std::move(replacement_evidence_config);
  evidence_ = std::move(replacement_evidence);
  detectors_ = std::move(replacement_detectors);
}

}  // namespace newa
