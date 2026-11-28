#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "newa/alert/alert_manager.hpp"
#include "newa/alert/evidence.hpp"
#include "newa/alert/rules.hpp"
#include "newa/baseline/baseline.hpp"
#include "newa/detect/detector.hpp"
#include "newa/output/output.hpp"
#include "newa/trust/trust_score.hpp"

namespace newa {

// Owns the baseline, detectors, alert policy and output sinks. Single analysis
// thread; capture threads feed it through bounded SPSC rings in main().
class Pipeline {
 public:
  Pipeline(Baseline baseline, DetectorConfig detector_config, AlertPolicy policy,
           std::string client_salt, EvidenceConfig evidence = EvidenceConfig{},
           RuleSet rules = RuleSet{});
  Pipeline(const Pipeline&) = delete;
  Pipeline& operator=(const Pipeline&) = delete;

  void add_output(std::shared_ptr<IOutput> output);
  void process(const Frame& frame, std::uint64_t now_ms,
               ByteView captured_bytes = ByteView{});
  void on_stats(const std::vector<InterfaceStats>& stats);
  void tick(std::uint64_t now_ms);

  void update_runtime(const DetectorConfig& detector_config, const AlertPolicy& policy,
                      const RuleSet& rules, std::string_view client_salt, bool raw_macs,
                      const EvidenceConfig& evidence);

  AlertManager& alerts() noexcept { return alerts_; }
  const Baseline& baseline() const noexcept { return baseline_; }
  const BaselineView& baseline_view() const noexcept { return view_; }
  const TrustScorer& trust() const noexcept { return trust_; }
  const EvidenceRing& evidence() const noexcept { return *evidence_; }

 private:
  void rebuild_detectors();
  void install_enricher();
  void enrich(Alert& alert);

  Baseline baseline_;
  BaselineView view_;
  DetectorConfig detector_config_;
  AlertPolicy policy_;
  AlertManager alerts_;
  std::vector<DetectorPtr> detectors_;
  std::vector<std::shared_ptr<IOutput>> outputs_;
  std::string client_salt_;
  bool raw_macs_ = false;
  std::uint16_t frame_link_type_ = 127U;
  EvidenceConfig evidence_config_;
  std::unique_ptr<EvidenceRing> evidence_;
  TrustScorer trust_;
};

}  // namespace newa
