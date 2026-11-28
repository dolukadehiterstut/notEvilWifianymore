#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "newa/alert/alert_manager.hpp"
#include "newa/baseline/baseline.hpp"
#include "newa/detect/detector.hpp"
#include "newa/output/output.hpp"

namespace newa {

// Owns the baseline, detectors, alert policy and output sinks. Single analysis
// thread; capture threads feed it through bounded SPSC rings in main().
class Pipeline {
 public:
  Pipeline(Baseline baseline, DetectorConfig detector_config, AlertPolicy policy,
           std::string client_salt);
  Pipeline(const Pipeline&) = delete;
  Pipeline& operator=(const Pipeline&) = delete;

  void add_output(std::shared_ptr<IOutput> output);
  void process(const Frame& frame, std::uint64_t now_ms);
  void on_stats(const std::vector<InterfaceStats>& stats);
  void tick(std::uint64_t now_ms);

  AlertManager& alerts() noexcept { return alerts_; }
  const Baseline& baseline() const noexcept { return baseline_; }
  const BaselineView& baseline_view() const noexcept { return view_; }

 private:
  Baseline baseline_;
  BaselineView view_;
  DetectorConfig detector_config_;
  AlertManager alerts_;
  std::vector<DetectorPtr> detectors_;
  std::vector<std::shared_ptr<IOutput>> outputs_;
  std::string client_salt_;
};

}  // namespace newa
