#include "newa/app/pipeline.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace newa {

Pipeline::Pipeline(Baseline baseline, DetectorConfig detector_config, AlertPolicy policy,
                   std::string client_salt)
    : baseline_(std::move(baseline)),
      view_(baseline_),
      detector_config_(detector_config),
      alerts_(policy),
      client_salt_(std::move(client_salt)) {
  detectors_ = make_default_detectors();
}

void Pipeline::add_output(std::shared_ptr<IOutput> output) {
  if (output) {
    alerts_.add_sink(std::make_shared<AlertSinkAdapter>(output));
    outputs_.push_back(std::move(output));
  }
}

void Pipeline::process(const Frame& frame, std::uint64_t now_ms) {
  for (const auto& output : outputs_) {
    output->on_frame(frame);
  }
  const FrameEvent event = make_frame_event(frame, client_salt_, now_ms);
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

}  // namespace newa
