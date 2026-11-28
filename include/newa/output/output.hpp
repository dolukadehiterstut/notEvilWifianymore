#pragma once

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "newa/alert/alert.hpp"
#include "newa/alert/alert_manager.hpp"
#include "newa/capture/capture.hpp"
#include "newa/parse/frame.hpp"

namespace newa {

class IOutput {
 public:
  virtual ~IOutput() = default;
  virtual void on_alert(const Alert& alert) = 0;
  virtual void on_frame(const Frame& frame) { (void)frame; }
  virtual void on_stats(const std::vector<InterfaceStats>& stats) {
    (void)stats;
  }
  virtual void flush() {}
};

class AlertSinkAdapter final : public AlertSink {
 public:
  explicit AlertSinkAdapter(std::shared_ptr<IOutput> output) : output_(std::move(output)) {}

  void on_alert(const Alert& alert) override {
    if (output_) {
      output_->on_alert(alert);
      output_->flush();
    }
  }

 private:
  std::shared_ptr<IOutput> output_;
};

const char* severity_color(Severity severity) noexcept;
const char* color_reset() noexcept;

}  // namespace newa
