#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "newa/alert/alert_manager.hpp"
#include "newa/baseline/baseline.hpp"
#include "newa/parse/frame.hpp"

namespace newa {

struct DetectorConfig {
  // ET detectors
  std::uint32_t karma_ssid_threshold = 6U;
  std::uint64_t karma_window_ms = 10000U;
  std::uint32_t beacon_flood_bssids = 40U;
  std::uint32_t beacon_flood_ssids = 40U;
  std::uint64_t beacon_flood_window_ms = 2000U;
  std::int8_t rssi_delta_threshold = 12;
  std::uint16_t sequence_backstep_threshold = 32U;
  std::uint8_t sequence_anomaly_count = 4U;
  std::uint64_t sequence_window_ms = 5000U;

  // DA detectors
  std::uint32_t deauth_rate_threshold = 6U;
  std::uint64_t deauth_window_ms = 1000U;
  std::uint32_t deauth_burst_threshold = 8U;
  std::uint64_t correlation_window_ms = 10000U;

  // State limits (hard memory cap)
  std::size_t maximum_tracked_entries = 4096U;
  std::size_t prune_batch = 512U;
};

struct FrameEvent {
  const Frame* frame = nullptr;
  std::uint64_t now_ms = 0;
  std::string bssid;
  std::string ssid;
  std::string src;
  std::string dst;
  std::string client_id;  // pseudonymised by default
  FrameKind kind = FrameKind::Other;
};

FrameEvent make_frame_event(const Frame& frame, std::string_view client_salt,
                            std::uint64_t now_ms, bool raw_macs = false) noexcept;

class DetectorContext {
 public:
  DetectorContext(const BaselineView& baseline, const DetectorConfig& config,
                  AlertManager& alerts, std::uint64_t now_ms) noexcept
      : baseline_(baseline), config_(config), alerts_(alerts), now_ms_(now_ms) {}

  const BaselineView& baseline() const noexcept { return baseline_; }
  const DetectorConfig& config() const noexcept { return config_; }
  std::uint64_t now_ms() const noexcept { return now_ms_; }
  void set_now_ms(std::uint64_t value) noexcept { now_ms_ = value; }

  void emit(const FrameEvent& event, Alert alert);

 private:
  const BaselineView& baseline_;
  const DetectorConfig& config_;
  AlertManager& alerts_;
  std::uint64_t now_ms_;
};

class IDetector {
 public:
  virtual ~IDetector() = default;
  virtual std::string_view id() const noexcept = 0;
  virtual std::string_view description() const noexcept = 0;
  virtual void on_frame(const FrameEvent& event, DetectorContext& context) = 0;
  virtual void on_tick(std::uint64_t now_ms, DetectorContext& context) {
    (void)now_ms;
    (void)context;
  }
};

using DetectorPtr = std::unique_ptr<IDetector>;
std::vector<DetectorPtr> make_default_detectors();

}  // namespace newa
