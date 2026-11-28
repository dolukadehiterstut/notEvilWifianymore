#pragma once

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <map>
#include <mutex>
#include <string>

#include "newa/core/types.hpp"
#include "newa/output/output.hpp"

namespace newa {

class ConsoleOutput final : public IOutput {
 public:
  explicit ConsoleOutput(bool enable_color = true, bool use_stderr = false);

  void on_alert(const Alert& alert) override;
  void on_frame(const Frame& frame) override;
  void on_stats(const std::vector<InterfaceStats>& stats) override;
  void flush() override;

  void render(std::uint64_t now_ms);

 private:
  std::ostream& stream() const noexcept;

  struct AccessPointRow {
    std::string ssid;
    std::uint8_t channel = 0;
    std::int8_t rssi_dbm = -128;
    std::uint64_t frames = 0;
    std::uint64_t last_seen_ms = 0;
  };

  mutable std::mutex mutex_;
  std::map<MacAddress, AccessPointRow> access_points_;
  std::uint64_t alert_count_ = 0;
  std::uint64_t last_render_ms_ = 0;
  bool color_;
  bool use_stderr_;
};

}  // namespace newa
