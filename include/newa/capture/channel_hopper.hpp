#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace newa {

struct HopperConfig {
  std::vector<std::string> interfaces;
  std::vector<std::uint16_t> frequencies_mhz;
  std::uint32_t dwell_ms = 250U;
  bool adaptive = false;
  bool lock_channel = false;
};

class ChannelHopper {
 public:
  explicit ChannelHopper(HopperConfig config);
  ~ChannelHopper();

  ChannelHopper(const ChannelHopper&) = delete;
  ChannelHopper& operator=(const ChannelHopper&) = delete;

  // Resolves nl80211 and records each interface's original channel.
  void open();
  void start();
  void stop() noexcept;

  // Called by the analysis thread; only affects adaptive dwell time.
  void note_activity(std::uint16_t frequency_mhz, std::uint32_t frames) noexcept;

  static bool is_monitor_interface(const std::string& interface, std::string* error);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace newa
