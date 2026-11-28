#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "newa/core/spsc.hpp"
#include "newa/core/types.hpp"

namespace newa {

constexpr std::size_t kMaxPacketBytes = 4096U;

struct RawPacket {
  std::array<std::uint8_t, kMaxPacketBytes> data{};
  std::uint32_t size = 0;
  std::uint32_t interface_index = 0;
  std::uint64_t timestamp_us = 0;
  std::uint16_t link_type = 127U;
  std::array<char, 32> interface_name{};
  std::uint8_t interface_name_length = 0;

  std::string interface() const noexcept {
    return std::string(interface_name.data(), interface_name_length);
  }
};

struct CaptureConfig {
  std::vector<std::string> interfaces;
  std::size_t ring_capacity = 2048U;
  int snap_length = static_cast<int>(kMaxPacketBytes);
  int read_timeout_ms = 100;
};

struct InterfaceStats {
  std::string name;
  ParseCounters counters;
  std::uint64_t ring_drops = 0;
};

// Opens every capture handle before start(), so main() can drop privileges
// between open() and start(). Destruction joins all threads and closes handles.
class CaptureManager {
 public:
  explicit CaptureManager(CaptureConfig config);
  ~CaptureManager();

  CaptureManager(const CaptureManager&) = delete;
  CaptureManager& operator=(const CaptureManager&) = delete;

  void open();
  void start();
  void stop() noexcept;
  void note_parsed(std::uint32_t interface_index) noexcept;
  void note_malformed(std::uint32_t interface_index) noexcept;

  bool pop(RawPacket& packet) noexcept;
  std::vector<InterfaceStats> stats() const noexcept;
  std::size_t interface_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

std::string monitor_mode_instructions(std::string_view interface);

}  // namespace newa
