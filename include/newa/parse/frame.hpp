#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "newa/core/bytes.hpp"
#include "newa/core/types.hpp"
#include "newa/parse/dot11.hpp"
#include "newa/parse/ies.hpp"
#include "newa/parse/radiotap.hpp"

namespace newa {

struct CaptureMeta {
  std::uint32_t interface_index = 0;
  std::string interface_name;
  std::uint64_t timestamp_us = 0;
  std::uint16_t link_type = 127U;  // DLT_IEEE802_11_RADIOTAP by default
};

struct Frame {
  CaptureMeta meta;
  RadiotapInfo radio;
  Dot11Frame dot11;
  ApIes ies;
  bool has_ies = false;
  FrameKind kind = FrameKind::Other;
  std::int8_t rssi_dbm = -128;
  std::uint16_t channel_frequency_mhz = 0;

  std::string ssid() const;
  ChannelInfo channel() const noexcept;
};

// Returns false for malformed, truncated or FCS-bad frames. 'error' receives a
// short reason used by counters and debug logging; it is never used for alerts.
bool parse_frame(ByteView packet, const CaptureMeta& meta, Frame& out,
                 std::string* error = nullptr) noexcept;

}  // namespace newa
