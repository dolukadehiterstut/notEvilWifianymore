#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include "newa/core/bytes.hpp"

namespace newa {

struct RadiotapInfo {
  std::uint16_t version = 0;
  std::uint16_t length = 0;
  std::uint64_t tsft = 0;
  std::uint16_t channel_frequency_mhz = 0;
  std::uint16_t channel_flags = 0;
  std::int8_t signal_dbm = -128;
  std::int8_t noise_dbm = -128;
  std::uint8_t rate_500kbps = 0;
  std::uint8_t antenna = 0;
  std::uint16_t rx_flags = 0;
  std::uint8_t flags = 0;
  bool has_tsft = false;
  bool has_signal = false;
  bool has_noise = false;
  bool has_channel = false;
  bool has_rate = false;
  bool has_rx_flags = false;
  bool fcs_appended = false;
  bool bad_fcs = false;
  bool short_preamble = false;
};

// Parses the radiotap header. On success, out.length is the total header size
// and out contains only fields this build understands. An unrecognised present
// field is rejected (with err populated) rather than guessed at.
bool parse_radiotap(ByteView bytes, RadiotapInfo& out, std::string* error = nullptr) noexcept;

namespace radiotap_bits {
constexpr std::uint8_t kFlagsFcs = 0x10U;
constexpr std::uint8_t kFlagsShortPreamble = 0x02U;
constexpr std::uint16_t kRxBadFcs = 0x0010U;
constexpr std::uint16_t kChannelOfdm = 0x00c0U;
constexpr std::uint32_t kExt = 0x80000000U;
}  // namespace radiotap_bits

}  // namespace newa
