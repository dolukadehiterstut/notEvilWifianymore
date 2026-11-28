#include "newa/parse/radiotap.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>

namespace newa {
namespace {

constexpr std::size_t kAlign8 = 8U;
constexpr std::size_t kAlign4 = 4U;
constexpr std::size_t kAlign2 = 2U;
constexpr std::size_t kAlign1 = 1U;

std::size_t align_up(std::size_t offset, std::size_t alignment) noexcept {
  if (alignment <= 1U) {
    return offset;
  }
  const std::size_t remainder = offset % alignment;
  return remainder == 0U ? offset : offset + (alignment - remainder);
}

bool present(const std::array<std::uint32_t, 4>& words, unsigned int index) noexcept {
  if (index >= 128U) {
    return false;
  }
  const std::size_t word = static_cast<std::size_t>(index) / 32U;
  const std::uint32_t mask = 1U << (static_cast<unsigned int>(index) % 32U);
  return (words[word] & mask) != 0U;
}

void set_error(std::string* error, const char* message) noexcept {
  if (error != nullptr) {
    *error = message;
  }
}

// Returns false for fields whose layout is not implemented; we never guess a
// field length because that would desynchronise the rest of the header.
bool consume_field(ByteView bytes, std::size_t& offset, std::size_t limit,
                   unsigned int index, RadiotapInfo& out) noexcept {
  std::size_t alignment = kAlign1;
  std::size_t size = 0U;
  switch (index) {
    case 0:  alignment = kAlign8; size = 8U; break;   // TSFT
    case 1:  alignment = kAlign1; size = 1U; break;   // Flags
    case 2:  alignment = kAlign1; size = 1U; break;   // Rate
    case 3:  alignment = kAlign2; size = 4U; break;   // Channel + flags
    case 4:  alignment = kAlign2; size = 2U; break;   // FHSS
    case 5:  alignment = kAlign1; size = 1U; break;   // dBm signal
    case 6:  alignment = kAlign1; size = 1U; break;   // dBm noise
    case 7:  alignment = kAlign2; size = 2U; break;   // Lock quality
    case 8:  alignment = kAlign2; size = 2U; break;   // TX attenuation
    case 9:  alignment = kAlign2; size = 2U; break;   // dB TX attenuation
    case 10: alignment = kAlign1; size = 1U; break;   // dBm TX power
    case 11: alignment = kAlign1; size = 1U; break;   // Antenna
    case 12: alignment = kAlign1; size = 1U; break;   // dB antenna signal
    case 13: alignment = kAlign1; size = 1U; break;   // dB antenna noise
    case 14: alignment = kAlign2; size = 2U; break;   // RX flags
    case 15: alignment = kAlign2; size = 2U; break;   // TX flags
    case 16: alignment = kAlign1; size = 1U; break;   // RTS retries
    case 17: alignment = kAlign1; size = 1U; break;   // Data retries
    case 18: alignment = kAlign4; size = 8U; break;   // XChannel
    case 19: alignment = kAlign1; size = 3U; break;   // MCS
    case 20: alignment = kAlign4; size = 8U; break;   // AMPDU status
    case 21: alignment = kAlign2; size = 12U; break;  // VHT
    case 22: alignment = kAlign8; size = 12U; break;  // Timestamp
    case 23: alignment = kAlign2; size = 12U; break;  // HE
    case 24: alignment = kAlign2; size = 6U; break;   // HE-MU
    case 25: alignment = kAlign2; size = 12U; break;  // HE-MU-other-user
    case 26: alignment = kAlign2; size = 6U; break;   // HE-MU-other-user-info
    case 27: return false;                            // Radiotap namespace
    case 28: return false;                            // Vendor namespace
    case 29: return false;                            // TLV fields
    default: return false;
  }

  offset = align_up(offset, alignment);
  if (offset > limit || !bytes.has(offset, size) || offset + size > limit) {
    return false;
  }

  switch (index) {
    case 0:
      out.tsft = bytes.u64le(offset);
      out.has_tsft = true;
      break;
    case 1:
      out.flags = bytes.u8(offset);
      out.fcs_appended = (out.flags & radiotap_bits::kFlagsFcs) != 0U;
      out.short_preamble = (out.flags & radiotap_bits::kFlagsShortPreamble) != 0U;
      break;
    case 2:
      out.rate_500kbps = bytes.u8(offset);
      out.has_rate = true;
      break;
    case 3:
      out.channel_frequency_mhz = bytes.u16le(offset);
      out.channel_flags = bytes.u16le(offset + 2U);
      out.has_channel = true;
      break;
    case 5:
      out.signal_dbm = bytes.i8(offset);
      out.has_signal = true;
      break;
    case 6:
      out.noise_dbm = bytes.i8(offset);
      out.has_noise = true;
      break;
    case 11:
      out.antenna = bytes.u8(offset);
      break;
    case 14:
      out.rx_flags = bytes.u16le(offset);
      out.has_rx_flags = true;
      out.bad_fcs = (out.rx_flags & radiotap_bits::kRxBadFcs) != 0U;
      break;
    default:
      break;
  }
  offset += size;
  return true;
}

}  // namespace

bool parse_radiotap(ByteView bytes, RadiotapInfo& out, std::string* error) noexcept {
  out = RadiotapInfo{};
  if (!bytes.has(0U, 8U)) {
    set_error(error, "radiotap header truncated");
    return false;
  }
  const std::uint16_t length = bytes.u16le(2U);
  if (bytes.u8(0U) != 0U) {
    set_error(error, "unsupported radiotap version");
    return false;
  }
  if (length < 8U || !bytes.has(0U, length)) {
    set_error(error, "invalid radiotap it_len");
    return false;
  }

  std::array<std::uint32_t, 4> words{};
  words[0] = bytes.u32le(4U);
  std::size_t cursor = 8U;
  if ((words[0] & radiotap_bits::kExt) != 0U) {
    if (!bytes.has(cursor, 4U) || cursor + 4U > length) {
      set_error(error, "truncated extended presence bitmap");
      return false;
    }
    words[1] = bytes.u32le(cursor);
    cursor += 4U;
    if ((words[1] & radiotap_bits::kExt) != 0U) {
      if (!bytes.has(cursor, 4U) || cursor + 4U > length) {
        set_error(error, "truncated second extended presence bitmap");
        return false;
      }
      words[2] = bytes.u32le(cursor);
      cursor += 4U;
      if ((words[2] & radiotap_bits::kExt) != 0U) {
        if (!bytes.has(cursor, 4U) || cursor + 4U > length) {
          set_error(error, "truncated third extended presence bitmap");
          return false;
        }
        words[3] = bytes.u32le(cursor);
        cursor += 4U;
      }
    }
  }

  for (unsigned int index = 0; index < 128U; ++index) {
    // Bit 31 of every presence word is the chained-bitmap marker, not a field.
    if (index == 31U || index == 63U || index == 95U || index == 127U) {
      continue;
    }
    if (!present(words, index)) {
      continue;
    }
    if (!consume_field(bytes, cursor, length, index, out)) {
      set_error(error, "unsupported or truncated radiotap field");
      return false;
    }
  }

  out.version = 0U;
  out.length = length;
  return true;
}

}  // namespace newa
