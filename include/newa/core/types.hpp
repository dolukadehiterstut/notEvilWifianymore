#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "newa/core/bytes.hpp"

namespace newa {

enum class Band : std::uint8_t { Unknown = 0, Band2_4 = 1, Band5 = 2, Band6 = 3 };

enum class Severity : std::uint8_t { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 };

enum class FrameKind : std::uint8_t {
  Other = 0,
  Beacon,
  ProbeRequest,
  ProbeResponse,
  AssociationRequest,
  AssociationResponse,
  ReassociationRequest,
  ReassociationResponse,
  Authentication,
  Deauthentication,
  Disassociation,
  Action,
  Data,
  Control
};

struct MacAddress {
  std::array<std::uint8_t, 6> bytes{};

  bool operator==(const MacAddress& other) const noexcept { return bytes == other.bytes; }
  bool operator!=(const MacAddress& other) const noexcept { return !(*this == other); }
  bool operator<(const MacAddress& other) const noexcept { return bytes < other.bytes; }
};

struct MacHash {
  std::size_t operator()(const MacAddress& mac) const noexcept {
    std::size_t value = 1469598103934665603ULL;
    for (const std::uint8_t byte : mac.bytes) {
      value ^= static_cast<std::size_t>(byte);
      value *= 1099511628211ULL;
    }
    return value;
  }
};

bool parse_mac(std::string_view text, MacAddress& out) noexcept;
std::string to_string(const MacAddress& mac);
bool is_broadcast(const MacAddress& mac) noexcept;
bool is_multicast(const MacAddress& mac) noexcept;
bool is_locally_administered(const MacAddress& mac) noexcept;
bool is_group_addressed(const MacAddress& mac) noexcept;

std::string_view to_string(Severity severity) noexcept;
bool severity_from_string(std::string_view text, Severity& out) noexcept;
std::string_view to_string(Band band) noexcept;
std::string_view to_string(FrameKind kind) noexcept;

struct ChannelInfo {
  std::uint16_t frequency_mhz = 0;
  std::uint8_t number = 0;
  Band band = Band::Unknown;
};

ChannelInfo channel_from_frequency(std::uint16_t frequency_mhz) noexcept;
std::uint16_t frequency_from_channel(std::uint8_t number, Band band) noexcept;
bool band_from_string(std::string_view text, Band& out) noexcept;
std::vector<std::uint16_t> channel_frequencies(Band band);

// Coarse but stable description of the security posture advertised by an AP.
enum class SecurityMode : std::uint8_t {
  Open = 0,
  Wpa = 1,
  Wpa2 = 2,
  Wpa3 = 3,
  Transition = 4,
  Owe = 5,
  Unknown = 6
};

std::string_view to_string(SecurityMode mode) noexcept;

struct ParseCounters {
  std::uint64_t seen = 0;
  std::uint64_t parsed = 0;
  std::uint64_t dropped = 0;
  std::uint64_t malformed = 0;
};

}  // namespace newa
