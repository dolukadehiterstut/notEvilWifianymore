#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "newa/core/bytes.hpp"
#include "newa/core/types.hpp"

namespace newa {

struct FrameControl {
  std::uint8_t version = 0;
  std::uint8_t type = 0;
  std::uint8_t subtype = 0;
  bool to_ds = false;
  bool from_ds = false;
  bool more_fragments = false;
  bool retry = false;
  bool power_management = false;
  bool more_data = false;
  bool protected_frame = false;
  bool order = false;
};

struct Dot11Frame {
  FrameControl control;
  MacAddress address1{};
  MacAddress address2{};
  MacAddress address3{};
  MacAddress address4{};
  std::uint16_t sequence = 0;
  std::uint16_t fragment = 0;
  std::uint16_t reason_code = 0;
  std::uint16_t status_code = 0;
  std::uint16_t beacon_interval = 0;
  std::uint16_t capabilities = 0;
  std::uint64_t timestamp = 0;
  std::size_t header_length = 0;
  std::size_t fixed_length = 0;
  ByteView body;
};

bool parse_dot11(ByteView frame, Dot11Frame& out, std::string* error = nullptr) noexcept;

FrameKind classify_frame(const Dot11Frame& frame) noexcept;
bool is_management(const Dot11Frame& frame) noexcept;
const char* subtype_name(std::uint8_t type, std::uint8_t subtype) noexcept;

namespace dot11_subtype {
constexpr std::uint8_t kAssociationRequest = 0U;
constexpr std::uint8_t kAssociationResponse = 1U;
constexpr std::uint8_t kReassociationRequest = 2U;
constexpr std::uint8_t kReassociationResponse = 3U;
constexpr std::uint8_t kProbeRequest = 4U;
constexpr std::uint8_t kProbeResponse = 5U;
constexpr std::uint8_t kBeacon = 8U;
constexpr std::uint8_t kDisassociation = 10U;
constexpr std::uint8_t kAuthentication = 11U;
constexpr std::uint8_t kDeauthentication = 12U;
constexpr std::uint8_t kAction = 13U;
}  // namespace dot11_subtype

}  // namespace newa
