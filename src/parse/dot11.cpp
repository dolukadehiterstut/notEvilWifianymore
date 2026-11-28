#include "newa/parse/dot11.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace newa {
namespace {

void set_error(std::string* error, const char* message) noexcept {
  if (error != nullptr) {
    *error = message;
  }
}

void read_mac(ByteView bytes, std::size_t offset, MacAddress& out) noexcept {
  for (std::size_t i = 0; i < out.bytes.size(); ++i) {
    out.bytes[i] = bytes.u8(offset + i);
  }
}

std::size_t control_header_length(std::uint8_t subtype) noexcept {
  switch (subtype) {
    case 4:   // Beamforming Report Poll
    case 12:  // CTS
    case 13:  // ACK
      return 10U;
    case 8:   // Block Ack Request
    case 9:   // Block Ack
    case 11:  // RTS
    case 14:  // CF-End
    case 15:  // CF-End + CF-Ack
      return 16U;
    case 10:  // PS-Poll
      return 10U;
    default:
      return 0U;
  }
}

std::size_t management_fixed_length(std::uint8_t subtype) noexcept {
  switch (subtype) {
    case dot11_subtype::kAssociationRequest:
    case dot11_subtype::kProbeRequest:
      return 0U;  // variable IEs only
    case dot11_subtype::kAssociationResponse:
    case dot11_subtype::kReassociationResponse:
    case dot11_subtype::kAuthentication:
      return 6U;
    case dot11_subtype::kReassociationRequest:
      return 10U;
    case dot11_subtype::kProbeResponse:
    case dot11_subtype::kBeacon:
      return 12U;
    case dot11_subtype::kDisassociation:
    case dot11_subtype::kDeauthentication:
      return 2U;
    case dot11_subtype::kAction:
      return 2U;
    default:
      return 0U;
  }
}

}  // namespace

bool parse_dot11(ByteView frame, Dot11Frame& out, std::string* error) noexcept {
  out = Dot11Frame{};
  if (!frame.has(0U, 2U)) {
    set_error(error, "802.11 frame too short");
    return false;
  }

  const std::uint8_t first = frame.u8(0U);
  const std::uint8_t second = frame.u8(1U);
  out.control.version = static_cast<std::uint8_t>(first & 0x03U);
  out.control.type = static_cast<std::uint8_t>((first >> 2U) & 0x03U);
  out.control.subtype = static_cast<std::uint8_t>((first >> 4U) & 0x0fU);
  out.control.to_ds = (second & 0x01U) != 0U;
  out.control.from_ds = (second & 0x02U) != 0U;
  out.control.more_fragments = (second & 0x04U) != 0U;
  out.control.retry = (second & 0x08U) != 0U;
  out.control.power_management = (second & 0x10U) != 0U;
  out.control.more_data = (second & 0x20U) != 0U;
  out.control.protected_frame = (second & 0x40U) != 0U;
  out.control.order = (second & 0x80U) != 0U;

  if (out.control.version != 0U) {
    set_error(error, "unsupported 802.11 protocol version");
    return false;
  }

  std::size_t header_length = 0U;
  switch (out.control.type) {
    case 0:  // Management
      header_length = 24U;
      break;
    case 1:  // Control
      header_length = control_header_length(out.control.subtype);
      if (header_length == 0U) {
        set_error(error, "unsupported 802.11 control subtype");
        return false;
      }
      break;
    case 2:  // Data
      header_length = (out.control.to_ds && out.control.from_ds) ? 30U : 24U;
      break;
    default:
      set_error(error, "unsupported 802.11 frame type");
      return false;
  }

  if (!frame.has(0U, header_length)) {
    set_error(error, "truncated 802.11 MAC header");
    return false;
  }
  // Frame Control (2) + Duration/ID (2) precede the address fields.
  read_mac(frame, 4U, out.address1);
  if (header_length >= 16U) {
    read_mac(frame, 10U, out.address2);
  }
  if (header_length >= 24U) {
    read_mac(frame, 16U, out.address3);
  }
  if (header_length == 30U) {
    read_mac(frame, 24U, out.address4);
  }

  out.header_length = header_length;
  std::size_t cursor = header_length;
  if (out.control.type == 0U || out.control.type == 2U) {
    const std::size_t sequence_offset = 22U;
    if (!frame.has(sequence_offset, 2U)) {
      set_error(error, "truncated sequence control");
      return false;
    }
    const std::uint16_t sequence = frame.u16le(sequence_offset);
    out.fragment = static_cast<std::uint16_t>(sequence & 0x0fU);
    out.sequence = static_cast<std::uint16_t>(sequence >> 4U);
  }

  if (out.control.type == 0U) {
    const std::size_t fixed = management_fixed_length(out.control.subtype);
    if (!frame.has(cursor, fixed)) {
      set_error(error, "truncated management frame body");
      return false;
    }
    switch (out.control.subtype) {
      case dot11_subtype::kBeacon:
      case dot11_subtype::kProbeResponse:
        out.timestamp = frame.u64le(cursor);
        out.beacon_interval = frame.u16le(cursor + 8U);
        out.capabilities = frame.u16le(cursor + 10U);
        break;
      case dot11_subtype::kDeauthentication:
      case dot11_subtype::kDisassociation:
        out.reason_code = frame.u16le(cursor);
        break;
      case dot11_subtype::kAssociationResponse:
      case dot11_subtype::kReassociationResponse:
      case dot11_subtype::kAuthentication:
        out.status_code = frame.u16le(cursor + 2U);
        break;
      default:
        break;
    }
    out.fixed_length = fixed;
    cursor += fixed;
  }
  out.body = frame.subview(cursor, frame.size() - cursor);
  return true;
}

FrameKind classify_frame(const Dot11Frame& frame) noexcept {
  if (frame.control.type != 0U) {
    if (frame.control.type == 1U) {
      return FrameKind::Control;
    }
    return FrameKind::Data;
  }
  switch (frame.control.subtype) {
    case dot11_subtype::kAssociationRequest: return FrameKind::AssociationRequest;
    case dot11_subtype::kAssociationResponse: return FrameKind::AssociationResponse;
    case dot11_subtype::kReassociationRequest: return FrameKind::ReassociationRequest;
    case dot11_subtype::kReassociationResponse: return FrameKind::ReassociationResponse;
    case dot11_subtype::kProbeRequest: return FrameKind::ProbeRequest;
    case dot11_subtype::kProbeResponse: return FrameKind::ProbeResponse;
    case dot11_subtype::kBeacon: return FrameKind::Beacon;
    case dot11_subtype::kDisassociation: return FrameKind::Disassociation;
    case dot11_subtype::kAuthentication: return FrameKind::Authentication;
    case dot11_subtype::kDeauthentication: return FrameKind::Deauthentication;
    case dot11_subtype::kAction: return FrameKind::Action;
    default: return FrameKind::Other;
  }
}

bool is_management(const Dot11Frame& frame) noexcept {
  return frame.control.type == 0U;
}

const char* subtype_name(std::uint8_t type, std::uint8_t subtype) noexcept {
  if (type == 0U) {
    switch (subtype) {
      case 0: return "ASSOC-REQ";
      case 1: return "ASSOC-RESP";
      case 2: return "REASSOC-REQ";
      case 3: return "REASSOC-RESP";
      case 4: return "PROBE-REQ";
      case 5: return "PROBE-RESP";
      case 8: return "BEACON";
      case 10: return "DISASSOC";
      case 11: return "AUTH";
      case 12: return "DEAUTH";
      case 13: return "ACTION";
      default: return "MGMT-OTHER";
    }
  }
  if (type == 1U) {
    switch (subtype) {
      case 8: return "BLOCK-ACK-REQ";
      case 9: return "BLOCK-ACK";
      case 10: return "PS-POLL";
      case 11: return "RTS";
      case 12: return "CTS";
      case 13: return "ACK";
      default: return "CTRL-OTHER";
    }
  }
  return "DATA";
}

}  // namespace newa
