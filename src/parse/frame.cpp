#include "newa/parse/frame.hpp"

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

bool carries_information_elements(FrameKind kind) noexcept {
  switch (kind) {
    case FrameKind::Beacon:
    case FrameKind::ProbeRequest:
    case FrameKind::ProbeResponse:
    case FrameKind::AssociationRequest:
    case FrameKind::AssociationResponse:
    case FrameKind::ReassociationRequest:
    case FrameKind::ReassociationResponse:
      return true;
    default:
      return false;
  }
}

}  // namespace

bool parse_frame(ByteView packet, const CaptureMeta& meta, Frame& out,
                 std::string* error) noexcept {
  out = Frame{};
  out.meta = meta;

  std::size_t offset = 0U;
  if (packet.has(0U, 4U) && packet.u8(0U) == 0U && packet.u16le(2U) >= 8U) {
    if (!parse_radiotap(packet, out.radio, error)) {
      return false;
    }
    offset = out.radio.length;
    if (offset > packet.size()) {
      set_error(error, "radiotap length exceeds packet");
      return false;
    }
    if (out.radio.bad_fcs) {
      set_error(error, "bad FCS reported by radio");
      return false;
    }
    if (out.radio.has_channel) {
      out.channel_frequency_mhz = out.radio.channel_frequency_mhz;
    }
    if (out.radio.has_signal) {
      out.rssi_dbm = out.radio.signal_dbm;
    }
  }

  std::size_t dot11_size = packet.size() - offset;
  if (out.radio.fcs_appended && dot11_size >= 4U) {
    dot11_size -= 4U;
  }
  const ByteView dot11_bytes = packet.subview(offset, dot11_size);
  if (!parse_dot11(dot11_bytes, out.dot11, error)) {
    return false;
  }
  out.kind = classify_frame(out.dot11);
  if (out.channel_frequency_mhz == 0U && out.ies.ds_channel.has_value()) {
    out.channel_frequency_mhz = frequency_from_channel(*out.ies.ds_channel, Band::Band2_4);
  }

  if (carries_information_elements(out.kind)) {
    IeParseOptions options;
    options.beacon_interval = out.dot11.beacon_interval;
    options.capabilities = out.dot11.capabilities;
    std::string ie_error;
    if (parse_information_elements(out.dot11.body, options, out.ies, &ie_error)) {
      out.has_ies = true;
    } else {
      // A single broken IE must not discard an otherwise usable management
      // frame: keep the fields parsed so far and mark the IE set incomplete.
      out.has_ies = true;
      if (error != nullptr && error->empty()) {
        *error = ie_error;
      }
    }
    if (out.channel_frequency_mhz == 0U && out.ies.ds_channel.has_value()) {
      out.channel_frequency_mhz = frequency_from_channel(*out.ies.ds_channel, Band::Band2_4);
    }
  }
  return true;
}

std::string Frame::ssid() const {
  if (has_ies && !ies.ssid_hidden) {
    return ies.ssid;
  }
  return {};
}

ChannelInfo Frame::channel() const noexcept {
  if (channel_frequency_mhz != 0U) {
    return channel_from_frequency(channel_frequency_mhz);
  }
  if (ies.ds_channel.has_value()) {
    return ChannelInfo{frequency_from_channel(*ies.ds_channel, Band::Band2_4),
                       *ies.ds_channel, Band::Band2_4};
  }
  return {};
}

}  // namespace newa
