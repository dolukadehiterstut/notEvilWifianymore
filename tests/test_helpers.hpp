#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "newa/core/bytes.hpp"
#include "newa/core/types.hpp"
#include "newa/parse/frame.hpp"

namespace newa {
namespace test {

inline void append_mac(ByteBuilder& builder, const MacAddress& mac) {
  for (const std::uint8_t byte : mac.bytes) {
    builder.u8(byte);
  }
}

inline MacAddress mac(std::string_view text) {
  MacAddress result{};
  if (!parse_mac(text, result)) {
    return result;
  }
  return result;
}

inline std::vector<std::uint8_t> radiotap(std::int8_t rssi = -45,
                                          std::uint16_t frequency = 2412U,
                                          bool fcs_appended = false,
                                          bool extended = false) {
  ByteBuilder builder;
  builder.u8(0U);  // version
  builder.u8(0U);  // padding
  std::uint16_t header_length = 15U;
  if (extended) {
    header_length += 4U;
  }
  builder.u16le(header_length);
  std::uint32_t present = 0x2eU;  // flags(1), rate(2), channel(3), signal(5)
  if (extended) {
    present |= 0x80000000U;
  }
  builder.u32le(present);
  if (extended) {
    builder.u32le(0U);  // no extended fields, presence terminator
  }
  builder.u8(fcs_appended ? 0x10U : 0x00U);
  builder.u8(0x82U);       // 1 Mbps
  builder.u16le(frequency);
  builder.u16le(0x00c0U);  // OFDM/channel flags
  builder.i8(rssi);
  return builder.data();
}

inline void append_ie(ByteBuilder& builder, std::uint8_t id, ByteView payload) {
  builder.u8(id);
  builder.u8(static_cast<std::uint8_t>(payload.size()));
  builder.bytes(payload);
}

inline std::vector<std::uint8_t> ssid_ie(std::string_view ssid) {
  ByteBuilder builder;
  builder.bytes(ByteView(ssid));
  return builder.data();
}

inline std::vector<std::uint8_t> rsn_ie(std::uint32_t akm_suite,
                                        std::uint16_t capabilities) {
  ByteBuilder builder;
  builder.u16le(1U);             // version
  builder.u32be(0x000fac04U);    // group cipher CCMP
  builder.u16le(1U);             // pairwise count
  builder.u32be(0x000fac04U);    // CCMP
  builder.u16le(1U);             // AKM count
  builder.u32be(akm_suite);
  builder.u16le(capabilities);   // RSN capabilities (PMF bits)
  return builder.data();
}

inline std::vector<std::uint8_t> vendor_ie(std::uint8_t type) {
  ByteBuilder builder;
  builder.u8(0x00U);
  builder.u8(0x50U);
  builder.u8(0xf2U);
  builder.u8(type);
  return builder.data();  // WPA type 1 needs more fields; WPS type 4 is enough
}

inline std::vector<std::uint8_t> beacon(std::string_view bssid, std::string_view ssid,
                                        std::uint16_t sequence = 1U,
                                        std::uint16_t frequency = 2412U,
                                        bool protected_network = true,
                                        bool sae = false,
                                        std::uint16_t pmf = 0U,
                                        bool wps = false,
                                        std::int8_t rssi = -45) {
  ByteBuilder builder;
  builder.bytes(ByteView(radiotap(rssi, frequency)));
  builder.u8(0x80U);  // management / beacon
  builder.u8(0x00U);
  builder.u16le(0U);  // duration
  append_mac(builder, mac("ff:ff:ff:ff:ff:ff"));
  append_mac(builder, mac(bssid));
  append_mac(builder, mac(bssid));
  builder.u16le(static_cast<std::uint16_t>(sequence << 4U));
  builder.u64le(1000000U + sequence * 1024U);
  builder.u16le(100U);   // beacon interval
  builder.u16le(0x0411U);  // capabilities
  append_ie(builder, 0U, ByteView(ssid_ie(ssid)));
  ByteBuilder rates;
  rates.u8(0x82U);
  rates.u8(0x84U);
  rates.u8(0x8bU);
  append_ie(builder, 1U, ByteView(rates.data()));
  ByteBuilder ds;
  ds.u8(static_cast<std::uint8_t>(frequency == 2412U ? 1U : 6U));
  append_ie(builder, 3U, ByteView(ds.data()));
  if (protected_network) {
    append_ie(builder, 48U, ByteView(rsn_ie(sae ? akm::kSae : akm::kPsk, pmf)));
  }
  if (wps) {
    append_ie(builder, 221U, ByteView(vendor_ie(4U)));
  }
  return builder.data();
}

inline std::vector<std::uint8_t> probe_response(std::string_view bssid,
                                                std::string_view ssid,
                                                std::uint16_t sequence = 1U) {
  ByteBuilder builder;
  builder.bytes(ByteView(radiotap()));
  builder.u8(0x50U);  // management / probe response
  builder.u8(0x00U);
  builder.u16le(0U);  // duration
  append_mac(builder, mac("ff:ff:ff:ff:ff:ff"));
  append_mac(builder, mac(bssid));
  append_mac(builder, mac(bssid));
  builder.u16le(static_cast<std::uint16_t>(sequence << 4U));
  builder.u64le(1000000U + sequence * 1024U);
  builder.u16le(100U);
  builder.u16le(0x0411U);
  append_ie(builder, 0U, ByteView(ssid_ie(ssid)));
  return builder.data();
}

inline std::vector<std::uint8_t> management_frame(std::uint8_t subtype,
                                                  std::string_view source,
                                                  std::string_view destination,
                                                  std::uint16_t reason,
                                                  std::uint16_t sequence = 1U,
                                                  std::string_view bssid = {}) {
  ByteBuilder builder;
  builder.bytes(ByteView(radiotap()));
  builder.u8(static_cast<std::uint8_t>(0x00U | (static_cast<unsigned int>(subtype) << 4U)));
  builder.u8(0x00U);
  builder.u16le(0U);  // duration
  append_mac(builder, mac(destination));
  append_mac(builder, mac(source));
  append_mac(builder, mac(bssid.empty() ? source : bssid));
  builder.u16le(static_cast<std::uint16_t>(sequence << 4U));
  builder.u16le(reason);
  return builder.data();
}

inline Frame parse(const std::vector<std::uint8_t>& packet, std::uint64_t timestamp_us) {
  CaptureMeta meta;
  meta.timestamp_us = timestamp_us;
  meta.interface_name = "test0";
  Frame frame;
  std::string error;
  const bool ok = parse_frame(ByteView(packet), meta, frame, &error);
  if (!ok) {
    return Frame{};
  }
  return frame;
}

}  // namespace test
}  // namespace newa
