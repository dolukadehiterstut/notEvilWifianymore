#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "newa/core/bytes.hpp"
#include "newa/parse/frame.hpp"
#include "test_helpers.hpp"

namespace newa {
namespace {

TEST(FrameTest, ParsesRadiotapPlusBeacon) {
  const auto bytes = test::beacon("aa:bb:cc:dd:ee:ff", "Home", 3U, 2412U, true,
                                  false, 0U, false, -51);
  const Frame frame = test::parse(bytes, 1234567U);
  EXPECT_EQ(frame.kind, FrameKind::Beacon);
  EXPECT_EQ(frame.ssid(), "Home");
  EXPECT_EQ(frame.rssi_dbm, -51);
  EXPECT_EQ(frame.channel().number, 1U);
  EXPECT_TRUE(frame.has_ies);
  EXPECT_EQ(frame.dot11.sequence, 3U);
  EXPECT_EQ(frame.ies.security.mode, SecurityMode::Wpa2);
}

TEST(FrameTest, StripsAppendedFcs) {
  ByteBuilder builder;
  builder.bytes(ByteView(test::radiotap(-40, 2412U, true)));
  const auto inner = test::management_frame(12U, "aa:bb:cc:dd:ee:ff",
                                            "11:22:33:44:55:66", 7U);
  builder.bytes(ByteView(inner).subview(15U, inner.size() - 15U));
  builder.zeros(4U);
  const Frame frame = test::parse(builder.data(), 1000U);
  EXPECT_EQ(frame.kind, FrameKind::Deauthentication);
  EXPECT_EQ(frame.dot11.reason_code, 7U);
}

TEST(FrameTest, RejectsBadFcsReportedByRadio) {
  ByteBuilder builder;
  builder.u8(0U);
  builder.u8(0U);
  builder.u16le(18U);
  builder.u32le((1U << 1U) | (1U << 3U) | (1U << 5U) | (1U << 14U));
  builder.u8(0x00U);      // flags at offset 8
  builder.u8(0U);         // padding to align channel at offset 10
  builder.u16le(2412U);   // channel frequency
  builder.u16le(0U);      // channel flags
  builder.i8(-40);        // dBm signal at offset 14
  builder.u8(0U);         // padding to align RX flags at offset 16
  builder.u16le(0x0010U); // RX flags: bad FCS
  const auto inner = test::management_frame(12U, "aa:bb:cc:dd:ee:ff",
                                            "11:22:33:44:55:66", 7U);
  builder.bytes(ByteView(inner).subview(15U, inner.size() - 15U));
  Frame frame;
  CaptureMeta meta;
  std::string error;
  EXPECT_FALSE(parse_frame(ByteView(builder.data()), meta, frame, &error));
  EXPECT_NE(error.find("FCS"), std::string::npos);
}

TEST(FrameTest, ProbeRequestCarriesSsidIes) {
  ByteBuilder builder;
  builder.bytes(ByteView(test::radiotap(-50, 2412U)));
  builder.u8(0x40U);
  builder.u8(0x00U);
  builder.u16le(0U);  // duration
  test::append_mac(builder, test::mac("11:22:33:44:55:66"));
  test::append_mac(builder, test::mac("ff:ff:ff:ff:ff:ff"));
  test::append_mac(builder, test::mac("ff:ff:ff:ff:ff:ff"));
  builder.u16le(0U);
  test::append_ie(builder, 0U, ByteView(test::ssid_ie("SavedNetwork")));
  const Frame frame = test::parse(builder.data(), 5000U);
  EXPECT_EQ(frame.kind, FrameKind::ProbeRequest);
  EXPECT_EQ(frame.ssid(), "SavedNetwork");
}

}  // namespace
}  // namespace newa
