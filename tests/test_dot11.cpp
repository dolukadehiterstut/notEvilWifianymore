#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "newa/core/bytes.hpp"
#include "newa/parse/dot11.hpp"
#include "test_helpers.hpp"

namespace newa {
namespace {

TEST(Dot11Test, ParsesBeaconHeaderAndFixedBody) {
  const auto bytes = test::beacon("aa:bb:cc:dd:ee:ff", "Home", 7U);
  ByteView view(bytes);
  ASSERT_GE(view.size(), 15U);
  Dot11Frame frame;
  std::string error;
  ASSERT_TRUE(parse_dot11(view.subview(15U, view.size() - 15U), frame, &error)) << error;
  EXPECT_EQ(frame.control.type, 0U);
  EXPECT_EQ(frame.control.subtype, dot11_subtype::kBeacon);
  EXPECT_EQ(to_string(frame.address2), "aa:bb:cc:dd:ee:ff");
  EXPECT_EQ(frame.sequence, 7U);
  EXPECT_EQ(frame.beacon_interval, 100U);
  EXPECT_EQ(frame.fixed_length, 12U);
  EXPECT_FALSE(frame.body.empty());
}

TEST(Dot11Test, ParsesDeauthenticationReasonCode) {
  const auto bytes =
      test::management_frame(12U, "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", 7U);
  ByteView view(bytes);
  Dot11Frame frame;
  ASSERT_TRUE(parse_dot11(view.subview(15U, view.size() - 15U), frame));
  EXPECT_EQ(frame.control.subtype, dot11_subtype::kDeauthentication);
  EXPECT_EQ(frame.reason_code, 7U);
  EXPECT_EQ(classify_frame(frame), FrameKind::Deauthentication);
}

TEST(Dot11Test, ParsesControlAck) {
  ByteBuilder builder;
  builder.u8(0xd4U);
  builder.u8(0x00U);
  builder.u16le(0U);  // duration
  test::append_mac(builder, test::mac("11:22:33:44:55:66"));
  Dot11Frame frame;
  ASSERT_TRUE(parse_dot11(ByteView(builder.data()), frame));
  EXPECT_EQ(frame.control.type, 1U);
  EXPECT_EQ(classify_frame(frame), FrameKind::Control);
}

TEST(Dot11Test, RejectsUnsupportedVersion) {
  const std::vector<std::uint8_t> bytes{0x01U, 0x00U, 0, 0, 0, 0, 0, 0, 0, 0};
  Dot11Frame frame;
  EXPECT_FALSE(parse_dot11(ByteView(bytes), frame));
}

TEST(Dot11Test, RejectsTruncatedManagementBody) {
  ByteBuilder builder;
  builder.u8(0x80U);
  builder.u8(0x00U);
  test::append_mac(builder, test::mac("ff:ff:ff:ff:ff:ff"));
  test::append_mac(builder, test::mac("aa:bb:cc:dd:ee:ff"));
  test::append_mac(builder, test::mac("aa:bb:cc:dd:ee:ff"));
  builder.u16le(0U);
  builder.zeros(4U);  // beacon needs 12 bytes of fixed fields
  Dot11Frame frame;
  EXPECT_FALSE(parse_dot11(ByteView(builder.data()), frame));
}

TEST(Dot11Test, MacHelpers) {
  MacAddress parsed{};
  ASSERT_TRUE(parse_mac("00:11:22:33:44:AA", parsed));
  EXPECT_EQ(to_string(parsed), "00:11:22:33:44:aa");
  EXPECT_FALSE(parse_mac("00:11:22:33:44", parsed));
  EXPECT_FALSE(parse_mac("00:11:22:33:44:ZZ", parsed));
  EXPECT_TRUE(is_locally_administered(test::mac("02:00:00:00:00:01")));
  EXPECT_TRUE(is_broadcast(test::mac("ff:ff:ff:ff:ff:ff")));
  EXPECT_TRUE(is_multicast(test::mac("01:00:5e:00:00:01")));
}

}  // namespace
}  // namespace newa
