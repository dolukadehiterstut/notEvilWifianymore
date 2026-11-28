#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <vector>

#include "newa/core/bytes.hpp"
#include "newa/parse/radiotap.hpp"
#include "test_helpers.hpp"

namespace newa {
namespace {

TEST(RadiotapTest, ParsesFlagsRateChannelAndSignal) {
  const auto bytes = test::radiotap(-42, 5180U);
  RadiotapInfo info;
  std::string error;
  ASSERT_TRUE(parse_radiotap(ByteView(bytes), info, &error)) << error;
  EXPECT_EQ(info.version, 0U);
  EXPECT_EQ(info.length, 15U);
  EXPECT_EQ(info.signal_dbm, -42);
  EXPECT_EQ(info.channel_frequency_mhz, 5180U);
  EXPECT_EQ(info.rate_500kbps, 0x82U);
  EXPECT_FALSE(info.fcs_appended);
  EXPECT_TRUE(info.has_signal);
  EXPECT_TRUE(info.has_channel);
}

TEST(RadiotapTest, ExtendedPresenceBitmapIsConsumed) {
  const auto bytes = test::radiotap(-55, 2412U, false, true);
  RadiotapInfo info;
  ASSERT_TRUE(parse_radiotap(ByteView(bytes), info));
  EXPECT_EQ(info.length, 19U);
  EXPECT_EQ(info.signal_dbm, -55);
}

TEST(RadiotapTest, FcsPresentFlagIsPropagated) {
  const auto bytes = test::radiotap(-40, 2412U, true);
  RadiotapInfo info;
  ASSERT_TRUE(parse_radiotap(ByteView(bytes), info));
  EXPECT_TRUE(info.fcs_appended);
  EXPECT_FALSE(info.bad_fcs);
}

TEST(RadiotapTest, RejectsTruncatedHeader) {
  const std::vector<std::uint8_t> bytes{0U, 0U, 8U, 0U, 0x27U, 0, 0, 0};
  RadiotapInfo info;
  std::string error;
  EXPECT_FALSE(parse_radiotap(ByteView(bytes), info, &error));
  EXPECT_FALSE(error.empty());
}

TEST(RadiotapTest, RejectsInvalidLength) {
  const std::vector<std::uint8_t> bytes{0U, 0U, 4U, 0U, 0U, 0U, 0U, 0U};
  RadiotapInfo info;
  EXPECT_FALSE(parse_radiotap(ByteView(bytes), info));
}

TEST(RadiotapTest, HonoursAlignmentForTsftAndSignal) {
  ByteBuilder builder;
  builder.u8(0U);
  builder.u8(0U);
  // TSFT (index 0) followed by dBm signal (index 5).
  builder.u16le(17U);
  builder.u32le((1U << 0U) | (1U << 5U));
  builder.u64le(0x0102030405060708ULL);  // offset 8, already 8-byte aligned
  builder.u8(0xfeU);                     // -2 dBm at offset 16
  RadiotapInfo info;
  std::string error;
  ASSERT_TRUE(parse_radiotap(ByteView(builder.data()), info, &error)) << error;
  EXPECT_EQ(info.tsft, 0x0102030405060708ULL);
  EXPECT_EQ(info.signal_dbm, -2);
}

TEST(RadiotapTest, UnknownFieldIsRejectedRatherThanGuessed) {
  ByteBuilder builder;
  builder.u8(0U);
  builder.u8(0U);
  builder.u16le(12U);
  builder.u32le(1U << 29U);  // radiotap namespace (not implemented)
  builder.zeros(4U);
  RadiotapInfo info;
  EXPECT_FALSE(parse_radiotap(ByteView(builder.data()), info));
}

}  // namespace
}  // namespace newa
