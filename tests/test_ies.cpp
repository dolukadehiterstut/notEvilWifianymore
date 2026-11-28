#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "newa/core/bytes.hpp"
#include "newa/parse/ies.hpp"
#include "test_helpers.hpp"

namespace newa {
namespace {

ApIes parse_ies(const std::vector<std::uint8_t>& body) {
  ApIes result;
  IeParseOptions options;
  options.beacon_interval = 100U;
  options.capabilities = 0x0411U;
  std::string error;
  EXPECT_TRUE(parse_information_elements(ByteView(body), options, result, &error)) << error;
  return result;
}

TEST(IesTest, ParsesSsidRatesAndDsChannel) {
  ByteBuilder builder;
  test::append_ie(builder, 0U, ByteView(test::ssid_ie("Home-Net")));
  ByteBuilder rates;
  rates.u8(0x82U);
  rates.u8(0x84U);
  test::append_ie(builder, 1U, ByteView(rates.data()));
  ByteBuilder ds;
  ds.u8(6U);
  test::append_ie(builder, 3U, ByteView(ds.data()));
  const ApIes ies = parse_ies(builder.data());
  EXPECT_EQ(ies.ssid, "Home-Net");
  EXPECT_FALSE(ies.ssid_hidden);
  ASSERT_TRUE(ies.ds_channel.has_value());
  EXPECT_EQ(*ies.ds_channel, 6U);
  EXPECT_EQ(ies.features.rates.size(), 2U);
  EXPECT_EQ(ies.features.beacon_interval, 100U);
  EXPECT_TRUE(ies.fingerprint != 0U);
}

TEST(IesTest, HiddenSsidIsDetected) {
  ByteBuilder builder;
  ByteBuilder empty;
  (void)empty;
  test::append_ie(builder, 0U, ByteView{});
  const ApIes ies = parse_ies(builder.data());
  EXPECT_TRUE(ies.ssid_hidden);
  EXPECT_TRUE(ies.ssid.empty());
}

TEST(IesTest, RsnWpa3RequiresPmf) {
  ByteBuilder builder;
  test::append_ie(builder, 48U, ByteView(test::rsn_ie(akm::kSae, 0x0008U)));
  const ApIes ies = parse_ies(builder.data());
  EXPECT_TRUE(ies.security.rsn_present);
  EXPECT_TRUE(ies.security.sae);
  EXPECT_TRUE(ies.security.pmf_required);
  EXPECT_EQ(ies.security.mode, SecurityMode::Wpa3);
}

TEST(IesTest, TransitionModeDetectedFromSaeAndPsk) {
  ByteBuilder builder;
  ByteBuilder rsn = ByteBuilder{};
  rsn.u16le(1U);
  rsn.u32be(0x000fac04U);
  rsn.u16le(1U);
  rsn.u32be(0x000fac04U);
  rsn.u16le(2U);
  rsn.u32be(akm::kPsk);
  rsn.u32be(akm::kSae);
  rsn.u16le(0x0004U);
  test::append_ie(builder, 48U, ByteView(rsn.data()));
  const ApIes ies = parse_ies(builder.data());
  EXPECT_TRUE(ies.security.transition_mode);
  EXPECT_EQ(ies.security.mode, SecurityMode::Transition);
}

TEST(IesTest, WpsVendorAttributesAreParsed) {
  ByteBuilder wps;
  wps.bytes(ByteView(test::vendor_ie(4U)));  // 00:50:f2:04
  wps.u8(0x10U);                             // version
  wps.u16be(0x1004U);
  wps.u16be(1U);
  wps.u8(2U);                                // configured
  wps.u16be(0x1009U);
  wps.u16be(2U);
  wps.u16be(0x0080U);
  wps.u16be(0x1042U);
  wps.u16be(1U);
  wps.u8(1U);                                // setup locked
  ByteBuilder body;
  test::append_ie(body, 221U, ByteView(wps.data()));
  const ApIes ies = parse_ies(body.data());
  EXPECT_TRUE(ies.security.wps_present);
  EXPECT_EQ(ies.wps_state, 2U);
  EXPECT_TRUE(ies.wps_setup_locked);
  ASSERT_EQ(ies.wps_config_methods.size(), 1U);
  EXPECT_EQ(ies.wps_config_methods[0], 0x0080U);
}

TEST(IesTest, HtVhtHeAndVendorOuiFingerprint) {
  ByteBuilder body;
  ByteBuilder ht;
  ht.u8(0xafU);
  ht.u8(0x01U);
  ht.zeros(16U);
  test::append_ie(body, 45U, ByteView(ht.data()));
  ByteBuilder vht;
  vht.u32le(0x12345678U);
  vht.zeros(8U);
  test::append_ie(body, 192U, ByteView(vht.data()));
  ByteBuilder he;
  he.u8(35U);
  he.zeros(6U);
  test::append_ie(body, 255U, ByteView(he.data()));
  ByteBuilder vendor;
  vendor.u8(0x00U);
  vendor.u8(0x0cU);
  vendor.u8(0x29U);
  vendor.u8(0x05U);
  test::append_ie(body, 221U, ByteView(vendor.data()));
  const ApIes ies = parse_ies(body.data());
  EXPECT_EQ(ies.features.ht_capabilities[0], 0xafU);
  EXPECT_EQ(ies.features.vht_capabilities[0], 0x78U);
  EXPECT_EQ(ies.features.vendor_ouis.size(), 1U);
  EXPECT_EQ(oui_to_string(ies.features.vendor_ouis[0]), "000c29");
  EXPECT_NE(ies.fingerprint, 0U);
}

TEST(IesTest, FingerprintDiffExplainsChangedFields) {
  ByteBuilder first;
  test::append_ie(first, 0U, ByteView(test::ssid_ie("Home")));
  ByteBuilder rates;
  rates.u8(0x82U);
  test::append_ie(first, 1U, ByteView(rates.data()));
  test::append_ie(first, 3U, ByteView(std::vector<std::uint8_t>{6U}));
  ByteBuilder second;
  test::append_ie(second, 0U, ByteView(test::ssid_ie("Home")));
  ByteBuilder other_rates;
  other_rates.u8(0x8bU);
  test::append_ie(second, 1U, ByteView(other_rates.data()));
  test::append_ie(second, 48U, ByteView(test::rsn_ie(akm::kPsk, 0U)));
  const ApIes learned = parse_ies(first.data());
  const ApIes observed = parse_ies(second.data());
  EXPECT_NE(learned.fingerprint, observed.fingerprint);
  const auto differences = fingerprint_diff(learned.features, observed.features);
  EXPECT_FALSE(differences.empty());
  bool found_rates = false;
  bool found_rsn = false;
  for (const auto& difference : differences) {
    if (difference.find("rates") != std::string::npos) {
      found_rates = true;
    }
    if (difference.find("RSN") != std::string::npos) {
      found_rsn = true;
    }
  }
  EXPECT_TRUE(found_rates);
  EXPECT_TRUE(found_rsn);
}

TEST(IesTest, MalformedIeLengthIsRejected) {
  const std::vector<std::uint8_t> body{0U, 20U, 'a', 'b'};
  ApIes ies;
  std::string error;
  EXPECT_FALSE(parse_information_elements(ByteView(body), IeParseOptions{}, ies, &error));
  EXPECT_FALSE(error.empty());
}

}  // namespace
}  // namespace newa
