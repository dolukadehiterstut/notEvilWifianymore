#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "newa/alert/alert_manager.hpp"
#include "newa/baseline/baseline.hpp"
#include "newa/detect/da001.hpp"
#include "newa/detect/da002.hpp"
#include "newa/detect/da003.hpp"
#include "newa/detect/da004.hpp"
#include "newa/detect/da005.hpp"
#include "newa/detect/detector.hpp"
#include "newa/detect/et001.hpp"
#include "newa/detect/et002.hpp"
#include "newa/detect/et003.hpp"
#include "newa/detect/et004.hpp"
#include "newa/detect/et005.hpp"
#include "newa/detect/et006.hpp"
#include "newa/detect/et007.hpp"
#include "newa/detect/et008.hpp"
#include "test_helpers.hpp"

namespace newa {
namespace {

class CollectSink final : public AlertSink {
 public:
  explicit CollectSink(std::vector<Alert>& collected) : collected_(collected) {}
  void on_alert(const Alert& alert) override { collected_.push_back(alert); }

 private:
  std::vector<Alert>& collected_;
};

struct Harness {
  explicit Harness(Baseline value) : baseline(std::move(value)), view(baseline) {
    AlertPolicy policy;
    policy.dedup_window_ms = 0U;
    policy.rule_cooldown_ms = 0U;
    policy.global_rate_per_minute = 0U;
    manager.set_policy(policy);
    manager.add_sink(std::make_shared<CollectSink>(alerts));
  }

  DetectorContext context(std::uint64_t now_ms) { return DetectorContext(view, config, manager, now_ms); }

  void feed(IDetector& detector, const std::vector<std::uint8_t>& packet,
            std::uint64_t timestamp_us) {
    const Frame frame = test::parse(packet, timestamp_us);
    ASSERT_NE(frame.kind, FrameKind::Other) << "test frame failed to parse";
    DetectorContext ctx = context(timestamp_us / 1000U);
    detector.on_frame(make_frame_event(frame, "test-salt", timestamp_us / 1000U), ctx);
  }

  Baseline baseline;
  BaselineView view;
  DetectorConfig config;
  AlertManager manager;
  std::vector<Alert> alerts;
};

Baseline baseline_with_ap(std::string_view bssid, std::string_view ssid,
                          std::uint16_t frequency, std::int8_t rssi,
                          std::string security) {
  Baseline baseline;
  ApBaseline ap;
  ap.bssid = test::mac(bssid);
  ap.ssid = std::string(ssid);
  ap.frequencies_mhz.push_back(frequency);
  ap.channels.push_back(frequency == 2412U ? 1U : 36U);
  ap.rssi_min = rssi;
  ap.rssi_max = rssi;
  ap.security = std::string(security);
  ap.beacons = 100U;
  baseline.access_points.push_back(ap);
  return baseline;
}

MacAddress generated_mac(unsigned int index) {
  MacAddress result{};
  result.bytes[0] = 0x02U;
  result.bytes[1] = static_cast<std::uint8_t>((index >> 16U) & 0xffU);
  result.bytes[2] = static_cast<std::uint8_t>((index >> 8U) & 0xffU);
  result.bytes[3] = static_cast<std::uint8_t>(index & 0xffU);
  result.bytes[4] = 0x11U;
  result.bytes[5] = 0x22U;
  return result;
}

TEST(DetectorTest, Et001UnknownProtectedAp) {
  Harness harness(
      baseline_with_ap("aa:bb:cc:dd:ee:ff", "Home", 2412U, -60, "WPA2"));
  Et001Detector detector;
  harness.feed(detector, test::beacon("11:22:33:44:55:66", "Home"), 1000000U);
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "ET-001");
  EXPECT_EQ(harness.alerts[0].severity, Severity::High);
  EXPECT_EQ(harness.alerts[0].bssid, "11:22:33:44:55:66");
}

TEST(DetectorTest, Et001IgnoresUnprotectedSsid) {
  Harness harness(
      baseline_with_ap("aa:bb:cc:dd:ee:ff", "Home", 2412U, -60, "WPA2"));
  Et001Detector detector;
  harness.feed(detector, test::beacon("11:22:33:44:55:66", "Home", 1U, 2412U, false),
               1000000U);
  EXPECT_TRUE(harness.alerts.empty());
}

TEST(DetectorTest, Et002SecurityDowngrade) {
  Harness harness(
      baseline_with_ap("aa:bb:cc:dd:ee:ff", "Home", 2412U, -60, "WPA3"));
  Et002Detector detector;
  harness.feed(detector, test::beacon("11:22:33:44:55:66", "Home", 1U, 2412U,
                                      true, false, 0U),
               1000000U);
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "ET-002");
}

TEST(DetectorTest, Et003UnexpectedChannel) {
  Harness harness(
      baseline_with_ap("aa:bb:cc:dd:ee:ff", "Home", 2412U, -60, "WPA2"));
  Et003Detector detector;
  harness.feed(detector, test::beacon("aa:bb:cc:dd:ee:ff", "Home", 1U, 5180U),
               1000000U);
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "ET-003");
}

TEST(DetectorTest, Et004FingerprintMismatchExplainsFields) {
  Baseline baseline = baseline_with_ap("aa:bb:cc:dd:ee:ff", "Home", 2412U, -60, "WPA2");
  const Frame learned = test::parse(test::beacon("aa:bb:cc:dd:ee:ff", "Home"), 1000U);
  baseline.access_points[0].fingerprint = learned.ies.fingerprint;
  baseline.access_points[0].features = learned.ies.features;
  Harness harness(std::move(baseline));
  Et004Detector detector;
  harness.feed(detector,
               test::beacon("aa:bb:cc:dd:ee:ff", "Home", 1U, 2412U, true, false, 0U, true),
               1000000U);
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "ET-004");
  EXPECT_FALSE(harness.alerts[0].explanation.empty());
}

TEST(DetectorTest, Et005InterleavedSequenceNumbers) {
  Harness harness(Baseline{});
  Et005Detector detector;
  for (unsigned int i = 0; i < 5U; ++i) {
    harness.feed(detector,
                 test::beacon("aa:bb:cc:dd:ee:ff", "Home",
                              static_cast<std::uint16_t>(500U - i * 100U)),
                 static_cast<std::uint64_t>(1000000U + i * 100000U));
  }
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "ET-005");
}

TEST(DetectorTest, Et006KarmaManySsids) {
  Harness harness(Baseline{});
  Et006Detector detector;
  for (unsigned int i = 0; i < 6U; ++i) {
    harness.feed(detector,
                 test::probe_response("aa:bb:cc:dd:ee:ff", "SSID-" + std::to_string(i),
                                      static_cast<std::uint16_t>(i + 1U)),
                 static_cast<std::uint64_t>(1000000U + i * 100000U));
  }
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "ET-006");
}

TEST(DetectorTest, Et007StrongerRogueAp) {
  Harness harness(
      baseline_with_ap("aa:bb:cc:dd:ee:ff", "Home", 2412U, -60, "WPA2"));
  Et007Detector detector;
  harness.feed(detector, test::beacon("11:22:33:44:55:66", "Home", 1U, 2412U,
                                      true, false, 0U, false, -25),
               1000000U);
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "ET-007");
}

TEST(DetectorTest, Et008BeaconFlood) {
  Harness harness(Baseline{});
  Et008Detector detector;
  for (unsigned int i = 0; i < 40U; ++i) {
    harness.feed(detector, test::beacon(to_string(generated_mac(i)), "Flood-" +
                                        std::to_string(i)),
                 1000000U);
  }
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "ET-008");
}

TEST(DetectorTest, Da001DeauthRate) {
  Harness harness(Baseline{});
  Da001Detector detector;
  for (unsigned int i = 0; i < 6U; ++i) {
    harness.feed(detector,
                 test::management_frame(12U, "aa:bb:cc:dd:ee:ff",
                                        "11:22:33:44:55:66", 7U,
                                        static_cast<std::uint16_t>(i + 1U)),
                 static_cast<std::uint64_t>(1000000U + i * 100000U));
  }
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "DA-001");
}

TEST(DetectorTest, Da002BroadcastDeauth) {
  Harness harness(Baseline{});
  Da002Detector detector;
  harness.feed(detector,
               test::management_frame(12U, "aa:bb:cc:dd:ee:ff",
                                      "ff:ff:ff:ff:ff:ff", 1U),
               1000000U);
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "DA-002");
}

TEST(DetectorTest, Da003SequenceMismatch) {
  Harness harness(Baseline{});
  Da003Detector detector;
  harness.feed(detector, test::beacon("aa:bb:cc:dd:ee:ff", "Home", 100U), 1000000U);
  harness.feed(detector,
               test::management_frame(12U, "aa:bb:cc:dd:ee:ff",
                                      "11:22:33:44:55:66", 1U, 500U,
                                      "aa:bb:cc:dd:ee:ff"),
               1100000U);
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "DA-003");
}

TEST(DetectorTest, Da004RepeatedReasonCode) {
  Harness harness(Baseline{});
  Da004Detector detector;
  for (unsigned int i = 0; i < 6U; ++i) {
    harness.feed(detector,
                 test::management_frame(12U, "aa:bb:cc:dd:ee:ff",
                                        "11:22:33:44:55:66", 1U,
                                        static_cast<std::uint16_t>(i + 1U)),
                 static_cast<std::uint64_t>(1000000U + i * 100000U));
  }
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "DA-004");
}

TEST(DetectorTest, Da005DeauthThenRogueApIsCritical) {
  Harness harness(
      baseline_with_ap("aa:bb:cc:dd:ee:ff", "Home", 2412U, -60, "WPA2"));
  Da005Detector detector;
  for (unsigned int i = 0; i < 8U; ++i) {
    harness.feed(detector,
                 test::management_frame(12U, "aa:bb:cc:dd:ee:ff",
                                        "11:22:33:44:55:66", 7U,
                                        static_cast<std::uint16_t>(i + 1U)),
                 static_cast<std::uint64_t>(1000000U + i * 100000U));
  }
  harness.feed(detector, test::beacon("99:88:77:66:55:44", "Home"), 2000000U);
  ASSERT_EQ(harness.alerts.size(), 1U);
  EXPECT_EQ(harness.alerts[0].rule, "DA-005");
  EXPECT_EQ(harness.alerts[0].severity, Severity::Critical);
}

}  // namespace
}  // namespace newa
