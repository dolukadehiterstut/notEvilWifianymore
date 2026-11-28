#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include "newa/baseline/baseline.hpp"
#include "newa/core/types.hpp"
#include "test_helpers.hpp"

namespace newa {
namespace {

TEST(BaselineTest, LearnsAccessPointsAndSummarises) {
  BaselineLearner learner({"Home"});
  for (unsigned int i = 0; i < 5U; ++i) {
    const auto packet = test::beacon("aa:bb:cc:dd:ee:ff", "Home",
                                     static_cast<std::uint16_t>(i + 1U), 2412U,
                                     true, false, 0U, false, -50);
    learner.observe(test::parse(packet, 1000000ULL + i * 102400ULL));
  }
  learner.observe(test::parse(test::beacon("11:22:33:44:55:66", "Other"), 1000000ULL));
  const Baseline baseline = learner.finish();
  ASSERT_EQ(baseline.access_points.size(), 1U);
  EXPECT_EQ(baseline.access_points[0].ssid, "Home");
  EXPECT_EQ(baseline.access_points[0].frequencies_mhz.size(), 1U);
  EXPECT_EQ(baseline.access_points[0].frequencies_mhz[0], 2412U);
  EXPECT_EQ(baseline.access_points[0].security, "WPA2");
  EXPECT_EQ(baseline.access_points[0].beacons, 5U);
  EXPECT_NE(baseline.access_points[0].fingerprint, 0U);
  EXPECT_FALSE(learner.summary().empty());
}

TEST(BaselineTest, SaveLoadRoundTrip) {
  BaselineLearner learner({});
  learner.observe(test::parse(test::beacon("aa:bb:cc:dd:ee:ff", "Home"), 1000000ULL));
  const Baseline original = learner.finish();
  const std::string path = (std::filesystem::temp_directory_path() /
                            "notevilwifianymore-test-baseline.json").string();
  std::string error;
  ASSERT_TRUE(original.save(path, &error)) << error;
  Baseline loaded;
  ASSERT_TRUE(Baseline::load(path, loaded, &error)) << error;
  ASSERT_EQ(loaded.access_points.size(), 1U);
  EXPECT_EQ(loaded.access_points[0].ssid, "Home");
  EXPECT_EQ(loaded.access_points[0].fingerprint, original.access_points[0].fingerprint);
  EXPECT_EQ(loaded.access_points[0].security, original.access_points[0].security);
  std::filesystem::remove(path);
}

TEST(BaselineTest, ViewIndexesByBssidAndSsid) {
  BaselineLearner learner({});
  learner.observe(test::parse(test::beacon("aa:bb:cc:dd:ee:ff", "Home"), 1000000ULL));
  learner.observe(test::parse(test::beacon("11:22:33:44:55:66", "Guest"), 1000000ULL));
  const Baseline baseline = learner.finish();
  const BaselineView view(baseline);
  EXPECT_EQ(view.size(), 2U);
  EXPECT_NE(view.find_ap(test::mac("aa:bb:cc:dd:ee:ff")), nullptr);
  EXPECT_EQ(view.find_ap(test::mac("99:99:99:99:99:99")), nullptr);
  EXPECT_EQ(view.by_ssid("Home").size(), 1U);
  EXPECT_TRUE(view.knows_ssid("Guest"));
  EXPECT_FALSE(view.knows_ssid("Unknown"));
}

TEST(BaselineTest, RobustClockSkewEstimate) {
  std::vector<std::pair<std::uint64_t, std::uint64_t>> samples;
  for (unsigned int i = 0; i < 20U; ++i) {
    const std::uint64_t micros = static_cast<std::uint64_t>(i) * 100000ULL;
    samples.emplace_back(micros, micros + 1000ULL);
  }
  samples[5] = std::make_pair(500000ULL, 90000000ULL);  // outlier
  const ClockProfile profile = estimate_clock_profile(samples);
  EXPECT_NEAR(profile.slope_us_per_second, 1000000.0, 50000.0);
  EXPECT_EQ(profile.samples, 20U);
}

TEST(BaselineTest, ChannelHelpers) {
  const ChannelInfo channel = channel_from_frequency(5180U);
  EXPECT_EQ(channel.band, Band::Band5);
  EXPECT_EQ(channel.number, 36U);
  EXPECT_EQ(frequency_from_channel(36U, Band::Band5), 5180U);
  EXPECT_EQ(frequency_from_channel(1U, Band::Band2_4), 2412U);
  EXPECT_EQ(frequency_from_channel(14U, Band::Band2_4), 2484U);
  EXPECT_EQ(channel_frequencies(Band::Band6).size(), 59U);
}

}  // namespace
}  // namespace newa
