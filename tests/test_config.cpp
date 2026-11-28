#include <gtest/gtest.h>

#include <cstdlib>
#include <fstream>
#include <string>

#include "newa/app/config.hpp"

namespace newa {
namespace {

TEST(ConfigTest, LoadsYamlValuesAndValidates) {
  const std::string path = "/tmp/notevilwifianymore-test-config.yaml";
  std::ofstream output(path, std::ios::trunc);
  ASSERT_TRUE(output);
  output << "interfaces:\n"
         << "  - wlan1\n"
         << "  - wlan2\n"
         << "baseline: /tmp/newa-baseline.json\n"
         << "capture:\n"
         << "  band: 5\n"
         << "  dwell_ms: 300\n"
         << "  channels: [5180, 5200]\n"
         << "  lock_channel: true\n"
         << "detectors:\n"
         << "  deauth_rate_threshold: 9\n"
         << "alerts:\n"
         << "  dedup_window_ms: 1234\n";
  output.close();

  std::string error;
  const Config config = Config::load(path, &error);
  EXPECT_TRUE(error.empty()) << error;
  ASSERT_EQ(config.interfaces.size(), 2U);
  EXPECT_EQ(config.interfaces[1], "wlan2");
  EXPECT_EQ(config.baseline_path, "/tmp/newa-baseline.json");
  EXPECT_EQ(config.band, Band::Band5);
  EXPECT_EQ(config.dwell_ms, 300U);
  EXPECT_EQ(config.channels.size(), 2U);
  EXPECT_EQ(config.channels[0], 5180U);
  EXPECT_TRUE(config.lock_channel);
  EXPECT_EQ(config.detectors.deauth_rate_threshold, 9U);
  EXPECT_EQ(config.alerts.dedup_window_ms, 1234U);
  EXPECT_TRUE(config.validate().empty());
  std::remove(path.c_str());
}

TEST(ConfigTest, RejectsInvalidBandAndBadValues) {
  const std::string path = "/tmp/notevilwifianymore-test-config-invalid.yaml";
  std::ofstream output(path, std::ios::trunc);
  ASSERT_TRUE(output);
  output << "interfaces: [wlan1]\ncapture:\n  band: 77\n  dwell_ms: 1\n";
  output.close();
  std::string error;
  const Config config = Config::load(path, &error);
  EXPECT_FALSE(error.empty());
  EXPECT_NE(error.find("band"), std::string::npos);
  std::remove(path.c_str());

  Config bad = Config::defaults();
  bad.interfaces.clear();
  bad.dwell_ms = 0U;
  EXPECT_GE(bad.validate().size(), 2U);
}

TEST(ConfigTest, EnvironmentOverridesUseNewaPrefix) {
  ::setenv("NEWA_BASELINE", "/tmp/env-baseline.json", 1);
  ::setenv("NEWA_CLIENT_SALT", "lab-salt", 1);
  Config config = Config::defaults();
  config.apply_environment();
  EXPECT_EQ(config.baseline_path, "/tmp/env-baseline.json");
  EXPECT_EQ(config.client_salt, "lab-salt");
  ::unsetenv("NEWA_BASELINE");
  ::unsetenv("NEWA_CLIENT_SALT");
}

}  // namespace
}  // namespace newa
