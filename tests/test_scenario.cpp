#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>
#include <pcap.h>

#include "newa/app/cli.hpp"
#include "newa/app/pipeline.hpp"
#include "newa/baseline/baseline.hpp"
#include "newa/core/bytes.hpp"
#include "newa/core/types.hpp"
#include "newa/parse/frame.hpp"
#include "newa/scenario/scenario.hpp"

namespace newa {
namespace {

namespace fs = std::filesystem;

using json = nlohmann::json;

constexpr std::uint64_t kStartUs = 3000000ULL;
constexpr std::string_view kLegitBssid = "aa:bb:cc:dd:ee:ff";

std::string scenario_dir(const std::string& name) {
  return "/tmp/opencode/newa-scenario-test-" + name;
}

void reset_dir(const std::string& path) {
  std::error_code ec;
  fs::remove_all(path, ec);
  EXPECT_FALSE(ec) << ec.message();
  fs::create_directories(path, ec);
  EXPECT_FALSE(ec) << ec.message();
}

std::vector<std::uint8_t> read_file(const fs::path& path) {
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  EXPECT_TRUE(input) << "cannot open " << path.string();
  if (!input) {
    return {};
  }
  const std::streamoff size = input.tellg();
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size), 0U);
  input.seekg(0, std::ios::beg);
  if (!bytes.empty()) {
    input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }
  return bytes;
}

json read_json(const fs::path& path) {
  std::ifstream input(path, std::ios::binary);
  EXPECT_TRUE(input) << "cannot open " << path.string();
  json value;
  if (input) {
    input >> value;
  }
  return value;
}

struct CapturedPacket {
  std::uint64_t timestamp_us = 0U;
  std::vector<std::uint8_t> bytes;
};

std::vector<CapturedPacket> read_capture(const fs::path& path) {
  std::vector<CapturedPacket> packets;
  char error_buffer[PCAP_ERRBUF_SIZE]{};
  pcap_t* handle = pcap_open_offline(path.string().c_str(), error_buffer);
  EXPECT_NE(handle, nullptr) << error_buffer;
  if (handle == nullptr) {
    return packets;
  }
  struct HandleGuard {
    pcap_t* handle;
    ~HandleGuard() { pcap_close(handle); }
  } guard{handle};
  (void)guard;

  EXPECT_EQ(pcap_datalink(handle), 127);
  pcap_pkthdr* header = nullptr;
  const u_char* data = nullptr;
  while (pcap_next_ex(handle, &header, &data) == 1) {
    if (header == nullptr || data == nullptr) {
      continue;
    }
    CapturedPacket packet;
    packet.timestamp_us = static_cast<std::uint64_t>(header->ts.tv_sec) * 1000000ULL +
                          static_cast<std::uint64_t>(header->ts.tv_usec);
    packet.bytes.assign(data, data + header->caplen);
    packets.push_back(std::move(packet));
  }
  return packets;
}

class CollectSink final : public AlertSink {
 public:
  explicit CollectSink(std::vector<Alert>& collected) : collected_(collected) {}
  void on_alert(const Alert& alert) override { collected_.push_back(alert); }

 private:
  std::vector<Alert>& collected_;
};

std::vector<Alert> replay(const scenario::Result& result, std::uint64_t& frames) {
  Baseline baseline;
  std::string error;
  EXPECT_TRUE(Baseline::load(result.baseline_path, baseline, &error)) << error;

  Pipeline pipeline(std::move(baseline), DetectorConfig{}, AlertPolicy{}, "scenario-test-salt");
  std::vector<Alert> alerts;
  pipeline.alerts().add_sink(std::make_shared<CollectSink>(alerts));

  frames = 0U;
  for (const CapturedPacket& packet : read_capture(result.pcap_path)) {
    CaptureMeta meta;
    meta.timestamp_us = packet.timestamp_us;
    meta.interface_name = result.pcap_path;
    meta.link_type = 127U;
    Frame frame;
    std::string parse_error;
    if (!parse_frame(ByteView(packet.bytes), meta, frame, &parse_error)) {
      EXPECT_TRUE(false) << parse_error;
      return alerts;
    }
    const std::uint64_t now_ms = packet.timestamp_us / 1000U;
    pipeline.process(frame, now_ms, ByteView(packet.bytes));
    pipeline.tick(now_ms);
    ++frames;
  }
  EXPECT_EQ(pipeline.alerts().counters().emitted, alerts.size());
  return alerts;
}

bool parse_args(std::vector<std::string>& args, CliOptions& options, std::string& error) {
  std::vector<char*> argv;
  argv.reserve(args.size());
  for (std::string& argument : args) {
    argv.push_back(argument.data());
  }
  return parse_cli(static_cast<int>(argv.size()), argv.data(), options, error);
}

TEST(ScenarioNameTest, ParsesEveryNameAndRejectsUnknown) {
  const std::vector<std::string> names = scenario::available_names();
  const std::vector<std::string> expected = {
      "benign",           "evil-twin",      "security-downgrade", "unexpected-channel",
      "fingerprint-mismatch", "sequence-anomaly", "karma",         "beacon-flood",
      "deauth",           "mixed"};
  EXPECT_EQ(names, expected);

  for (const std::string& name : names) {
    scenario::Kind kind = scenario::Kind::Mixed;
    std::string error;
    ASSERT_TRUE(scenario::parse_name(name, kind, &error)) << error;
    EXPECT_EQ(std::string(scenario::to_string(kind)), name);
    EXPECT_FALSE(scenario::description(kind).empty());
  }

  scenario::Kind kind = scenario::Kind::Mixed;
  std::string error;
  EXPECT_FALSE(scenario::parse_name("not-a-scenario", kind, &error));
  EXPECT_NE(error.find("unknown scenario"), std::string::npos);
}

TEST(ScenarioGenerationTest, GeneratesEveryNamedScenario) {
  for (const std::string& name : scenario::available_names()) {
    scenario::Kind kind = scenario::Kind::Mixed;
    ASSERT_TRUE(scenario::parse_name(name, kind));

    const std::string path = scenario_dir("all-" + name);
    reset_dir(path);
    scenario::Options options;
    options.kind = kind;
    options.start_us = kStartUs;
    scenario::Result result;
    std::string error;
    ASSERT_TRUE(scenario::generate(options, path, result, &error)) << name << ": " << error;

    EXPECT_EQ(result.name, name);
    EXPECT_EQ(result.kind, kind);
    EXPECT_TRUE(fs::exists(result.pcap_path));
    EXPECT_TRUE(fs::exists(result.baseline_path));
    EXPECT_TRUE(fs::exists(result.manifest_path));

    const std::vector<CapturedPacket> packets = read_capture(result.pcap_path);
    ASSERT_EQ(packets.size(), result.frame_count) << name;
    EXPECT_GT(result.frame_count, 0U);
    for (const CapturedPacket& packet : packets) {
      CaptureMeta meta;
      meta.timestamp_us = packet.timestamp_us;
      meta.interface_name = result.pcap_path;
      Frame frame;
      std::string parse_error;
      EXPECT_TRUE(parse_frame(ByteView(packet.bytes), meta, frame, &parse_error)) << parse_error;
      EXPECT_EQ(frame.meta.timestamp_us, packet.timestamp_us);
    }

    Baseline baseline;
    ASSERT_TRUE(Baseline::load(result.baseline_path, baseline, &error)) << name << ": " << error;
    EXPECT_EQ(baseline.access_points.size(), result.baseline_ap_count) << name;

    const json manifest = read_json(result.manifest_path);
    EXPECT_EQ(manifest.at("manifest_schema"), "1");
    EXPECT_EQ(manifest.at("generator"), "notEvilWifianymore");
    EXPECT_EQ(manifest.at("scenario"), name);
    EXPECT_EQ(manifest.at("link_type"), 127);
    EXPECT_EQ(manifest.at("start_timestamp_us"), kStartUs);
    EXPECT_EQ(manifest.at("frame_count").get<std::uint64_t>(), result.frame_count);
    EXPECT_EQ(manifest.at("files").at("pcap"), name + ".pcap");
    EXPECT_EQ(manifest.at("files").at("baseline"), name + ".baseline.json");
    EXPECT_EQ(manifest.at("files").at("manifest"), name + ".manifest.json");
  }
}

TEST(ScenarioGenerationTest, IsByteIdenticalForTheSameInputs) {
  const std::string first = scenario_dir("deterministic-a");
  const std::string second = scenario_dir("deterministic-b");
  reset_dir(first);
  reset_dir(second);

  scenario::Options options;
  options.kind = scenario::Kind::Benign;
  options.start_us = 123456789ULL;
  scenario::Result first_result;
  scenario::Result second_result;
  std::string error;
  ASSERT_TRUE(scenario::generate(options, first, first_result, &error)) << error;
  ASSERT_TRUE(scenario::generate(options, second, second_result, &error)) << error;

  const std::vector<std::string> file_names = {"benign.pcap", "benign.baseline.json",
                                               "benign.manifest.json"};
  for (const std::string& file_name : file_names) {
    EXPECT_EQ(read_file(fs::path(first) / file_name), read_file(fs::path(second) / file_name))
        << file_name;
  }

  const json manifest = read_json(first_result.manifest_path);
  EXPECT_EQ(manifest.at("start_timestamp_us"), 123456789ULL);

  options.start_us = 0xFFFFFFFFULL * 1000000ULL;
  scenario::Result rejected;
  EXPECT_FALSE(scenario::generate(options, first, rejected, &error));
  EXPECT_NE(error.find("too large"), std::string::npos);
}

TEST(ScenarioGenerationTest, LearnsBaselineOnlyFromMarkedFrames) {
  const std::string path = scenario_dir("baseline-exclusion");
  reset_dir(path);

  scenario::Options options;
  options.kind = scenario::Kind::EvilTwin;
  options.start_us = kStartUs;
  scenario::Result result;
  std::string error;
  ASSERT_TRUE(scenario::generate(options, path, result, &error)) << error;

  Baseline baseline;
  ASSERT_TRUE(Baseline::load(result.baseline_path, baseline, &error)) << error;
  ASSERT_EQ(baseline.access_points.size(), 1U);
  EXPECT_EQ(to_string(baseline.access_points.front().bssid), std::string(kLegitBssid));
  EXPECT_EQ(baseline.access_points.front().ssid, "Home");
  EXPECT_EQ(baseline.access_points.front().security, "WPA2");

  const json manifest = read_json(result.manifest_path);
  const std::set<std::string> rules =
      manifest.at("target_rules").get<std::set<std::string>>();
  EXPECT_TRUE(rules.count("ET-001") == 1U);
  EXPECT_TRUE(rules.count("ET-007") == 1U);
  EXPECT_TRUE(rules.count("ET-002") == 0U);
}

TEST(ScenarioReplayTest, BenignCaptureEmitsNoAlerts) {
  const std::string path = scenario_dir("benign-replay");
  reset_dir(path);

  scenario::Options options;
  options.kind = scenario::Kind::Benign;
  options.start_us = kStartUs;
  scenario::Result result;
  std::string error;
  ASSERT_TRUE(scenario::generate(options, path, result, &error)) << error;

  std::uint64_t frames = 0U;
  const std::vector<Alert> alerts = replay(result, frames);
  EXPECT_EQ(frames, 2U);
  EXPECT_TRUE(alerts.empty());
}

TEST(ScenarioReplayTest, MixedCaptureTriggersEveryDocumentedRule) {
  const std::string path = scenario_dir("mixed-replay");
  reset_dir(path);

  scenario::Options options;
  options.kind = scenario::Kind::Mixed;
  options.start_us = kStartUs;
  scenario::Result result;
  std::string error;
  ASSERT_TRUE(scenario::generate(options, path, result, &error)) << error;

  std::uint64_t frames = 0U;
  const std::vector<Alert> alerts = replay(result, frames);
  EXPECT_EQ(frames, result.frame_count);
  EXPECT_GE(alerts.size(), result.target_rules.size());

  std::set<std::string> observed;
  for (const Alert& alert : alerts) {
    observed.insert(alert.rule);
  }
  for (const std::string& rule : result.target_rules) {
    EXPECT_EQ(observed.count(rule), 1U) << "missing " << rule;
  }
}

TEST(ScenarioCliTest, ParsesListAndGenerationCommandsWithoutConfigDiscovery) {
  CliOptions options;
  std::string error;

  std::vector<std::string> list_args = {"notevilwifianymore", "scenario", "--list"};
  ASSERT_TRUE(parse_args(list_args, options, error)) << error;
  EXPECT_EQ(options.mode, CliOptions::Mode::Scenario);
  EXPECT_TRUE(options.scenario_list);
  EXPECT_TRUE(options.config_source.empty());
  EXPECT_TRUE(options.config.interfaces.empty());
  EXPECT_TRUE(validate_for_mode(options.mode, options.config).empty());

  options = CliOptions{};
  std::vector<std::string> generate_args = {
      "notevilwifianymore", "scenario",          "--name", "evil-twin",
      "--output-dir",       scenario_dir("cli"), "--start-us", "4242"};
  ASSERT_TRUE(parse_args(generate_args, options, error)) << error;
  EXPECT_EQ(options.mode, CliOptions::Mode::Scenario);
  EXPECT_FALSE(options.scenario_list);
  EXPECT_EQ(options.scenario_name, "evil-twin");
  EXPECT_EQ(options.scenario_output_dir, scenario_dir("cli"));
  EXPECT_EQ(options.scenario_start_us, 4242ULL);
  scenario::Kind kind = scenario::Kind::Mixed;
  ASSERT_TRUE(scenario::parse_name(options.scenario_name, kind));
  EXPECT_EQ(kind, scenario::Kind::EvilTwin);
  EXPECT_TRUE(options.config.interfaces.empty());

  options = CliOptions{};
  std::vector<std::string> unknown_args = {"notevilwifianymore", "scenario", "--name",
                                           "nope", "--output-dir", scenario_dir("cli")};
  EXPECT_FALSE(parse_args(unknown_args, options, error));
  EXPECT_NE(error.find("unknown scenario"), std::string::npos);

  options = CliOptions{};
  std::vector<std::string> missing_args = {"notevilwifianymore", "scenario", "--output-dir",
                                           scenario_dir("cli")};
  EXPECT_FALSE(parse_args(missing_args, options, error));
  EXPECT_NE(error.find("requires --name"), std::string::npos);

  options = CliOptions{};
  std::vector<std::string> conflicting_args = {"notevilwifianymore", "scenario", "--list",
                                               "--name", "benign"};
  EXPECT_FALSE(parse_args(conflicting_args, options, error));
  EXPECT_NE(error.find("--list cannot"), std::string::npos);
}

}  // namespace
}  // namespace newa
