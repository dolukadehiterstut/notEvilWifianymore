#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <pcap.h>

#include "newa/alert/alert_manager.hpp"
#include "newa/alert/evidence.hpp"
#include "newa/alert/rules.hpp"
#include "newa/app/cli.hpp"
#include "newa/app/config.hpp"
#include "newa/app/pipeline.hpp"
#include "newa/baseline/baseline.hpp"
#include "newa/capture/capture.hpp"
#include "newa/core/hash.hpp"
#include "newa/core/types.hpp"
#include "newa/detect/detector.hpp"
#include "newa/output/console.hpp"
#include "newa/parse/frame.hpp"
#include "newa/trust/trust_score.hpp"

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

std::string temp_dir(std::string_view name) {
  const std::string path = "/tmp/opencode/newa-phase2a-" + std::string(name);
  std::error_code ec;
  std::filesystem::remove_all(path, ec);
  std::filesystem::create_directories(path, ec);
  return path;
}

void write_file(const std::string& path, std::string_view content) {
  std::error_code ec;
  std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  ASSERT_TRUE(output) << "cannot write " << path;
  output.write(content.data(), static_cast<std::streamsize>(content.size()));
}

bool parse_args(CliOptions& options, std::string& error, std::vector<std::string> args) {
  std::vector<char*> argv;
  argv.reserve(args.size());
  for (std::string& argument : args) {
    argv.push_back(argument.data());
  }
  return parse_cli(static_cast<int>(argv.size()), argv.data(), options, error);
}

std::size_t file_count(const std::string& directory) {
  std::size_t count = 0U;
  for (const auto& entry : std::filesystem::directory_iterator(directory)) {
    if (entry.is_regular_file()) {
      ++count;
    }
  }
  return count;
}

Alert sample_alert(std::string_view rule, Severity severity) {
  Alert alert;
  alert.rule = std::string(rule);
  alert.severity = severity;
  alert.confidence = 0.7;
  alert.timestamp_ms = 1000U;
  alert.bssid = "aa:bb:cc:dd:ee:ff";
  alert.ssid = "Home";
  alert.explanation = "phase2a test alert";
  return alert;
}

TEST(RulesTest, LoadsPerRuleOverridesAndThresholds) {
  const std::string path = temp_dir("rules-load") + "/rules.yaml";
  write_file(path,
             "rules:\n"
             "  ET-001:\n"
             "    enabled: false\n"
             "  DA-001:\n"
             "    severity: CRITICAL\n"
             "    confidence: 0.42\n"
             "    threshold: 9\n");
  std::string error;
  const RuleSet rules = RuleSet::load(path, &error);
  ASSERT_TRUE(error.empty()) << error;
  EXPECT_EQ(rules.size(), 2U);
  EXPECT_FALSE(rules.enabled("ET-001"));
  EXPECT_TRUE(rules.enabled("ET-002"));
  EXPECT_EQ(rules.severity("DA-001", Severity::Low), Severity::Critical);
  EXPECT_DOUBLE_EQ(rules.confidence("DA-001", 0.9), 0.42);
  EXPECT_EQ(rules.threshold("DA-001", 6U), 9U);
  EXPECT_EQ(with_rule_thresholds(DetectorConfig{}, rules).deauth_rate_threshold, 9U);
}

TEST(RulesTest, RejectsUnknownRuleAndInvalidValues) {
  const std::string directory = temp_dir("rules-invalid");
  std::string error;

  const std::string unknown = directory + "/unknown.yaml";
  write_file(unknown, "rules:\n  XX-999:\n    enabled: true\n");
  (void)RuleSet::load(unknown, &error);
  EXPECT_NE(error.find("unknown rule ID"), std::string::npos) << error;

  error.clear();
  const std::string bad_severity = directory + "/severity.yaml";
  write_file(bad_severity, "DA-001:\n  severity: BOGUS\n");
  RuleSet::load(bad_severity, &error);
  EXPECT_NE(error.find("invalid severity"), std::string::npos) << error;

  error.clear();
  const std::string bad_threshold = directory + "/threshold.yaml";
  write_file(bad_threshold, "DA-001:\n  threshold: 0\n");
  RuleSet::load(bad_threshold, &error);
  EXPECT_NE(error.find("between 1 and 10000"), std::string::npos) << error;

  error.clear();
  const std::string unsupported = directory + "/unsupported.yaml";
  write_file(unsupported, "ET-001:\n  threshold: 3\n");
  RuleSet::load(unsupported, &error);
  EXPECT_NE(error.find("no configurable threshold"), std::string::npos) << error;
}

TEST(AlertManagerTest, RuleOverridesAndMinimumSeverityAreApplied) {
  const std::string path = temp_dir("alert-rules") + "/rules.yaml";
  write_file(path,
             "rules:\n"
             "  ET-001:\n"
             "    enabled: false\n"
             "  DA-001:\n"
             "    severity: CRITICAL\n"
             "    confidence: 0.42\n");
  std::string error;
  const RuleSet rules = RuleSet::load(path, &error);
  ASSERT_TRUE(error.empty()) << error;

  AlertPolicy policy;
  policy.dedup_window_ms = 0U;
  policy.rule_cooldown_ms = 0U;
  policy.global_rate_per_minute = 0U;
  policy.minimum_severity = Severity::High;
  AlertManager manager(policy);
  manager.set_rules(std::make_shared<RuleSet>(rules));
  std::vector<Alert> collected;
  manager.add_sink(std::make_shared<CollectSink>(collected));

  manager.emit(sample_alert("ET-001", Severity::Critical));
  manager.emit(sample_alert("DA-001", Severity::Info));
  manager.emit(sample_alert("DA-002", Severity::Low));

  ASSERT_EQ(collected.size(), 1U);
  EXPECT_EQ(collected[0].rule, "DA-001");
  EXPECT_EQ(collected[0].severity, Severity::Critical);
  EXPECT_DOUBLE_EQ(collected[0].confidence, 0.42);
  EXPECT_EQ(manager.counters().rules_disabled, 1U);
  EXPECT_EQ(manager.counters().rules_overridden, 1U);
  EXPECT_EQ(manager.counters().severity_filtered, 1U);
}

TEST(ConfigTest, LoadsAllDetectorAndAlertDefaultsFromYaml) {
  const std::string path = temp_dir("config-all") + "/config.yaml";
  write_file(path,
             "interfaces: [wlan1]\n"
             "baseline: /tmp/newa-baseline.json\n"
             "detectors:\n"
             "  sequence_backstep_threshold: 64\n"
             "  sequence_anomaly_count: 7\n"
             "  sequence_window_ms: 9000\n"
             "  maximum_tracked_entries: 8192\n"
             "  prune_batch: 1024\n"
             "alerts:\n"
             "  maximum_tracked_keys: 8192\n"
             "  minimum_severity: critical\n");
  std::string error;
  const Config config = Config::load(path, &error);
  ASSERT_TRUE(error.empty()) << error;
  EXPECT_EQ(config.detectors.sequence_backstep_threshold, 64U);
  EXPECT_EQ(config.detectors.sequence_anomaly_count, 7U);
  EXPECT_EQ(config.detectors.sequence_window_ms, 9000U);
  EXPECT_EQ(config.detectors.maximum_tracked_entries, 8192U);
  EXPECT_EQ(config.detectors.prune_batch, 1024U);
  EXPECT_EQ(config.alerts.maximum_tracked_keys, 8192U);
  EXPECT_EQ(config.alerts.minimum_severity, Severity::Critical);
  EXPECT_TRUE(config.validate().empty());
}

TEST(ConfigTest, CliOverridesEnvironmentAndYaml) {
  const std::string directory = temp_dir("config-precedence");
  const std::string config_path = directory + "/config.yaml";
  const std::string yaml_rules = directory + "/yaml-rules.yaml";
  const std::string env_rules = directory + "/env-rules.yaml";
  write_file(config_path,
             "interfaces: [yaml0]\n"
             "baseline: /tmp/yaml-baseline.json\n"
             "json_log: /tmp/yaml.jsonl\n"
             "alerts:\n"
             "  minimum_severity: LOW\n"
             "rules_file: " + yaml_rules + "\n");
  write_file(yaml_rules, "rules: {}\n");
  write_file(env_rules, "rules: {}\n");

  ::setenv("NEWA_JSON_LOG", "/tmp/env.jsonl", 1);
  ::setenv("NEWA_MIN_SEVERITY", "medium", 1);
  ::setenv("NEWA_RAW_MACS", "1", 1);
  ::setenv("NEWA_RULES", env_rules.c_str(), 1);

  CliOptions options;
  options.mode = CliOptions::Mode::Monitor;
  options.config_path = config_path;
  options.json_log_stdout = true;
  options.min_severity_text = "high";
  options.interfaces.push_back("cli0");
  options.evidence = true;
  options.evidence_dir = directory + "/evidence";

  Config config;
  std::string error;
  std::string source;
  ASSERT_TRUE(load_effective_config(options, config, error, source)) << error;
  EXPECT_EQ(config.json_log_path, "-");
  EXPECT_TRUE(config.privacy.raw_macs);
  EXPECT_EQ(config.alerts.minimum_severity, Severity::High);
  EXPECT_EQ(config.interfaces, std::vector<std::string>{"cli0"});
  EXPECT_EQ(config.rules_path, env_rules);
  EXPECT_TRUE(config.evidence.enabled);
  EXPECT_EQ(config.evidence.directory, directory + "/evidence");
  EXPECT_EQ(source.rfind("CLI -c", 0U), 0U);

  ::unsetenv("NEWA_JSON_LOG");
  ::unsetenv("NEWA_MIN_SEVERITY");
  ::unsetenv("NEWA_RAW_MACS");
  ::unsetenv("NEWA_RULES");
}

TEST(CliTest, ReplayDoesNotRequireInterfacesAndMonitorStillDoes) {
  const std::string directory = temp_dir("cli-modes");
  const std::string config_path = directory + "/config.yaml";
  const std::string capture_path = directory + "/input.pcap";
  write_file(config_path, "baseline: " + directory + "/baseline.json\n");
  write_file(capture_path, std::string_view());

  CliOptions replay;
  std::string error;
  ASSERT_TRUE(parse_args(replay, error,
                         {"notevilwifianymore", "replay", "-c", config_path, "-r",
                          capture_path}))
      << error;
  EXPECT_EQ(replay.mode, CliOptions::Mode::Replay);
  EXPECT_TRUE(replay.config.interfaces.empty());

  CliOptions monitor;
  EXPECT_FALSE(parse_args(monitor, error,
                          {"notevilwifianymore", "monitor", "-c", config_path}));
  EXPECT_NE(error.find("no interfaces configured"), std::string::npos) << error;
}

TEST(ConfigTest, DiscoversConfigFromEnvironment) {
  const std::string directory = temp_dir("config-discovery");
  const std::string config_path = directory + "/config.yaml";
  write_file(config_path, "interfaces: [wlan9]\n");
  ::setenv("NEWA_CONFIG", config_path.c_str(), 1);
  std::string source;
  const std::string discovered = discover_config_path(&source);
  ::unsetenv("NEWA_CONFIG");
  EXPECT_EQ(discovered, config_path);
  EXPECT_EQ(source, "NEWA_CONFIG=" + config_path);
}

TEST(PrivacyTest, ClientAddressesArePseudonymizedByDefault) {
  const auto bytes = test::management_frame(0x0cU, "aa:bb:cc:dd:ee:ff",
                                            "66:77:88:99:aa:bb", 7U, 1U,
                                            "aa:bb:cc:dd:ee:ff");
  const Frame frame = test::parse(bytes, 1000000U);
  ASSERT_EQ(frame.kind, FrameKind::Deauthentication);

  const FrameEvent pseudonymous = make_frame_event(frame, "lab-salt", 1000U, false);
  EXPECT_EQ(pseudonymous.bssid, "aa:bb:cc:dd:ee:ff");
  EXPECT_EQ(pseudonymous.src, "aa:bb:cc:dd:ee:ff");
  EXPECT_EQ(pseudonymous.dst, pseudonymize_mac(test::mac("66:77:88:99:aa:bb"), "lab-salt"));
  EXPECT_NE(pseudonymous.dst, "66:77:88:99:aa:bb");

  const FrameEvent raw = make_frame_event(frame, "lab-salt", 1000U, true);
  EXPECT_EQ(raw.dst, "66:77:88:99:aa:bb");
}

TEST(TrustTest, ScoreIsExplainableAndReflectsBaselineMismatch) {
  Baseline baseline;
  ApBaseline ap;
  ap.bssid = test::mac("aa:bb:cc:dd:ee:ff");
  ap.ssid = "Home";
  ap.security = "WPA2";
  ap.fingerprint = 42U;
  ap.rssi_min = -50;
  ap.rssi_max = -40;
  ap.clock.samples = 8U;
  ap.clock.slope_us_per_second = 0.0;
  baseline.access_points.push_back(ap);
  const BaselineView view(baseline);

  TrustScorer scorer(view);
  scorer.observe("aa:bb:cc:dd:ee:ff", "Home", "WPA2", 42U, -45, 1000000U, 0U);
  scorer.observe("aa:bb:cc:dd:ee:ff", "Home", "WPA2", 42U, -45, 1000000U, 3000U);
  const TrustResult matching = scorer.score("aa:bb:cc:dd:ee:ff", 3000U);
  EXPECT_EQ(matching.score, 100);
  EXPECT_NE(matching.factors.find("baseline=30/30"), std::string::npos);
  EXPECT_NE(matching.factors.find("fingerprint=20/20"), std::string::npos);

  scorer.observe("aa:bb:cc:dd:ee:ff", "Home", "WPA2", 99U, -45, 1000000U, 3000U);
  const TrustResult changed = scorer.score("aa:bb:cc:dd:ee:ff", 3000U);
  EXPECT_LT(changed.score, matching.score);
  EXPECT_NE(changed.factors.find("fingerprint=0/20"), std::string::npos);
}

TEST(EvidenceTest, WritesBoundedPcapArtefacts) {
  const std::string directory = temp_dir("evidence-ring");
  EvidenceConfig config;
  config.enabled = true;
  config.directory = directory;
  config.frame_capacity = 8U;
  config.max_alerts = 2U;
  config.max_bytes = 64U * 1024U * 1024U;
  EvidenceRing ring(config);

  EvidenceFrame first;
  first.interface_name = "wlan0";
  first.link_type = 127U;
  first.timestamp_us = 1000000U;
  first.bytes = {0x01U, 0x02U, 0x03U};
  EvidenceFrame second = first;
  second.timestamp_us = 2000000U;
  ring.record(first);
  ring.record(second);
  EXPECT_EQ(ring.tracked_frames(), 2U);

  std::string error;
  const std::string reference = ring.write_for_alert("newa-evidence-test", 127U, &error);
  ASSERT_TRUE(error.empty()) << error;
  ASSERT_FALSE(reference.empty());
  EXPECT_EQ(reference.rfind("newa-newa-evidence-test-", 0U), 0U);
  ASSERT_TRUE(std::filesystem::exists(std::filesystem::path(directory) / reference));

  char pcap_error[PCAP_ERRBUF_SIZE]{};
  pcap_t* handle = pcap_open_offline((std::filesystem::path(directory) / reference).string().c_str(),
                                     pcap_error);
  ASSERT_NE(handle, nullptr) << pcap_error;
  struct HandleGuard {
    pcap_t* value;
    ~HandleGuard() { pcap_close(value); }
  } guard{handle};
  EXPECT_EQ(pcap_datalink(handle), 127);
  pcap_pkthdr* header = nullptr;
  const u_char* data = nullptr;
  EXPECT_EQ(pcap_next_ex(handle, &header, &data), 1);
  EXPECT_EQ(pcap_next_ex(handle, &header, &data), 1);

  EXPECT_FALSE(ring.write_for_alert("alert-2", 127U, &error).empty());
  EXPECT_FALSE(ring.write_for_alert("alert-3", 127U, &error).empty());
  EXPECT_EQ(file_count(directory), 2U);
}

TEST(PipelineTest, EnrichesAlertsWithTrustAndEvidence) {
  const std::string directory = temp_dir("pipeline-evidence");
  Baseline baseline;
  ApBaseline known;
  known.bssid = test::mac("00:11:22:33:44:55");
  known.ssid = "Home";
  known.security = "WPA2";
  baseline.access_points.push_back(known);

  EvidenceConfig evidence;
  evidence.enabled = true;
  evidence.directory = directory;
  Pipeline pipeline(std::move(baseline), DetectorConfig{}, AlertPolicy{}, "fixture-salt",
                    evidence);
  std::vector<Alert> alerts;
  pipeline.alerts().add_sink(std::make_shared<CollectSink>(alerts));

  const auto bytes = test::beacon("aa:bb:cc:dd:ee:ff", "Home", 1U, 2412U, true);
  const Frame frame = test::parse(bytes, 1000000U);
  pipeline.process(frame, 1000U, ByteView(bytes));

  ASSERT_GE(alerts.size(), 1U);
  const auto found = std::find_if(alerts.begin(), alerts.end(), [](const Alert& alert) {
    return alert.rule == "ET-001";
  });
  ASSERT_NE(found, alerts.end());
  EXPECT_GE(found->trust_score, 0);
  EXPECT_NE(found->explanation.find("[trust "), std::string::npos);
  ASSERT_FALSE(found->evidence_ref.empty());
  EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(directory) /
                                      found->evidence_ref));
}

TEST(OutputTest, ConsoleCanWriteHumanOutputToStderr) {
  std::ostringstream captured;
  std::streambuf* original = std::cerr.rdbuf(captured.rdbuf());
  {
    ConsoleOutput output(false, true);
    InterfaceStats stats;
    stats.name = "wlan0";
    output.on_stats({stats});
    output.flush();
  }
  std::cerr.rdbuf(original);
  EXPECT_NE(captured.str().find("wlan0"), std::string::npos);
}

}  // namespace
}  // namespace newa
