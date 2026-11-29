#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "newa/alert/alert.hpp"
#include "newa/alert/alert_io.hpp"
#include "newa/app/cli.hpp"
#include "newa/core/types.hpp"
#include "newa/integrations/integrations.hpp"

namespace newa {
namespace {

using json = nlohmann::json;

bool parse_args(const std::vector<std::string>& arguments, CliOptions& options,
                std::string& error) {
  std::vector<std::string> values{"notevilwifianymore"};
  values.insert(values.end(), arguments.begin(), arguments.end());
  std::vector<char*> argv;
  argv.reserve(values.size());
  for (std::string& argument : values) {
    argv.push_back(argument.data());
  }
  return parse_cli(static_cast<int>(argv.size()), argv.data(), options, error);
}

std::filesystem::path temporary_directory(const std::string& label) {
  const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
  const std::filesystem::path path =
      std::filesystem::temp_directory_path() / ("newa-phase5-" + label + "-" +
                                                std::to_string(stamp));
  std::filesystem::create_directories(path);
  return path;
}

Alert make_alert(const std::string& id, Severity severity, std::uint64_t timestamp_ms,
                 const std::string& rule = "ET-001") {
  Alert alert;
  alert.id = id;
  alert.rule = rule;
  alert.severity = severity;
  alert.confidence = 0.875;
  alert.timestamp_ms = timestamp_ms;
  alert.channel = 44U;
  alert.band = "5";
  alert.bssid = "aa:bb:cc:dd:ee:ff";
  alert.ssid = "Lab-AP";
  alert.src = "client-1";
  alert.dst = "client-2";
  alert.rssi_dbm = -61;
  alert.trust_score = 77;
  alert.explanation = "security downgrade observed";
  alert.evidence_ref = "capture.pcap:44";
  alert.recommended_action = "Verify with the network owner";
  return alert;
}

void write_text(const std::filesystem::path& path, const std::string& content) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output << content;
}

std::string read_text(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  std::ostringstream buffer;
  buffer << input.rdbuf();
  return buffer.str();
}

TEST(AlertIoTest, RoundTripsAndDecodesJsonLineStrictly) {
  const Alert alert = make_alert("newa-100", Severity::Critical, 1700000000123ULL);
  Alert decoded;
  std::string error;
  ASSERT_TRUE(parse_alert_line(alert.to_json_line(), decoded, &error)) << error;
  EXPECT_EQ(decoded.to_json_line(), alert.to_json_line());
  EXPECT_EQ(decoded.trust_score, 77);
  EXPECT_EQ(decoded.rssi_dbm, -61);

  json changed = alert.to_json();
  changed["schema_version"] = "9.9";
  EXPECT_FALSE(alert_from_json(changed, decoded, &error));
  EXPECT_NE(error.find("unsupported alert schema version"), std::string::npos);

  changed = alert.to_json();
  changed.erase("evidence_ref");
  EXPECT_FALSE(alert_from_json(changed, decoded, &error));
  EXPECT_NE(error.find("missing field"), std::string::npos);

  changed = alert.to_json();
  changed["unexpected"] = true;
  EXPECT_FALSE(alert_from_json(changed, decoded, &error));
  EXPECT_NE(error.find("unexpected fields"), std::string::npos);

  EXPECT_FALSE(parse_alert_line("not json", decoded, &error));
  EXPECT_NE(error.find("invalid JSON"), std::string::npos);
}

TEST(AlertIoTest, LoadsDeduplicatesAndFiltersAlerts) {
  const std::filesystem::path directory = temporary_directory("source");
  const std::string path = (directory / "alerts.jsonl").string();
  const Alert older = make_alert("newa-1", Severity::Low, 1000U);
  const Alert newer = make_alert("newa-2", Severity::High, 3000U);
  const Alert middle = make_alert("newa-3", Severity::High, 2000U, "ET-007");
  write_text(path, older.to_json_line() + newer.to_json_line() + newer.to_json_line() +
                       middle.to_json_line());

  AlertSourceOptions source;
  source.jsonl_paths.push_back(path);
  source.max_alerts = 10U;
  source.filter.has_severity = true;
  source.filter.severity = Severity::High;

  std::vector<Alert> alerts;
  std::string error;
  ASSERT_TRUE(load_alerts(source, alerts, &error)) << error;
  ASSERT_EQ(alerts.size(), 2U);
  EXPECT_EQ(alerts.front().id, "newa-2");
  EXPECT_EQ(alerts.back().id, "newa-3");

  source.filter.rules.push_back("ET-007");
  ASSERT_TRUE(load_alerts(source, alerts, &error)) << error;
  ASSERT_EQ(alerts.size(), 1U);
  EXPECT_EQ(alerts.front().id, "newa-3");

  source.filter = HistoryFilter{};
  source.max_alerts = 1U;
  ASSERT_TRUE(load_alerts(source, alerts, &error)) << error;
  ASSERT_EQ(alerts.size(), 1U);
  EXPECT_EQ(alerts.front().id, "newa-2");
}

TEST(IntegrationFormatTest, ProducesDeterministicStructuredRecords) {
  Alert alert = make_alert("newa-9", Severity::Critical, 1700000000123ULL,
                           "ET-001|with=pipe\\slash");
  alert.ssid = "Lab\tAP\nsecond";
  alert.explanation = "value=with equals";

  EXPECT_EQ(integrations::format_alert(alert, integrations::ExportFormat::Jsonl),
            alert.to_json_line());

  const std::string cef = integrations::format_alert(alert, integrations::ExportFormat::Cef);
  EXPECT_EQ(cef.rfind("CEF:0|notEvilWifianymore|passive-wids|1.0|", 0), 0U);
  EXPECT_NE(cef.find("app=ET-001|with\\=pipe\\\\slash"), std::string::npos);
  EXPECT_NE(cef.find("msg=value\\=with equals"), std::string::npos);
  EXPECT_NE(cef.find("|10|"), std::string::npos);

  const std::string leef = integrations::format_alert(alert, integrations::ExportFormat::Leef);
  EXPECT_EQ(leef.rfind("LEEF:1.0|notEvilWifianymore|passive-wids|1.0|", 0), 0U);
  EXPECT_NE(leef.find("ssid=Lab\\tAP\\nsecond"), std::string::npos);

  const std::string splunk = integrations::format_alert(alert, integrations::ExportFormat::Splunk);
  EXPECT_NE(splunk.find("time=\"2023-11-14T22:13:20.123Z\""), std::string::npos);
  EXPECT_NE(splunk.find("rule=\"ET-001|with=pipe\\\\slash\""), std::string::npos);
  EXPECT_NE(splunk.find("trust_score=77"), std::string::npos);

  integrations::ExportFormat parsed = integrations::ExportFormat::Jsonl;
  std::string error;
  ASSERT_TRUE(integrations::parse_format("CEF", parsed, &error));
  EXPECT_EQ(parsed, integrations::ExportFormat::Cef);
  EXPECT_FALSE(integrations::parse_format("soap", parsed, &error));
  EXPECT_NE(error.find("unsupported export format"), std::string::npos);
}

TEST(AlertForwarderTest, AppendsToFileAndReportsStats) {
  const std::filesystem::path directory = temporary_directory("forward-file");
  const std::string path = (directory / "out" / "alerts.jsonl").string();
  integrations::ForwarderOptions options;
  options.file_path = path;
  options.format = integrations::ExportFormat::Jsonl;
  std::string error;
  auto forwarder = integrations::make_alert_forwarder(options, &error);
  ASSERT_NE(forwarder, nullptr) << error;

  const Alert first = make_alert("newa-1", Severity::Low, 1000U);
  const Alert second = make_alert("newa-2", Severity::High, 2000U);
  forwarder->on_alert(first);
  forwarder->on_alert(second);
  ASSERT_TRUE(forwarder->flush(&error)) << error;

  const std::string content = read_text(path);
  EXPECT_EQ(content, first.to_json_line() + second.to_json_line());
  const integrations::ForwarderStats stats = forwarder->stats();
  EXPECT_EQ(stats.file_records, 2U);
  EXPECT_EQ(stats.syslog_records, 0U);
  EXPECT_EQ(stats.failures, 0U);
  EXPECT_TRUE(stats.last_error.empty());
  EXPECT_EQ(::access(path.c_str(), R_OK | W_OK), 0);

  options.file_path.clear();
  EXPECT_EQ(integrations::make_alert_forwarder(options, &error), nullptr);
  EXPECT_NE(error.find("requires a file path"), std::string::npos);

  const std::filesystem::path blocked = directory / "blocked";
  write_text(blocked, "not a directory");
  options.file_path = (blocked / "alerts.jsonl").string();
  EXPECT_EQ(integrations::make_alert_forwarder(options, &error), nullptr);
  EXPECT_NE(error.find("cannot create forwarding directory"), std::string::npos);
}

TEST(AlertForwarderTest, SendsToLocalUnixDatagramSocketOnly) {
  const std::filesystem::path directory = temporary_directory("forward-syslog");
  const std::string socket_path = (directory / "syslog.sock").string();
  const int server = ::socket(AF_UNIX, SOCK_DGRAM, 0);
  ASSERT_GE(server, 0);
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  ASSERT_LT(socket_path.size(), sizeof(address.sun_path));
  std::memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1U);
  ASSERT_EQ(::bind(server, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);

  integrations::ForwarderOptions options;
  options.syslog_socket = socket_path;
  options.format = integrations::ExportFormat::Jsonl;
  std::string error;
  auto forwarder = integrations::make_alert_forwarder(options, &error);
  ASSERT_NE(forwarder, nullptr) << error;

  const Alert alert = make_alert("newa-7", Severity::High, 1700000000123ULL);
  forwarder->on_alert(alert);
  const integrations::ForwarderStats stats = forwarder->stats();
  EXPECT_EQ(stats.syslog_records, 1U);
  EXPECT_EQ(stats.failures, 0U);

  char buffer[8192]{};
  const ssize_t received = ::recv(server, buffer, sizeof(buffer), MSG_DONTWAIT);
  ASSERT_GT(received, 0);
  const std::string payload(buffer, static_cast<std::size_t>(received));
  EXPECT_EQ(payload.rfind("<19>", 0), 0U);
  const json parsed = json::parse(payload.substr(4));
  EXPECT_EQ(parsed.at("id"), "newa-7");

  ::close(server);
  std::filesystem::remove(socket_path);
}

TEST(IntegrationCliTest, ParsesExportAndForwardWithoutConfigDiscovery) {
  CliOptions options;
  std::string error;
  ASSERT_TRUE(parse_args({"export", "--db", "history.sqlite", "--format", "CEF", "--output",
                          "alerts.cef", "--limit", "50"},
                         options, error))
      << error;
  EXPECT_EQ(options.mode, CliOptions::Mode::Export);
  EXPECT_TRUE(options.config.interfaces.empty());
  EXPECT_TRUE(options.config_source.empty());
  EXPECT_EQ(options.export_format, "CEF");
  EXPECT_EQ(options.export_output, "alerts.cef");
  EXPECT_EQ(options.source_limit, 50U);
  EXPECT_TRUE(validate_for_mode(options.mode, options.config).empty());

  options = CliOptions{};
  ASSERT_TRUE(parse_args({"forward", "--jsonl", "alerts.jsonl", "--target", "syslog", "--socket",
                          "/tmp/newa-test.sock", "--format", "leef"},
                         options, error))
      << error;
  EXPECT_EQ(options.mode, CliOptions::Mode::Forward);
  EXPECT_EQ(options.forward_target, "syslog");
  EXPECT_EQ(options.forward_socket, "/tmp/newa-test.sock");
  EXPECT_EQ(options.forward_format, "leef");
}

TEST(IntegrationCliTest, RejectsInvalidFormatTargetAndSyslogWithoutSocket) {
  CliOptions options;
  std::string error;
  EXPECT_FALSE(parse_args({"export", "--jsonl", "alerts.jsonl", "--format", "soap", "--output",
                           "out.txt"},
                          options, error));
  EXPECT_NE(error.find("unsupported export format"), std::string::npos);

  options = CliOptions{};
  EXPECT_FALSE(parse_args({"forward", "--jsonl", "alerts.jsonl", "--target", "syslog"},
                          options, error));
  EXPECT_NE(error.find("requires --socket"), std::string::npos);

  options = CliOptions{};
  EXPECT_FALSE(parse_args({"forward", "--jsonl", "alerts.jsonl", "--target", "http"},
                          options, error));
  EXPECT_NE(error.find("invalid --target"), std::string::npos);

  options = CliOptions{};
  EXPECT_FALSE(parse_args({"forward", "--jsonl", "alerts.jsonl", "--target", "syslog",
                           "--socket", "/tmp/x", "--output", "out.txt"},
                          options, error));
  EXPECT_NE(error.find("only valid with --target file"), std::string::npos);
}

TEST(LiveForwardingCliTest, ParsesStartupOnlyForwardingOptions) {
  CliOptions options;
  std::string error;
  ASSERT_TRUE(parse_args({"monitor", "-i", "wlan0", "--forward-file", "forwarded.jsonl",
                          "--forward-format", "splunk"},
                         options, error))
      << error;
  EXPECT_EQ(options.mode, CliOptions::Mode::Monitor);
  EXPECT_EQ(options.live_forward_file, "forwarded.jsonl");
  EXPECT_TRUE(options.live_forward_socket.empty());
  EXPECT_EQ(options.live_forward_format, "splunk");

  options = CliOptions{};
  ASSERT_TRUE(parse_args({"replay", "--read", "capture.pcap", "--forward-syslog",
                          "/tmp/newa-forward.sock", "--forward-format", "cef"},
                         options, error))
      << error;
  EXPECT_EQ(options.mode, CliOptions::Mode::Replay);
  EXPECT_TRUE(options.live_forward_file.empty());
  EXPECT_EQ(options.live_forward_socket, "/tmp/newa-forward.sock");
  EXPECT_EQ(options.live_forward_format, "cef");

  options = CliOptions{};
  EXPECT_FALSE(parse_args({"monitor", "-i", "wlan0", "--forward-file", "forwarded.jsonl",
                           "--forward-format", "smtp"},
                          options, error));
  EXPECT_NE(error.find("unsupported export format"), std::string::npos);
}

}  // namespace
}  // namespace newa
