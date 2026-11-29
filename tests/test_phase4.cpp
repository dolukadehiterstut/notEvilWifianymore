#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "newa/alert/alert.hpp"
#include "newa/app/cli.hpp"
#include "newa/core/types.hpp"
#include "newa/dashboard/dashboard.hpp"
#include "newa/db/sqlite_history.hpp"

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
      std::filesystem::temp_directory_path() / ("newa-phase4-" + label + "-" +
                                                std::to_string(stamp));
  std::filesystem::create_directories(path);
  return path;
}

void write_text(const std::filesystem::path& path, const std::string& content) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output << content;
}

Alert make_alert(const std::string& id, Severity severity, std::uint64_t timestamp_ms,
                 const std::string& bssid, const std::string& ssid,
                 const std::string& explanation) {
  Alert alert;
  alert.id = id;
  alert.rule = "ET-001";
  alert.severity = severity;
  alert.confidence = 0.75;
  alert.timestamp_ms = timestamp_ms;
  alert.channel = 36U;
  alert.band = "5";
  alert.bssid = bssid;
  alert.ssid = ssid;
  alert.src = "client-1";
  alert.dst = "client-2";
  alert.rssi_dbm = -55;
  alert.trust_score = 42;
  alert.explanation = explanation;
  alert.evidence_ref = "capture.pcap:12";
  alert.recommended_action = "Verify the AP with the network owner";
  return alert;
}

std::string extract_embedded_json(const std::string& html) {
  const std::string marker = "<script id=\"newa-data\" type=\"application/json\">";
  const std::size_t begin = html.find(marker);
  if (begin == std::string::npos) {
    return {};
  }
  const std::size_t data_begin = begin + marker.size();
  const std::size_t end = html.find("</script>", data_begin);
  if (end == std::string::npos) {
    return {};
  }
  return html.substr(data_begin, end - data_begin);
}

TEST(DashboardCliTest, ParsesFileOnlyMode) {
  CliOptions options;
  std::string error;
  ASSERT_TRUE(parse_args({"dashboard", "--db", "history.sqlite", "--jsonl", "alerts.jsonl",
                          "--output", "report.html", "--title", "Lab dashboard", "--limit", "25",
                          "--refresh-seconds", "15", "--severity", "HIGH"},
                         options, error))
      << error;
  EXPECT_EQ(options.mode, CliOptions::Mode::Dashboard);
  EXPECT_TRUE(options.config.interfaces.empty());
  EXPECT_TRUE(options.config_source.empty());
  ASSERT_EQ(options.source_databases.size(), 1U);
  EXPECT_EQ(options.source_databases.front(), "history.sqlite");
  ASSERT_EQ(options.source_jsonl.size(), 1U);
  EXPECT_EQ(options.source_jsonl.front(), "alerts.jsonl");
  EXPECT_EQ(options.dashboard_output, "report.html");
  EXPECT_EQ(options.dashboard_title, "Lab dashboard");
  EXPECT_EQ(options.source_limit, 25U);
  EXPECT_EQ(options.dashboard_refresh_seconds, 15U);
  EXPECT_EQ(options.query_severity_text, "HIGH");
  EXPECT_TRUE(validate_for_mode(options.mode, options.config).empty());
}

TEST(DashboardCliTest, RejectsMissingInputAndBadRefresh) {
  CliOptions options;
  std::string error;
  EXPECT_FALSE(parse_args({"dashboard", "--output", "report.html"}, options, error));
  EXPECT_NE(error.find("at least one --db or --jsonl"), std::string::npos);

  options = CliOptions{};
  EXPECT_FALSE(parse_args({"dashboard", "--db", "history.sqlite", "--output", "report.html",
                           "--refresh-seconds", "100000"},
                          options, error));
  EXPECT_NE(error.find("too large"), std::string::npos);

  options = CliOptions{};
  EXPECT_FALSE(parse_args({"dashboard", "--db", "history.sqlite", "--output", "report.html",
                           "--severity", "BOGUS"},
                          options, error));
  EXPECT_NE(error.find("invalid --severity"), std::string::npos);
}

TEST(DashboardGenerationTest, GeneratesEscapedSelfRefreshingHtml) {
  const std::filesystem::path directory = temporary_directory("generate");
  const std::string database = (directory / "history.sqlite").string();
  const std::string jsonl = (directory / "alerts.jsonl").string();
  const std::string output = (directory / "reports" / "dashboard.html").string();

  std::string error;
  SqliteHistory history(database, &error, true);
  ASSERT_TRUE(history.is_open()) << error;
  const Alert first = make_alert("newa-1", Severity::High, 1000U, "aa:bb:cc:dd:ee:ff",
                                 "Lab<script>alert(1)</script>", "explanation & \"quotes\"");
  const Alert second = make_alert("newa-2", Severity::Info, 2000U, "aa:bb:cc:dd:ee:ff",
                                  "Lab", "known AP");
  ASSERT_TRUE(history.insert(first, &error)) << error;
  ASSERT_TRUE(history.insert(second, &error)) << error;

  const Alert third = make_alert("newa-3", Severity::Critical, 3000U, "11:22:33:44:55:66",
                                 "Guest</script>", "rogue AP");
  std::ofstream input(jsonl, std::ios::binary | std::ios::trunc);
  input << first.to_json_line();  // Duplicate ID must be removed.
  input << third.to_json_line();
  input.close();

  dashboard::Options options;
  options.databases.push_back(database);
  options.jsonl_paths.push_back(jsonl);
  options.output_path = output;
  options.title = "WIDS <report>";
  options.max_alerts = 10U;
  options.refresh_seconds = 17U;
  dashboard::Result result;
  ASSERT_TRUE(dashboard::generate(options, result, &error)) << error;

  EXPECT_EQ(result.alerts, 3U);
  EXPECT_EQ(result.access_points, 2U);
  EXPECT_GE(result.timeline_buckets, 1U);
  EXPECT_EQ(result.output_path, output);

  std::ifstream rendered(output, std::ios::binary);
  ASSERT_TRUE(rendered.is_open());
  std::ostringstream buffer;
  buffer << rendered.rdbuf();
  const std::string html = buffer.str();

  EXPECT_NE(html.find("<meta http-equiv=\"refresh\" content=\"17\">"), std::string::npos);
  EXPECT_NE(html.find("<title>WIDS &lt;report&gt;</title>"), std::string::npos);
  EXPECT_EQ(html.find("https://"), std::string::npos);
  EXPECT_EQ(html.find("http://"), std::string::npos);

  const std::string embedded = extract_embedded_json(html);
  ASSERT_FALSE(embedded.empty());
  EXPECT_EQ(embedded.find("</script>"), std::string::npos);
  EXPECT_NE(embedded.find("\\u003c/script\\u003e"), std::string::npos);

  const json data = json::parse(embedded);
  EXPECT_EQ(data.at("schema_version"), "1");
  EXPECT_EQ(data.at("refresh_seconds"), 17U);
  EXPECT_EQ(data.at("alerts").size(), 3U);
  EXPECT_EQ(data.at("access_points").size(), 2U);
  EXPECT_FALSE(data.at("timeline").empty());
  EXPECT_EQ(data.at("severity_counts").at("HIGH"), 1U);
  EXPECT_EQ(data.at("severity_counts").at("CRITICAL"), 1U);
  EXPECT_EQ(data.at("alerts").at(0).at("id"), "newa-3");
}

TEST(DashboardGenerationTest, RejectsInvalidJsonlAndSupportsEmptySnapshot) {
  const std::filesystem::path directory = temporary_directory("invalid");
  const std::string invalid = (directory / "bad.jsonl").string();
  json unsupported = make_alert("newa-x", Severity::Info, 1000U, "aa:bb:cc:dd:ee:ff",
                                "Lab", "unsupported schema")
                         .to_json();
  unsupported["schema_version"] = "9.9";
  write_text(invalid, unsupported.dump() + "\n");

  dashboard::Options options;
  options.jsonl_paths.push_back(invalid);
  options.output_path = (directory / "bad.html").string();
  dashboard::Result result;
  std::string error;
  EXPECT_FALSE(dashboard::generate(options, result, &error));
  EXPECT_NE(error.find("unsupported alert schema version"), std::string::npos);

  const std::string empty_jsonl = (directory / "empty.jsonl").string();
  write_text(empty_jsonl, "\n");
  options.jsonl_paths.clear();
  options.jsonl_paths.push_back(empty_jsonl);
  options.output_path = (directory / "empty.html").string();
  options.refresh_seconds = 0U;
  ASSERT_TRUE(dashboard::generate(options, result, &error)) << error;
  EXPECT_EQ(result.alerts, 0U);
  EXPECT_EQ(result.access_points, 0U);
  EXPECT_EQ(result.timeline_buckets, 0U);

  std::ifstream rendered(options.output_path, std::ios::binary);
  ASSERT_TRUE(rendered.is_open());
  std::ostringstream buffer;
  buffer << rendered.rdbuf();
  const std::string html = buffer.str();
  EXPECT_EQ(html.find("http-equiv=\"refresh\""), std::string::npos);
  EXPECT_NE(html.find("automatic refresh disabled"), std::string::npos);
  const json data = json::parse(extract_embedded_json(html));
  EXPECT_TRUE(data.at("alerts").empty());
  EXPECT_TRUE(data.at("access_points").empty());
  EXPECT_TRUE(data.at("timeline").empty());
}

}  // namespace
}  // namespace newa
