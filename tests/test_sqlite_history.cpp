#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <sqlite3.h>

#include "newa/app/cli.hpp"
#include "newa/app/config.hpp"
#include "newa/db/sqlite_history.hpp"
#include "newa/db/sqlite_sink.hpp"

namespace newa {
namespace {

class SqliteHistoryTest : public ::testing::Test {
 protected:
  void SetUp() override {
    directory_ = std::string("/tmp/opencode/newa-phase2b-") +
                 ::testing::UnitTest::GetInstance()->current_test_info()->name();
    std::error_code ec;
    std::filesystem::remove_all(directory_, ec);
    std::filesystem::create_directories(directory_, ec);
    db_path_ = directory_ + "/history.sqlite";
  }

  void TearDown() override {
    std::error_code ec;
    std::filesystem::remove_all(directory_, ec);
  }

  std::string directory_;
  std::string db_path_;
};

Alert make_alert(std::string_view id, std::uint64_t timestamp_ms, Severity severity,
                 std::string_view rule, std::string_view bssid) {
  Alert alert;
  alert.id = std::string(id);
  alert.rule = std::string(rule);
  alert.severity = severity;
  alert.confidence = 0.8125;
  alert.timestamp_ms = timestamp_ms;
  alert.channel = 5180U;
  alert.band = "5";
  alert.bssid = std::string(bssid);
  alert.ssid = "Lab-SSID";
  alert.src = "pseudonym-client";
  alert.dst = "ff:ff:ff:ff:ff:ff";
  alert.rssi_dbm = -63;
  alert.trust_score = 72;
  alert.explanation = "passive observation only";
  alert.evidence_ref = "lab/evidence.pcap";
  alert.recommended_action = "verify with authorised survey";
  return alert;
}

TEST_F(SqliteHistoryTest, InsertQueryRoundTripPreservesAllFields) {
  std::string error;
  SqliteHistory history(db_path_, &error);
  ASSERT_TRUE(history.is_open()) << error;
  ASSERT_TRUE(error.empty());

  const Alert alert = make_alert("newa-0001", 1700000000123ULL, Severity::High,
                                 "deauth_flood", "aa:bb:cc:dd:ee:ff");
  ASSERT_TRUE(history.insert(alert, &error)) << error;

  HistoryFilter filter;
  std::vector<Alert> results;
  ASSERT_TRUE(history.query(filter, results, &error)) << error;
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].id, alert.id);
  EXPECT_EQ(results[0].rule, alert.rule);
  EXPECT_EQ(results[0].severity, Severity::High);
  EXPECT_DOUBLE_EQ(results[0].confidence, alert.confidence);
  EXPECT_EQ(results[0].timestamp_ms, alert.timestamp_ms);
  EXPECT_EQ(results[0].channel, alert.channel);
  EXPECT_EQ(results[0].band, alert.band);
  EXPECT_EQ(results[0].bssid, alert.bssid);
  EXPECT_EQ(results[0].ssid, alert.ssid);
  EXPECT_EQ(results[0].src, alert.src);
  EXPECT_EQ(results[0].dst, alert.dst);
  EXPECT_EQ(results[0].rssi_dbm, alert.rssi_dbm);
  EXPECT_EQ(results[0].trust_score, alert.trust_score);
  EXPECT_EQ(results[0].explanation, alert.explanation);
  EXPECT_EQ(results[0].evidence_ref, alert.evidence_ref);
  EXPECT_EQ(results[0].recommended_action, alert.recommended_action);
  EXPECT_EQ(results[0].to_json_line(), alert.to_json_line());
}

TEST_F(SqliteHistoryTest, FiltersUseParameterizedQueries) {
  std::string error;
  SqliteHistory history(db_path_, &error);
  ASSERT_TRUE(history.is_open()) << error;

  const Alert first = make_alert("newa-0001", 1000U, Severity::Low, "karma", "aa:aa:aa:aa:aa:aa");
  const Alert second =
      make_alert("newa-0002", 2000U, Severity::High, "deauth_flood", "bb:bb:bb:bb:bb:bb");
  const Alert third = make_alert("newa-0003", 3000U, Severity::High, "karma", "aa:aa:aa:aa:aa:aa");
  ASSERT_TRUE(history.insert(first, &error)) << error;
  ASSERT_TRUE(history.insert(second, &error)) << error;
  ASSERT_TRUE(history.insert(third, &error)) << error;

  HistoryFilter filter;
  filter.rules = {"karma"};
  std::vector<Alert> results;
  ASSERT_TRUE(history.query(filter, results, &error)) << error;
  ASSERT_EQ(results.size(), 2U);
  EXPECT_EQ(results[0].id, third.id);
  EXPECT_EQ(results[1].id, first.id);

  filter = HistoryFilter{};
  filter.has_severity = true;
  filter.severity = Severity::High;
  ASSERT_TRUE(history.query(filter, results, &error)) << error;
  ASSERT_EQ(results.size(), 2U);

  filter = HistoryFilter{};
  filter.bssid = "bb:bb:bb:bb:bb:bb";
  ASSERT_TRUE(history.query(filter, results, &error)) << error;
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].id, second.id);

  filter = HistoryFilter{};
  filter.ssid = "Lab-SSID";
  filter.since_ms = 2000U;
  filter.until_ms = 2000U;
  ASSERT_TRUE(history.query(filter, results, &error)) << error;
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].id, second.id);

  filter = HistoryFilter{};
  filter.limit = 2U;
  ASSERT_TRUE(history.query(filter, results, &error)) << error;
  ASSERT_EQ(results.size(), 2U);
  EXPECT_EQ(results[0].id, third.id);

  // Values that look like SQL must be treated as literal strings.
  filter = HistoryFilter{};
  filter.bssid = "x' OR 1=1 --";
  ASSERT_TRUE(history.query(filter, results, &error)) << error;
  EXPECT_TRUE(results.empty());
}

TEST_F(SqliteHistoryTest, CountRespectsFilters) {
  std::string error;
  SqliteHistory history(db_path_, &error);
  ASSERT_TRUE(history.is_open()) << error;

  ASSERT_TRUE(history.insert(make_alert("newa-1", 100U, Severity::Low, "karma", "aa:aa:aa:aa:aa:aa"),
                             &error))
      << error;
  ASSERT_TRUE(history.insert(
      make_alert("newa-2", 200U, Severity::Critical, "deauth_flood", "bb:bb:bb:bb:bb:bb"), &error))
      << error;

  HistoryFilter filter;
  std::uint64_t count = 0U;
  ASSERT_TRUE(history.count(filter, count, &error)) << error;
  EXPECT_EQ(count, 2U);

  filter.has_severity = true;
  filter.severity = Severity::Critical;
  ASSERT_TRUE(history.count(filter, count, &error)) << error;
  EXPECT_EQ(count, 1U);
}

TEST_F(SqliteHistoryTest, PruneKeepsNewestRowsOnly) {
  std::string error;
  SqliteHistory history(db_path_, &error);
  ASSERT_TRUE(history.is_open()) << error;

  for (std::uint64_t i = 1U; i <= 5U; ++i) {
    const std::string id = "newa-" + std::to_string(i);
    ASSERT_TRUE(history.insert(make_alert(id, i * 1000U, Severity::Info, "karma", "aa:aa:aa:aa:aa:aa"),
                               &error))
        << error;
  }
  ASSERT_TRUE(history.prune(3U, &error)) << error;

  std::uint64_t count = 0U;
  ASSERT_TRUE(history.count(HistoryFilter{}, count, &error)) << error;
  EXPECT_EQ(count, 3U);

  std::vector<Alert> results;
  ASSERT_TRUE(history.query(HistoryFilter{}, results, &error)) << error;
  ASSERT_EQ(results.size(), 3U);
  EXPECT_EQ(results[0].id, "newa-5");
  EXPECT_EQ(results[2].id, "newa-3");
}

TEST_F(SqliteHistoryTest, ReadOnlyOpenQueriesButCannotInsert) {
  std::string error;
  {
    SqliteHistory writable(db_path_, &error);
    ASSERT_TRUE(writable.is_open()) << error;
    ASSERT_TRUE(writable.insert(make_alert("newa-ro", 500U, Severity::Medium, "karma",
                                           "aa:aa:aa:aa:aa:aa"),
                                &error))
        << error;
  }

  SqliteHistory readonly(db_path_, &error, false);
  ASSERT_TRUE(readonly.is_open()) << error;

  HistoryFilter filter;
  std::vector<Alert> results;
  ASSERT_TRUE(readonly.query(filter, results, &error)) << error;
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].id, "newa-ro");

  EXPECT_FALSE(readonly.insert(
      make_alert("newa-blocked", 600U, Severity::Low, "karma", "aa:aa:aa:aa:aa:aa"), &error));
  EXPECT_FALSE(error.empty());
}

TEST_F(SqliteHistoryTest, RejectsMissingDatabaseAndUnsupportedSchema) {
  std::string error;
  SqliteHistory missing(directory_ + "/does-not-exist.sqlite", &error, false);
  EXPECT_FALSE(missing.is_open());
  EXPECT_FALSE(error.empty());

  {
    SqliteHistory created(db_path_, &error);
    ASSERT_TRUE(created.is_open()) << error;
  }

  sqlite3* handle = nullptr;
  ASSERT_EQ(sqlite3_open(db_path_.c_str(), &handle), SQLITE_OK);
  ASSERT_NE(handle, nullptr);
  char* message = nullptr;
  const int code = sqlite3_exec(
      handle, "UPDATE history_meta SET value = '99' WHERE key = 'history_schema'", nullptr,
      nullptr, &message);
  sqlite3_free(message);
  sqlite3_close(handle);
  ASSERT_EQ(code, SQLITE_OK);

  SqliteHistory unsupported(db_path_, &error, false);
  EXPECT_FALSE(unsupported.is_open());
  EXPECT_NE(error.find("unsupported history schema"), std::string::npos) << error;
}

TEST_F(SqliteHistoryTest, SinkPersistsAlertsAndBoundsTheRing) {
  std::string error;
  auto sink = make_sqlite_sink(db_path_, 4U, &error);
  ASSERT_NE(sink, nullptr) << error;

  for (std::uint64_t i = 1U; i <= 65U; ++i) {
    sink->on_alert(make_alert("newa-" + std::to_string(i), i * 100U, Severity::Info, "karma",
                              "aa:aa:aa:aa:aa:aa"));
  }

  SqliteHistory history(db_path_, &error, false);
  ASSERT_TRUE(history.is_open()) << error;
  std::uint64_t count = 0U;
  ASSERT_TRUE(history.count(HistoryFilter{}, count, &error)) << error;
  EXPECT_EQ(count, 4U);
}

TEST(HistoryConfigTest, LoadsYamlAndEnvironmentOverrides) {
  const std::string path = "/tmp/opencode/newa-phase2b-history-config.yaml";
  {
    std::ofstream output(path, std::ios::trunc);
    ASSERT_TRUE(output);
    output << "interfaces: [wlan1]\n"
           << "database: /tmp/opencode/newa-phase2b-config.sqlite\n"
           << "history:\n"
           << "  enabled: true\n"
           << "  max_rows: 4321\n";
  }

  std::string error;
  Config config = Config::load(path, &error);
  EXPECT_TRUE(error.empty()) << error;
  EXPECT_TRUE(config.history.enabled);
  EXPECT_EQ(config.history.max_rows, 4321U);
  EXPECT_EQ(config.database_path, "/tmp/opencode/newa-phase2b-config.sqlite");
  EXPECT_TRUE(config.validate().empty());

  ::setenv("NEWA_HISTORY_MAX_ROWS", "9876", 1);
  config.apply_environment();
  EXPECT_EQ(config.history.max_rows, 9876U);
  ::unsetenv("NEWA_HISTORY_MAX_ROWS");

  Config disabled;
  disabled.history.enabled = true;
  disabled.history.max_rows = 0U;
  EXPECT_FALSE(disabled.validate().empty());
  std::remove(path.c_str());
}

bool parse_args(std::vector<std::string>& args, CliOptions& options, std::string& error) {
  std::vector<char*> argv;
  argv.reserve(args.size());
  for (std::string& argument : args) {
    argv.push_back(argument.data());
  }
  return parse_cli(static_cast<int>(argv.size()), argv.data(), options, error);
}

TEST(HistoryCliTest, QuerySubcommandParsesFilters) {
  CliOptions options;
  std::string error;
  std::vector<std::string> args = {"newa",
                                   "query",
                                   "--db",
                                   "/tmp/opencode/q.sqlite",
                                   "--rule",
                                   "karma",
                                   "--rule",
                                   "deauth_flood",
                                   "--severity",
                                   "HIGH",
                                   "--bssid",
                                   "aa:bb:cc:dd:ee:ff",
                                   "--ssid",
                                   "Lab",
                                   "--since",
                                   "1000",
                                   "--until",
                                   "2000",
                                   "--limit",
                                   "7",
                                   "--output",
                                   "/tmp/opencode/q.jsonl",
                                   "--json"};
  ASSERT_TRUE(parse_args(args, options, error)) << error;
  EXPECT_EQ(options.mode, CliOptions::Mode::Query);
  EXPECT_EQ(options.config.database_path, "/tmp/opencode/q.sqlite");
  EXPECT_EQ(options.query_rules.size(), 2U);
  EXPECT_EQ(options.query_severity_text, "HIGH");
  EXPECT_EQ(options.query_limit, 7U);
  EXPECT_TRUE(options.query_json);
  EXPECT_EQ(options.query_output, "/tmp/opencode/q.jsonl");
}

TEST(HistoryCliTest, QueryRejectsInvalidCombinations) {
  CliOptions options;
  std::string error;
  std::vector<std::string> bad_severity = {"newa", "query", "--severity", "LOUD"};
  EXPECT_FALSE(parse_args(bad_severity, options, error));
  EXPECT_NE(error.find("invalid query --severity"), std::string::npos);

  options = CliOptions{};
  error.clear();
  std::vector<std::string> bad_limit = {"newa", "query", "--limit", "0"};
  EXPECT_FALSE(parse_args(bad_limit, options, error));
  EXPECT_NE(error.find("--limit"), std::string::npos);

  options = CliOptions{};
  error.clear();
  std::vector<std::string> bad_pair = {"newa", "query", "--json", "--count"};
  EXPECT_FALSE(parse_args(bad_pair, options, error));
  EXPECT_NE(error.find("--count cannot be combined"), std::string::npos);
}

}  // namespace
}  // namespace newa
