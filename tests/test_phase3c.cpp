#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "newa/app/cli.hpp"
#include "newa/baseline/baseline.hpp"
#include "newa/validation/validation.hpp"

namespace newa {
namespace {

using json = nlohmann::json;
namespace validation = newa::validation;

std::string fixture_path(const std::string& name) {
  return std::string(NEWA_TEST_FIXTURE_DIR) + "/" + name;
}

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
      std::filesystem::temp_directory_path() / ("newa-" + label + "-" + std::to_string(stamp));
  std::filesystem::create_directories(path);
  return path;
}

bool refresh_validation_golden() {
  static bool refreshed = false;
  if (refreshed) {
    return true;
  }
  refreshed = true;
  const char* update = std::getenv("NEWA_UPDATE_VALIDATION_GOLDEN");
  if (update == nullptr || std::string(update) != "1") {
    return true;
  }

  validation::ValidationSuite suite;
  std::string error;
  if (!validation::load_suite(fixture_path("validation-suite.json"), suite, &error)) {
    ADD_FAILURE() << "cannot load suite for golden refresh: " << error;
    return false;
  }
  for (const validation::SuiteCase& item : suite.cases) {
    Baseline baseline;
    if (!Baseline::load(item.baseline_path, baseline, &error)) {
      ADD_FAILURE() << "cannot load baseline for " << item.name << ": " << error;
      return false;
    }
    validation::CaptureRunResult run;
    if (!validation::run_capture_set(item.captures, baseline, suite.client_salt, run,
                                     &error)) {
      ADD_FAILURE() << "cannot replay " << item.name << ": " << error;
      return false;
    }
    std::ofstream output(item.expectation.expected_alerts_path,
                         std::ios::binary | std::ios::trunc);
    if (!output) {
      ADD_FAILURE() << "cannot write golden alerts for " << item.name;
      return false;
    }
    for (const Alert& alert : run.alerts) {
      output << alert.to_json_line();
    }
    output.flush();
    if (!output) {
      ADD_FAILURE() << "failed while writing golden alerts for " << item.name;
      return false;
    }
  }
  return true;
}

validation::BenchmarkOptions benchmark_options(const std::string& baseline,
                                               const std::vector<std::string>& captures,
                                               std::size_t max_alerts) {
  validation::BenchmarkOptions options;
  options.baseline_path = fixture_path(baseline);
  options.client_salt = "newa-validation-fixtures";
  options.max_alerts = max_alerts;
  for (const std::string& capture : captures) {
    validation::CaptureInput input;
    input.path = fixture_path(capture);
    input.interface_name = "test-" + capture;
    options.captures.push_back(std::move(input));
  }
  return options;
}

TEST(ValidationCliTest, BenchmarkParsesWithoutConfigDiscovery) {
  CliOptions options;
  std::string error;
  ASSERT_TRUE(parse_args({"benchmark", "--baseline", fixture_path("office-baseline.json"),
                          "--read", fixture_path("benign-office.pcap"),
                          "--max-alerts", "3"},
                         options, error))
      << error;
  EXPECT_EQ(options.mode, CliOptions::Mode::Benchmark);
  EXPECT_TRUE(options.config.interfaces.empty());
  EXPECT_TRUE(options.config_source.empty());
  ASSERT_EQ(options.validation_captures.size(), 1U);
  EXPECT_EQ(options.validation_captures.front(), fixture_path("benign-office.pcap"));
  EXPECT_EQ(options.benchmark_max_alerts, 3U);
  EXPECT_TRUE(validate_for_mode(options.mode, options.config).empty());
}

TEST(ValidationCliTest, RegressionParsesWithoutConfigDiscovery) {
  CliOptions options;
  std::string error;
  ASSERT_TRUE(parse_args({"regression", "--suite", fixture_path("validation-suite.json")},
                         options, error))
      << error;
  EXPECT_EQ(options.mode, CliOptions::Mode::Regression);
  EXPECT_TRUE(options.config.interfaces.empty());
  EXPECT_TRUE(options.config_source.empty());
  EXPECT_EQ(options.regression_suite, fixture_path("validation-suite.json"));
  EXPECT_TRUE(validate_for_mode(options.mode, options.config).empty());
}

TEST(ValidationCliTest, RejectsMoreInterfacesThanCaptures) {
  CliOptions options;
  std::string error;
  EXPECT_FALSE(parse_args({"benchmark", "--baseline", fixture_path("office-baseline.json"),
                           "--read", fixture_path("benign-office.pcap"),
                           "--interface", "radio-a", "--interface", "radio-b"},
                          options, error));
  EXPECT_NE(error.find("at most one --interface"), std::string::npos);
}

TEST(ValidationBenchmarkTest, BenignOfficeCaptureHasZeroAlerts) {
  const validation::BenchmarkOptions options = benchmark_options(
      "office-baseline.json", {"benign-office.pcap"}, 0U);
  validation::BenchmarkResult result;
  std::string error;
  ASSERT_TRUE(validation::run_false_positive_benchmark(options, result, &error)) << error;
  EXPECT_TRUE(result.passed);
  EXPECT_EQ(result.frames, 24U);
  EXPECT_EQ(result.malformed, 0U);
  EXPECT_EQ(result.alerts, 0U);
  EXPECT_DOUBLE_EQ(result.alerts_per_1000_frames, 0.0);
  ASSERT_EQ(result.frames_by_interface.count("test-benign-office.pcap"), 1U);
  EXPECT_EQ(result.frames_by_interface.at("test-benign-office.pcap"), 24U);

  const json output = json::parse(validation::to_json(result));
  EXPECT_EQ(output.at("passed"), true);
  EXPECT_EQ(output.at("alerts_by_rule"), json::object());
  EXPECT_EQ(output.at("frames_by_interface").at("test-benign-office.pcap"), 24U);
}

TEST(ValidationBenchmarkTest, FieldCaptureBreaksConfiguredAlertBudget) {
  const validation::BenchmarkOptions options = benchmark_options(
      "office-baseline.json",
      {"multi-adapter-west.pcap", "multi-adapter-east.pcap"}, 0U);
  validation::BenchmarkResult result;
  std::string error;
  ASSERT_TRUE(validation::run_false_positive_benchmark(options, result, &error)) << error;
  EXPECT_FALSE(result.passed);
  EXPECT_EQ(result.frames, 20U);
  EXPECT_EQ(result.alerts, 7U);
  EXPECT_EQ(result.alerts_by_rule.size(), 7U);
  EXPECT_EQ(result.frames_by_interface.at("test-multi-adapter-west.pcap"), 9U);
  EXPECT_EQ(result.frames_by_interface.at("test-multi-adapter-east.pcap"), 11U);
}

TEST(ValidationCaptureSetTest, MergesMultiAdapterCapturesByTimestamp) {
  std::vector<validation::CaptureInput> captures;
  validation::CaptureInput west;
  west.path = fixture_path("multi-adapter-west.pcap");
  west.interface_name = "office-west";
  validation::CaptureInput east;
  east.path = fixture_path("multi-adapter-east.pcap");
  east.interface_name = "office-east";
  captures.push_back(std::move(west));
  captures.push_back(std::move(east));

  Baseline baseline;
  std::string error;
  ASSERT_TRUE(Baseline::load(fixture_path("office-baseline.json"), baseline, &error))
      << error;
  validation::CaptureRunResult result;
  ASSERT_TRUE(validation::run_capture_set(captures, baseline,
                                          "newa-validation-fixtures", result, &error))
      << error;
  EXPECT_EQ(result.frames, 20U);
  EXPECT_EQ(result.malformed, 0U);
  EXPECT_EQ(result.alerts.size(), 7U);
  EXPECT_EQ(result.frames_by_interface.at("office-west"), 9U);
  EXPECT_EQ(result.frames_by_interface.at("office-east"), 11U);
  for (const char* rule : {"ET-001", "ET-007", "DA-001", "DA-002", "DA-003",
                           "DA-004", "DA-005"}) {
    EXPECT_EQ(result.alerts_by_rule.count(rule), 1U) << "missing " << rule;
    EXPECT_EQ(result.alerts_by_rule.at(rule), 1U) << "unexpected count for " << rule;
  }
}

TEST(ValidationSuiteTest, RunsAllCasesAgainstGoldenAlerts) {
  ASSERT_TRUE(refresh_validation_golden());
  validation::ValidationSuite suite;
  std::string error;
  ASSERT_TRUE(validation::load_suite(fixture_path("validation-suite.json"), suite, &error))
      << error;
  EXPECT_EQ(suite.client_salt, "newa-validation-fixtures");
  ASSERT_EQ(suite.cases.size(), 3U);

  validation::SuiteResult result;
  ASSERT_TRUE(validation::run_suite(suite, result, &error)) << error;
  EXPECT_TRUE(result.passed());
  EXPECT_EQ(result.passed_cases, 3U);
  EXPECT_EQ(result.failed_cases, 0U);
  ASSERT_EQ(result.cases.size(), 3U);
  for (const validation::CaseResult& item : result.cases) {
    EXPECT_TRUE(item.failures.empty()) << item.name;
    EXPECT_TRUE(item.passed) << item.name;
  }
  EXPECT_EQ(result.cases[0].frames, 24U);
  EXPECT_EQ(result.cases[1].frames_by_interface.at("office-west"), 9U);
  EXPECT_EQ(result.cases[1].frames_by_interface.at("office-east"), 11U);
  EXPECT_EQ(result.cases[2].alerts, 14U);

  const json output = json::parse(validation::to_json(result));
  EXPECT_EQ(output.at("validation_suite_schema"), "1");
  EXPECT_EQ(output.at("passed"), true);
  EXPECT_EQ(output.at("cases").size(), 3U);
}

TEST(ValidationSuiteTest, DetectsGoldenAlertDrift) {
  const std::filesystem::path directory = temporary_directory("golden-drift");
  const std::filesystem::path golden = directory / "wrong.jsonl";
  {
    std::ofstream output(golden, std::ios::binary | std::ios::trunc);
    output << "{\"rule\":\"BOGUS\"}\n";
  }
  const json manifest = {
      {"validation_suite_schema", "1"},
      {"client_salt", "newa-validation-fixtures"},
      {"cases",
       json::array({{
           {"name", "drifted-benign"},
           {"baseline", fixture_path("office-baseline.json")},
           {"captures", json::array({{{"path", fixture_path("benign-office.pcap")},
                                      {"interface", "office-main"}}})},
           {"expect", {{"max_alerts", 0}}},
           {"expected_alerts", golden.string()},
       }})}};
  const std::filesystem::path manifest_path = directory / "suite.json";
  {
    std::ofstream output(manifest_path, std::ios::binary | std::ios::trunc);
    output << manifest.dump(2) << '\n';
  }

  validation::ValidationSuite suite;
  std::string error;
  ASSERT_TRUE(validation::load_suite(manifest_path.string(), suite, &error)) << error;
  validation::SuiteResult result;
  ASSERT_TRUE(validation::run_suite(suite, result, &error)) << error;
  ASSERT_EQ(result.cases.size(), 1U);
  EXPECT_FALSE(result.cases[0].passed);
  ASSERT_FALSE(result.cases[0].failures.empty());
  EXPECT_NE(result.cases[0].failures[0].find("golden alerts differ"), std::string::npos);
  std::filesystem::remove_all(directory);
}

TEST(ValidationSuiteTest, RejectsUnsupportedManifestSchema) {
  const std::filesystem::path directory = temporary_directory("bad-schema");
  const std::filesystem::path manifest_path = directory / "suite.json";
  {
    std::ofstream output(manifest_path, std::ios::binary | std::ios::trunc);
    output << "{\"validation_suite_schema\":\"2\",\"cases\":[]}\n";
  }
  validation::ValidationSuite suite;
  std::string error;
  EXPECT_FALSE(validation::load_suite(manifest_path.string(), suite, &error));
  EXPECT_NE(error.find("unsupported validation_suite_schema"), std::string::npos);
  EXPECT_FALSE(validation::load_suite(manifest_path.string(), suite, nullptr));
  std::filesystem::remove_all(directory);
}

}  // namespace
}  // namespace newa
