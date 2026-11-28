#pragma once

#include <cstddef>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "newa/alert/alert.hpp"
#include "newa/baseline/baseline.hpp"

namespace newa {
namespace validation {

// One offline capture file. Multiple inputs are merged by timestamp into a
// single analysis stream; interface_name is preserved in CaptureMeta so
// multi-adapter behavior is exercised without opening a radio.
struct CaptureInput {
  std::string path;
  std::string interface_name;
};

struct CaptureRunResult {
  std::size_t frames = 0U;
  std::size_t malformed = 0U;
  std::vector<Alert> alerts;
  std::map<std::string, std::size_t> alerts_by_rule;
  std::map<std::string, std::size_t> frames_by_interface;
};

bool run_capture_set(const std::vector<CaptureInput>& captures, const Baseline& baseline,
                     std::string client_salt, CaptureRunResult& result,
                     std::string* error = nullptr);

struct BenchmarkOptions {
  std::vector<CaptureInput> captures;
  std::string baseline_path;
  std::string client_salt = "newa-benchmark";
  std::size_t max_alerts = 0U;
};

struct BenchmarkResult {
  std::size_t frames = 0U;
  std::size_t malformed = 0U;
  std::size_t alerts = 0U;
  std::map<std::string, std::size_t> alerts_by_rule;
  std::map<std::string, std::size_t> frames_by_interface;
  double alerts_per_1000_frames = 0.0;
  bool passed = false;
};

bool run_false_positive_benchmark(const BenchmarkOptions& options, BenchmarkResult& result,
                                  std::string* error = nullptr);
std::string to_json(const BenchmarkResult& result);

struct RuleExpectation {
  std::size_t min = 0U;
  std::size_t max = std::numeric_limits<std::size_t>::max();
};

struct CaseExpectation {
  std::optional<std::size_t> max_alerts;
  std::map<std::string, RuleExpectation> rules;
  std::string expected_alerts_path;
};

struct SuiteCase {
  std::string name;
  std::string baseline_path;
  std::vector<CaptureInput> captures;
  CaseExpectation expectation;
};

struct ValidationSuite {
  std::string client_salt = "newa-validation";
  std::vector<SuiteCase> cases;
};

struct CaseResult {
  std::string name;
  std::size_t frames = 0U;
  std::size_t malformed = 0U;
  std::size_t alerts = 0U;
  std::map<std::string, std::size_t> alerts_by_rule;
  std::map<std::string, std::size_t> frames_by_interface;
  std::vector<std::string> failures;
  bool passed = false;
};

struct SuiteResult {
  std::vector<CaseResult> cases;
  std::size_t passed_cases = 0U;
  std::size_t failed_cases = 0U;

  bool passed() const noexcept { return failed_cases == 0U && !cases.empty(); }
};

bool load_suite(const std::string& path, ValidationSuite& suite, std::string* error = nullptr);
bool run_suite(const ValidationSuite& suite, SuiteResult& result,
               std::string* error = nullptr);
std::string to_json(const SuiteResult& result);

}  // namespace validation
}  // namespace newa
