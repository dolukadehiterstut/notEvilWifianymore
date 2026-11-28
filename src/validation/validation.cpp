#include "newa/validation/validation.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>
#include <pcap.h>

#include "newa/app/pipeline.hpp"
#include "newa/capture/capture.hpp"
#include "newa/core/types.hpp"
#include "newa/parse/frame.hpp"

namespace newa {
namespace validation {
namespace {

using json = nlohmann::json;

constexpr std::size_t kMaxPacketsPerRun = 1000000U;
constexpr int kRadiotapLinkType = 127;
constexpr int kRawDot11LinkType = 105;

void set_error(std::string* error, const std::string& message) {
  if (error != nullptr) {
    *error = message;
  }
}

class CollectSink final : public AlertSink {
 public:
  explicit CollectSink(std::vector<Alert>& collected) : collected_(collected) {}
  void on_alert(const Alert& alert) override { collected_.push_back(alert); }

 private:
  std::vector<Alert>& collected_;
};

struct RawPacket {
  std::uint64_t timestamp_us = 0U;
  std::vector<std::uint8_t> bytes;
  std::uint16_t link_type = 0U;
  std::string interface_name;
  std::size_t input_index = 0U;
  std::size_t sequence = 0U;
};

bool read_capture(const CaptureInput& input, std::size_t input_index,
                  std::vector<RawPacket>& packets, std::string* error) {
  char error_buffer[PCAP_ERRBUF_SIZE]{};
  pcap_t* handle = pcap_open_offline(input.path.c_str(), error_buffer);
  if (handle == nullptr) {
    set_error(error, "cannot open " + input.path + ": " + std::string(error_buffer));
    return false;
  }
  struct HandleGuard {
    pcap_t* handle;
    ~HandleGuard() { pcap_close(handle); }
  } guard{handle};
  (void)guard;

  const int link_type = pcap_datalink(handle);
  if (link_type != kRadiotapLinkType && link_type != kRawDot11LinkType) {
    set_error(error, "unsupported link type " + std::to_string(link_type) + " in " + input.path);
    return false;
  }

  std::size_t sequence = 0U;
  pcap_pkthdr* header = nullptr;
  const u_char* data = nullptr;
  while (true) {
    const int status = pcap_next_ex(handle, &header, &data);
    if (status == -2) {
      break;
    }
    if (status != 1) {
      if (status == -1) {
        set_error(error, "error reading " + input.path + ": " +
                             std::string(pcap_geterr(handle)));
      } else {
        set_error(error, "unexpected pcap result for " + input.path);
      }
      return status == -1 ? false : true;
    }
    if (header == nullptr || data == nullptr) {
      set_error(error, "null packet header in " + input.path);
      return false;
    }
    if (packets.size() >= kMaxPacketsPerRun) {
      set_error(error, "validation input exceeds the " + std::to_string(kMaxPacketsPerRun) +
                           " packet limit");
      return false;
    }
    if (header->ts.tv_sec < 0 || header->ts.tv_usec < 0 || header->ts.tv_usec >= 1000000) {
      set_error(error, "invalid pcap timestamp in " + input.path);
      return false;
    }
    if (header->caplen > kMaxPacketBytes) {
      ++sequence;
      continue;
    }

    RawPacket packet;
    packet.timestamp_us = static_cast<std::uint64_t>(header->ts.tv_sec) * 1000000ULL +
                          static_cast<std::uint64_t>(header->ts.tv_usec);
    packet.bytes.assign(data, data + header->caplen);
    packet.link_type = static_cast<std::uint16_t>(link_type);
    packet.interface_name = input.interface_name;
    packet.input_index = input_index;
    packet.sequence = sequence;
    ++sequence;
    packets.push_back(std::move(packet));
  }
  return true;
}

bool read_text_lines(const std::string& path, std::vector<std::string>& lines,
                     std::string* error) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    set_error(error, "cannot open " + path);
    return false;
  }
  std::string line;
  while (std::getline(input, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    lines.push_back(line);
  }
  if (input.bad()) {
    set_error(error, "failed while reading " + path);
    return false;
  }
  return true;
}

std::string resolve_path(const std::filesystem::path& base, const std::string& value) {
  const std::filesystem::path candidate(value);
  if (candidate.is_absolute()) {
    return candidate.lexically_normal().string();
  }
  return (base / candidate).lexically_normal().string();
}

bool read_required_string(const json& object, const char* key, std::string& out,
                          std::string* error) {
  const auto found = object.find(key);
  if (found == object.end() || !found->is_string() || found->get_ref<const std::string&>().empty()) {
    set_error(error, std::string(key) + " must be a non-empty string");
    return false;
  }
  out = found->get<std::string>();
  return true;
}

bool size_from_json(const json& value, std::size_t& out, std::string* error) {
  if (!value.is_number_unsigned()) {
    set_error(error, "expected a non-negative integer");
    return false;
  }
  const auto parsed = value.get<unsigned long long>();
  if (parsed > static_cast<unsigned long long>(std::numeric_limits<std::size_t>::max())) {
    set_error(error, "integer is too large for this platform");
    return false;
  }
  out = static_cast<std::size_t>(parsed);
  return true;
}

bool read_optional_size(const json& object, const char* key, std::optional<std::size_t>& out,
                        std::string* error) {
  const auto found = object.find(key);
  if (found == object.end()) {
    return true;
  }
  std::size_t value = 0U;
  if (!size_from_json(*found, value, error)) {
    if (error != nullptr) {
      *error = std::string(key) + ": " + *error;
    }
    return false;
  }
  out = value;
  return true;
}

bool parse_rule_expectation(const json& value, RuleExpectation& out, std::string* error) {
  if (value.is_number_unsigned()) {
    std::size_t count = 0U;
    if (!size_from_json(value, count, error)) {
      return false;
    }
    out.min = count;
    out.max = count;
    return true;
  }
  if (!value.is_object()) {
    set_error(error, "rule expectation must be an integer or object");
    return false;
  }
  std::optional<std::size_t> minimum;
  std::optional<std::size_t> maximum;
  if (!read_optional_size(value, "min", minimum, error) ||
      !read_optional_size(value, "max", maximum, error)) {
    return false;
  }
  out.min = minimum.value_or(0U);
  out.max = maximum.value_or(std::numeric_limits<std::size_t>::max());
  if (out.min > out.max) {
    set_error(error, "rule expectation min exceeds max");
    return false;
  }
  return true;
}

json benchmark_to_json(const BenchmarkResult& result) {
  json out;
  out["frames"] = result.frames;
  out["malformed"] = result.malformed;
  out["alerts"] = result.alerts;
  out["alerts_by_rule"] = result.alerts_by_rule;
  out["frames_by_interface"] = result.frames_by_interface;
  out["alerts_per_1000_frames"] = result.alerts_per_1000_frames;
  out["passed"] = result.passed;
  return out;
}

json suite_to_json(const SuiteResult& result) {
  json out;
  out["validation_suite_schema"] = "1";
  out["passed"] = result.passed();
  out["passed_cases"] = result.passed_cases;
  out["failed_cases"] = result.failed_cases;
  out["cases"] = json::array();
  for (const CaseResult& item : result.cases) {
    json entry;
    entry["name"] = item.name;
    entry["frames"] = item.frames;
    entry["malformed"] = item.malformed;
    entry["alerts"] = item.alerts;
    entry["alerts_by_rule"] = item.alerts_by_rule;
    entry["frames_by_interface"] = item.frames_by_interface;
    entry["passed"] = item.passed;
    entry["failures"] = item.failures;
    out["cases"].push_back(std::move(entry));
  }
  return out;
}

}  // namespace

bool run_capture_set(const std::vector<CaptureInput>& captures, const Baseline& baseline,
                     std::string client_salt, CaptureRunResult& result, std::string* error) {
  result = CaptureRunResult{};
  if (error != nullptr) {
    error->clear();
  }
  if (captures.empty()) {
    set_error(error, "validation requires at least one capture");
    return false;
  }

  std::vector<RawPacket> packets;
  packets.reserve(1024U);
  for (std::size_t i = 0U; i < captures.size(); ++i) {
    if (captures[i].path.empty()) {
      set_error(error, "capture path cannot be empty");
      return false;
    }
    if (captures[i].interface_name.empty()) {
      set_error(error, "capture interface name cannot be empty");
      return false;
    }
    if (!read_capture(captures[i], i, packets, error)) {
      return false;
    }
  }

  std::stable_sort(packets.begin(), packets.end(), [](const RawPacket& left,
                                                      const RawPacket& right) {
    if (left.timestamp_us != right.timestamp_us) {
      return left.timestamp_us < right.timestamp_us;
    }
    if (left.input_index != right.input_index) {
      return left.input_index < right.input_index;
    }
    return left.sequence < right.sequence;
  });

  Pipeline pipeline(baseline, DetectorConfig{}, AlertPolicy{}, std::move(client_salt));
  pipeline.alerts().add_sink(std::make_shared<CollectSink>(result.alerts));

  for (const RawPacket& packet : packets) {
    CaptureMeta meta;
    meta.timestamp_us = packet.timestamp_us;
    meta.interface_name = packet.interface_name;
    meta.link_type = packet.link_type;

    Frame frame;
    std::string parse_error;
    const ByteView bytes(packet.bytes);
    if (!parse_frame(bytes, meta, frame, &parse_error)) {
      ++result.malformed;
      continue;
    }
    ++result.frames;
    ++result.frames_by_interface[packet.interface_name];
    const std::uint64_t now_ms = packet.timestamp_us / 1000U;
    pipeline.process(frame, now_ms, bytes);
    pipeline.tick(now_ms);
  }

  result.alerts_by_rule.clear();
  for (const Alert& alert : result.alerts) {
    ++result.alerts_by_rule[alert.rule];
  }
  return true;
}

bool run_false_positive_benchmark(const BenchmarkOptions& options, BenchmarkResult& result,
                                  std::string* error) {
  result = BenchmarkResult{};
  if (error != nullptr) {
    error->clear();
  }
  if (options.baseline_path.empty()) {
    set_error(error, "benchmark requires --baseline");
    return false;
  }

  Baseline baseline;
  if (!Baseline::load(options.baseline_path, baseline, error)) {
    return false;
  }
  CaptureRunResult run;
  if (!run_capture_set(options.captures, baseline, options.client_salt, run, error)) {
    return false;
  }
  if (run.frames == 0U) {
    set_error(error, "benchmark capture has no valid frames");
    return false;
  }

  result.frames = run.frames;
  result.malformed = run.malformed;
  result.alerts = run.alerts.size();
  result.alerts_by_rule = run.alerts_by_rule;
  result.frames_by_interface = run.frames_by_interface;
  result.alerts_per_1000_frames =
      static_cast<double>(result.alerts) * 1000.0 / static_cast<double>(result.frames);
  result.passed = result.alerts <= options.max_alerts;
  return true;
}

bool load_suite(const std::string& path, ValidationSuite& suite, std::string* error) {
  suite = ValidationSuite{};
  if (error != nullptr) {
    error->clear();
  }
  try {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
      set_error(error, "cannot open validation suite: " + path);
      return false;
    }
    json data;
    input >> data;
    if (!data.is_object()) {
      set_error(error, "validation suite root must be an object");
      return false;
    }
    const auto schema = data.find("validation_suite_schema");
    if (schema == data.end() || !schema->is_string() || schema->get<std::string>() != "1") {
      set_error(error, "unsupported validation_suite_schema; expected \"1\"");
      return false;
    }
    const auto salt = data.find("client_salt");
    if (salt != data.end()) {
      if (!salt->is_string() || salt->get_ref<const std::string&>().empty()) {
        set_error(error, "client_salt must be a non-empty string");
        return false;
      }
      suite.client_salt = salt->get<std::string>();
    }

    const auto cases = data.find("cases");
    if (cases == data.end() || !cases->is_array() || cases->empty()) {
      set_error(error, "validation suite must contain at least one case");
      return false;
    }

    const std::filesystem::path base = std::filesystem::path(path).parent_path();
    std::set<std::string> names;
    for (const json& item : *cases) {
      if (!item.is_object()) {
        set_error(error, "each case must be an object");
        return false;
      }
      SuiteCase suite_case;
      if (!read_required_string(item, "name", suite_case.name, error)) {
        return false;
      }
      if (!names.insert(suite_case.name).second) {
        set_error(error, "duplicate case name: " + suite_case.name);
        return false;
      }

      std::string baseline;
      if (!read_required_string(item, "baseline", baseline, error)) {
        return false;
      }
      suite_case.baseline_path = resolve_path(base, baseline);

      const auto captures = item.find("captures");
      if (captures == item.end() || !captures->is_array() || captures->empty()) {
        set_error(error, "case " + suite_case.name + " must contain captures");
        return false;
      }
      std::size_t index = 0U;
      for (const json& capture : *captures) {
        if (!capture.is_object()) {
          set_error(error, "each capture must be an object");
          return false;
        }
        CaptureInput input;
        std::string capture_path;
        if (!read_required_string(capture, "path", capture_path, error)) {
          return false;
        }
        input.path = resolve_path(base, capture_path);
        const auto interface = capture.find("interface");
        if (interface == capture.end()) {
          input.interface_name = "adapter-" + std::to_string(index);
        } else if (!interface->is_string() ||
                   interface->get_ref<const std::string&>().empty()) {
          set_error(error, "capture interface must be a non-empty string");
          return false;
        } else {
          input.interface_name = interface->get<std::string>();
        }
        suite_case.captures.push_back(std::move(input));
        ++index;
      }

      const auto expectation = item.find("expect");
      if (expectation != item.end()) {
        if (!expectation->is_object()) {
          set_error(error, "expect must be an object");
          return false;
        }
        if (!read_optional_size(*expectation, "max_alerts",
                                suite_case.expectation.max_alerts, error)) {
          return false;
        }
        const auto rules = expectation->find("rules");
        if (rules != expectation->end()) {
          if (!rules->is_object()) {
            set_error(error, "expect.rules must be an object");
            return false;
          }
          for (auto rule = rules->begin(); rule != rules->end(); ++rule) {
            RuleExpectation parsed;
            std::string rule_error;
            if (!parse_rule_expectation(rule.value(), parsed, &rule_error)) {
              set_error(error, "rule " + rule.key() + ": " + rule_error);
              return false;
            }
            suite_case.expectation.rules[rule.key()] = parsed;
          }
        }
      }

      const auto golden = item.find("expected_alerts");
      if (golden != item.end()) {
        if (!golden->is_string() || golden->get_ref<const std::string&>().empty()) {
          set_error(error, "expected_alerts must be a non-empty string");
          return false;
        }
        suite_case.expectation.expected_alerts_path =
            resolve_path(base, golden->get<std::string>());
      }

      suite.cases.push_back(std::move(suite_case));
    }
  } catch (const std::exception& exception) {
    set_error(error, "invalid validation suite JSON: " + std::string(exception.what()));
    return false;
  }
  return true;
}

bool run_suite(const ValidationSuite& suite, SuiteResult& result, std::string* error) {
  result = SuiteResult{};
  if (error != nullptr) {
    error->clear();
  }
  if (suite.cases.empty()) {
    set_error(error, "validation suite has no cases");
    return false;
  }

  for (const SuiteCase& suite_case : suite.cases) {
    CaseResult case_result;
    case_result.name = suite_case.name;

    Baseline baseline;
    std::string case_error;
    std::vector<std::string> emitted_alerts;
    if (!Baseline::load(suite_case.baseline_path, baseline, &case_error)) {
      case_result.failures.push_back("baseline load failed: " + case_error);
    } else {
      CaptureRunResult run;
      if (!run_capture_set(suite_case.captures, baseline, suite.client_salt, run,
                           &case_error)) {
        case_result.failures.push_back("capture replay failed: " + case_error);
      } else {
        case_result.frames = run.frames;
        case_result.malformed = run.malformed;
        case_result.alerts = run.alerts.size();
        case_result.alerts_by_rule = run.alerts_by_rule;
        case_result.frames_by_interface = run.frames_by_interface;
        emitted_alerts.reserve(run.alerts.size());
        for (const Alert& alert : run.alerts) {
          std::string line = alert.to_json_line();
          if (!line.empty() && line.back() == '\n') {
            line.pop_back();
          }
          emitted_alerts.push_back(std::move(line));
        }
      }
    }

    if (suite_case.expectation.max_alerts.has_value() &&
        case_result.alerts > suite_case.expectation.max_alerts.value()) {
      case_result.failures.push_back(
          "alerts " + std::to_string(case_result.alerts) + " exceed max_alerts " +
          std::to_string(suite_case.expectation.max_alerts.value()));
    }
    for (const auto& [rule, expectation] : suite_case.expectation.rules) {
      const std::size_t observed = case_result.alerts_by_rule.count(rule) == 0U
                                       ? 0U
                                       : case_result.alerts_by_rule.at(rule);
      if (observed < expectation.min || observed > expectation.max) {
        case_result.failures.push_back(
            rule + " alert count " + std::to_string(observed) + " outside expected range " +
            std::to_string(expectation.min) + ".." +
            (expectation.max == std::numeric_limits<std::size_t>::max()
                 ? "unbounded"
                 : std::to_string(expectation.max)));
      }
    }

    if (!suite_case.expectation.expected_alerts_path.empty()) {
      std::vector<std::string> expected;
      if (!read_text_lines(suite_case.expectation.expected_alerts_path, expected,
                           &case_error)) {
        case_result.failures.push_back("golden alerts unavailable: " + case_error);
      } else {
        const std::size_t limit = std::min(expected.size(), emitted_alerts.size());
        std::size_t mismatch = limit;
        for (std::size_t i = 0U; i < limit; ++i) {
          if (expected[i] != emitted_alerts[i]) {
            mismatch = i;
            break;
          }
        }
        if (mismatch != limit || expected.size() != emitted_alerts.size()) {
          case_result.failures.push_back(
              "golden alerts differ at line " + std::to_string(mismatch + 1U) +
              " (expected " + std::to_string(expected.size()) + ", emitted " +
              std::to_string(emitted_alerts.size()) + ")");
        }
      }
    }

    case_result.passed = case_result.failures.empty();
    if (case_result.passed) {
      ++result.passed_cases;
    } else {
      ++result.failed_cases;
    }
    result.cases.push_back(std::move(case_result));
  }
  return true;
}

std::string to_json(const BenchmarkResult& result) {
  return benchmark_to_json(result).dump(2) + '\n';
}

std::string to_json(const SuiteResult& result) { return suite_to_json(result).dump(2) + '\n'; }

}  // namespace validation
}  // namespace newa
