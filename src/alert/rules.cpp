#include "newa/alert/rules.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <yaml-cpp/yaml.h>

#include "newa/detect/detector.hpp"

namespace newa {
namespace {

struct ThresholdSpec {
  std::string_view rule;
  std::string_view field;
  std::uint64_t minimum;
  std::uint64_t maximum;
};

constexpr std::array<std::string_view, 13> kKnownRules{
    "ET-001", "ET-002", "ET-003", "ET-004", "ET-005", "ET-006", "ET-007",
    "ET-008", "DA-001", "DA-002", "DA-003", "DA-004", "DA-005"};

constexpr std::array<ThresholdSpec, 5> kThresholds{{
    {"ET-005", "sequence_backstep_threshold", 1U, 65535U},
    {"ET-006", "karma_ssid_threshold", 1U, 1000U},
    {"ET-008", "beacon_flood_bssids", 1U, 10000U},
    {"DA-001", "deauth_rate_threshold", 1U, 10000U},
    {"DA-004", "deauth_burst_threshold", 1U, 10000U},
}};

bool is_known_rule(std::string_view rule) noexcept {
  return std::find(kKnownRules.begin(), kKnownRules.end(), rule) != kKnownRules.end();
}

const ThresholdSpec* threshold_spec(std::string_view rule) noexcept {
  for (const ThresholdSpec& spec : kThresholds) {
    if (spec.rule == rule) {
      return &spec;
    }
  }
  return nullptr;
}

bool read_bool(const YAML::Node& node, bool fallback, std::string* error,
               std::string_view context) {
  if (!node || node.IsNull()) {
    return fallback;
  }
  if (!node.IsScalar()) {
    if (error != nullptr) {
      *error = std::string(context) + " must be a boolean";
    }
    return fallback;
  }
  const std::string text = node.as<std::string>();
  if (text == "true" || text == "yes" || text == "on") {
    return true;
  }
  if (text == "false" || text == "no" || text == "off") {
    return false;
  }
  if (error != nullptr) {
    *error = std::string(context) + " must be true or false";
  }
  return fallback;
}

std::optional<double> read_confidence(const YAML::Node& node, std::string* error,
                                      std::string_view context) {
  if (!node || node.IsNull()) {
    return std::nullopt;
  }
  try {
    const double value = node.as<double>();
    if (value < 0.0 || value > 1.0) {
      if (error != nullptr) {
        *error = std::string(context) + " must be between 0.0 and 1.0";
      }
      return std::nullopt;
    }
    return value;
  } catch (const YAML::Exception&) {
    if (error != nullptr) {
      *error = std::string(context) + " must be a number";
    }
    return std::nullopt;
  }
}

std::optional<std::uint64_t> read_threshold(const YAML::Node& node, std::string* error,
                                            std::string_view context,
                                            const ThresholdSpec& spec) {
  if (!node || node.IsNull()) {
    return std::nullopt;
  }
  try {
    const long long value = node.as<long long>();
    if (value < 0LL) {
      if (error != nullptr) {
        *error = std::string(context) + " must not be negative";
      }
      return std::nullopt;
    }
    const auto parsed = static_cast<std::uint64_t>(value);
    if (parsed < spec.minimum || parsed > spec.maximum) {
      if (error != nullptr) {
        *error = std::string(context) + " must be between " +
                 std::to_string(spec.minimum) + " and " + std::to_string(spec.maximum);
      }
      return std::nullopt;
    }
    return parsed;
  } catch (const YAML::Exception&) {
    if (error != nullptr) {
      *error = std::string(context) + " must be an integer";
    }
    return std::nullopt;
  }
}

}  // namespace

std::vector<std::string> known_rule_ids() {
  std::vector<std::string> result;
  result.reserve(kKnownRules.size());
  for (const std::string_view rule : kKnownRules) {
    result.emplace_back(rule);
  }
  return result;
}

RuleSet RuleSet::defaults() { return RuleSet{}; }

RuleSet RuleSet::load(const std::string& path, std::string* error) {
  RuleSet result;
  if (path.empty()) {
    return result;
  }
  std::ifstream input(path);
  if (!input) {
    if (error != nullptr) {
      *error = "cannot open rules file: " + path;
    }
    return result;
  }
  std::ostringstream buffer;
  buffer << input.rdbuf();
  try {
    const YAML::Node root = YAML::Load(buffer.str());
    if (!root || !root.IsMap()) {
      if (error != nullptr) {
        *error = "rules file root must be a YAML mapping";
      }
      return result;
    }
    const YAML::Node rules = root["rules"] && root["rules"].IsMap() ? root["rules"] : root;
    for (const auto& entry : rules) {
      const std::string rule = entry.first.as<std::string>();
      if (!is_known_rule(rule)) {
        if (error != nullptr) {
          *error = "unknown rule ID in rules file: " + rule;
        }
        return result;
      }
      if (!entry.second.IsMap()) {
        if (error != nullptr) {
          *error = "rule " + rule + " must be a mapping";
        }
        return result;
      }
      RuleOverride override;
      std::string parse_error;
      override.enabled = read_bool(entry.second["enabled"], true, &parse_error,
                                   rule + ".enabled");
      if (!parse_error.empty()) {
        if (error != nullptr) {
          *error = parse_error;
        }
        return result;
      }
      if (const YAML::Node severity_node = entry.second["severity"]) {
        Severity parsed = Severity::Info;
        const std::string text = severity_node.as<std::string>();
        if (!severity_from_string(text, parsed)) {
          if (error != nullptr) {
            *error = "invalid severity for " + rule + ": " + text;
          }
          return result;
        }
        override.severity = parsed;
      }
      override.confidence =
          read_confidence(entry.second["confidence"], &parse_error, rule + ".confidence");
      if (!parse_error.empty()) {
        if (error != nullptr) {
          *error = parse_error;
        }
        return result;
      }
      if (const YAML::Node threshold_node = entry.second["threshold"]) {
        const ThresholdSpec* spec = threshold_spec(rule);
        if (spec == nullptr) {
          if (error != nullptr) {
            *error = "rule " + rule + " has no configurable threshold";
          }
          return result;
        }
        override.threshold = read_threshold(threshold_node, &parse_error,
                                            rule + ".threshold", *spec);
        if (!parse_error.empty()) {
          if (error != nullptr) {
            *error = parse_error;
          }
          return result;
        }
      }
      result.rules_[rule] = override;
    }
  } catch (const YAML::Exception& exception) {
    if (error != nullptr) {
      *error = std::string("invalid rules YAML: ") + exception.what();
    }
    return RuleSet{};
  }
  return result;
}

const RuleOverride* RuleSet::find(std::string_view rule) const noexcept {
  const auto it = rules_.find(rule);
  return it == rules_.end() ? nullptr : &it->second;
}

bool RuleSet::enabled(std::string_view rule) const noexcept {
  const RuleOverride* override = find(rule);
  return override == nullptr || override->enabled;
}

Severity RuleSet::severity(std::string_view rule, Severity fallback) const noexcept {
  const RuleOverride* override = find(rule);
  return override != nullptr && override->severity ? *override->severity : fallback;
}

double RuleSet::confidence(std::string_view rule, double fallback) const noexcept {
  const RuleOverride* override = find(rule);
  return override != nullptr && override->confidence ? *override->confidence : fallback;
}

std::uint64_t RuleSet::threshold(std::string_view rule, std::uint64_t fallback) const noexcept {
  const RuleOverride* override = find(rule);
  return override != nullptr && override->threshold ? *override->threshold : fallback;
}

DetectorConfig with_rule_thresholds(DetectorConfig config, const RuleSet& rules) {
  config.sequence_backstep_threshold =
      static_cast<std::uint16_t>(rules.threshold("ET-005", config.sequence_backstep_threshold));
  config.karma_ssid_threshold =
      static_cast<std::uint32_t>(rules.threshold("ET-006", config.karma_ssid_threshold));
  config.beacon_flood_bssids =
      static_cast<std::uint32_t>(rules.threshold("ET-008", config.beacon_flood_bssids));
  config.deauth_rate_threshold =
      static_cast<std::uint32_t>(rules.threshold("DA-001", config.deauth_rate_threshold));
  config.deauth_burst_threshold =
      static_cast<std::uint32_t>(rules.threshold("DA-004", config.deauth_burst_threshold));
  return config;
}

}  // namespace newa
