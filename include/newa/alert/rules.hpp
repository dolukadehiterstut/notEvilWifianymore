#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "newa/core/types.hpp"

namespace newa {

struct RuleOverride {
  bool enabled = true;
  std::optional<Severity> severity;
  std::optional<double> confidence;
  std::optional<std::uint64_t> threshold;
};

// Load-time validated per-rule controls. Unknown rule IDs, severities and
// thresholds outside their documented ranges are rejected instead of being
// silently ignored.
class RuleSet {
 public:
  static RuleSet defaults();

  static RuleSet load(const std::string& path, std::string* error);

  const RuleOverride* find(std::string_view rule) const noexcept;
  bool enabled(std::string_view rule) const noexcept;
  Severity severity(std::string_view rule, Severity fallback) const noexcept;
  double confidence(std::string_view rule, double fallback) const noexcept;
  std::uint64_t threshold(std::string_view rule, std::uint64_t fallback) const noexcept;
  std::size_t size() const noexcept { return rules_.size(); }

 private:
  std::map<std::string, RuleOverride, std::less<>> rules_;
};

struct DetectorConfig;
DetectorConfig with_rule_thresholds(DetectorConfig config, const RuleSet& rules);

std::vector<std::string> known_rule_ids();

}  // namespace newa
