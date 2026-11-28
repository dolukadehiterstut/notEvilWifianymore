#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "newa/alert/alert.hpp"
#include "newa/core/types.hpp"

namespace newa {

class RuleSet;

class AlertSink {
 public:
  virtual ~AlertSink() = default;
  virtual void on_alert(const Alert& alert) = 0;
};

struct AlertPolicy {
  std::uint64_t dedup_window_ms = 5000U;
  std::uint64_t rule_cooldown_ms = 2000U;
  std::uint64_t global_rate_per_minute = 120U;
  Severity minimum_severity = Severity::Info;
  std::size_t maximum_tracked_keys = 4096U;
};

using AlertEnricher = std::function<void(Alert&)>;

struct AlertCounters {
  std::uint64_t generated = 0;
  std::uint64_t emitted = 0;
  std::uint64_t deduplicated = 0;
  std::uint64_t cooled_down = 0;
  std::uint64_t rate_limited = 0;
  std::uint64_t severity_filtered = 0;
  std::uint64_t rules_disabled = 0;
  std::uint64_t rules_overridden = 0;
};

class AlertManager {
 public:
  explicit AlertManager(AlertPolicy policy = AlertPolicy{});

  void add_sink(std::shared_ptr<AlertSink> sink);
  void set_policy(const AlertPolicy& policy) noexcept;
  void set_rules(std::shared_ptr<const RuleSet> rules);
  void set_enricher(AlertEnricher enricher);
  void emit(Alert alert);
  void tick(std::uint64_t now_ms) noexcept;

  AlertCounters counters() const noexcept { return counters_; }

 private:
  struct KeyState {
    std::uint64_t last_seen = 0;
    std::uint64_t nonce = 0;
    bool has_seen = false;
  };

  struct RuleState {
    std::uint64_t last_emitted = 0;
    bool has_emitted = false;
  };

  static std::string dedup_key(const Alert& alert);

  AlertPolicy policy_;
  AlertCounters counters_{};
  std::shared_ptr<const RuleSet> rule_set_;
  AlertEnricher enricher_;
  std::vector<std::shared_ptr<AlertSink>> sinks_;
  std::map<std::string, KeyState> keys_;
  std::map<std::string, RuleState> rules_;
  std::deque<std::uint64_t> rate_window_;
};

}  // namespace newa
