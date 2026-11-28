#include "newa/alert/alert_manager.hpp"

#include "newa/alert/rules.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace newa {

AlertManager::AlertManager(AlertPolicy policy) : policy_(policy) {}

void AlertManager::add_sink(std::shared_ptr<AlertSink> sink) {
  if (sink) {
    sinks_.push_back(std::move(sink));
  }
}

void AlertManager::set_policy(const AlertPolicy& policy) noexcept {
  policy_ = policy;
}

void AlertManager::set_rules(std::shared_ptr<const RuleSet> rules) {
  rule_set_ = std::move(rules);
}

void AlertManager::set_enricher(AlertEnricher enricher) {
  enricher_ = std::move(enricher);
}

std::string AlertManager::dedup_key(const Alert& alert) {
  return alert.rule + '\x1f' + alert.bssid + '\x1f' + alert.ssid + '\x1f' +
         alert.src + '\x1f' + alert.dst;
}

void AlertManager::emit(Alert alert) {
  ++counters_.generated;
  if (rule_set_ != nullptr) {
    if (!rule_set_->enabled(alert.rule)) {
      ++counters_.rules_disabled;
      return;
    }
    const Severity overridden_severity = rule_set_->severity(alert.rule, alert.severity);
    const double overridden_confidence = rule_set_->confidence(alert.rule, alert.confidence);
    if (overridden_severity != alert.severity || overridden_confidence != alert.confidence) {
      ++counters_.rules_overridden;
      alert.severity = overridden_severity;
      alert.confidence = overridden_confidence;
    }
  }
  if (static_cast<std::uint8_t>(alert.severity) <
      static_cast<std::uint8_t>(policy_.minimum_severity)) {
    ++counters_.severity_filtered;
    return;
  }

  const std::string key = dedup_key(alert);
  tick(alert.timestamp_ms);  // prune before taking references into keys_
  auto& state = keys_[key];
  if (alert.id.empty()) {
    alert.id = make_alert_id(alert.rule, alert.bssid, alert.ssid, alert.timestamp_ms,
                             state.nonce);
  }
  if (state.has_seen && alert.timestamp_ms >= state.last_seen &&
      alert.timestamp_ms - state.last_seen < policy_.dedup_window_ms) {
    ++counters_.deduplicated;
    return;
  }

  auto& rule = rules_[alert.rule];
  if (rule.has_emitted && alert.timestamp_ms >= rule.last_emitted &&
      alert.timestamp_ms - rule.last_emitted < policy_.rule_cooldown_ms) {
    ++counters_.cooled_down;
    return;
  }

  if (policy_.global_rate_per_minute > 0U &&
      rate_window_.size() >= policy_.global_rate_per_minute) {
    ++counters_.rate_limited;
    return;
  }

  state.last_seen = alert.timestamp_ms;
  state.has_seen = true;
  ++state.nonce;
  rule.last_emitted = alert.timestamp_ms;
  rule.has_emitted = true;
  rate_window_.push_back(alert.timestamp_ms);
  ++counters_.emitted;
  if (enricher_) {
    enricher_(alert);
  }
  for (const auto& sink : sinks_) {
    sink->on_alert(alert);
  }
}

void AlertManager::tick(std::uint64_t now_ms) noexcept {
  while (!rate_window_.empty() && now_ms >= rate_window_.front() &&
         now_ms - rate_window_.front() >= 60000U) {
    rate_window_.pop_front();
  }
  if (keys_.size() <= policy_.maximum_tracked_keys) {
    return;
  }
  std::vector<std::pair<std::uint64_t, std::string>> oldest;
  oldest.reserve(keys_.size());
  for (const auto& [key, state] : keys_) {
    oldest.emplace_back(state.last_seen, key);
  }
  std::sort(oldest.begin(), oldest.end());
  const std::size_t remove_count = std::max<std::size_t>(
      1U, keys_.size() - policy_.maximum_tracked_keys);
  for (std::size_t i = 0; i < remove_count && i < oldest.size(); ++i) {
    keys_.erase(oldest[i].second);
  }
}

}  // namespace newa
