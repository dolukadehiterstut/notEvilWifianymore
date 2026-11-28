#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <vector>

#include "newa/alert/alert_manager.hpp"
#include "newa/core/types.hpp"

namespace newa {
namespace {

class CollectSink final : public AlertSink {
 public:
  explicit CollectSink(std::vector<Alert>& out) : out_(out) {}
  void on_alert(const Alert& alert) override { out_.push_back(alert); }

 private:
  std::vector<Alert>& out_;
};

Alert sample(std::string_view rule, Severity severity = Severity::High,
             std::uint64_t timestamp = 1000U) {
  Alert alert;
  alert.rule = std::string(rule);
  alert.severity = severity;
  alert.confidence = 0.9;
  alert.timestamp_ms = timestamp;
  alert.bssid = "aa:bb:cc:dd:ee:ff";
  alert.ssid = "Home";
  alert.explanation = "test alert";
  return alert;
}

TEST(AlertTest, JsonLineUsesVersionedSchemaAndNewaIds) {
  Alert alert = sample("ET-001");
  alert.id = make_alert_id(alert.rule, alert.bssid, alert.ssid, alert.timestamp_ms, 0U);
  const auto json = alert.to_json();
  EXPECT_EQ(json["schema_version"], "1.0");
  EXPECT_EQ(json["rule"], "ET-001");
  EXPECT_EQ(json["severity"], "HIGH");
  EXPECT_EQ(json["bssid"], "aa:bb:cc:dd:ee:ff");
  EXPECT_EQ(json["id"].get<std::string>().rfind("newa-", 0U), 0U);
  EXPECT_FALSE(alert.to_json_line().empty());
}

TEST(AlertTest, DedupSuppressesIdenticalAlertsInWindow) {
  AlertPolicy policy;
  policy.dedup_window_ms = 5000U;
  policy.rule_cooldown_ms = 0U;
  policy.global_rate_per_minute = 0U;
  AlertManager manager(policy);
  std::vector<Alert> collected;
  manager.add_sink(std::make_shared<CollectSink>(collected));
  manager.emit(sample("ET-001"));
  manager.emit(sample("ET-001", Severity::High, 2000U));
  manager.emit(sample("ET-001", Severity::High, 8000U));
  EXPECT_EQ(collected.size(), 2U);
  EXPECT_EQ(manager.counters().deduplicated, 1U);
}

TEST(AlertTest, PerRuleCooldownAndGlobalRateLimit) {
  AlertPolicy policy;
  policy.dedup_window_ms = 0U;
  policy.rule_cooldown_ms = 5000U;
  policy.global_rate_per_minute = 2U;
  AlertManager manager(policy);
  std::vector<Alert> collected;
  manager.add_sink(std::make_shared<CollectSink>(collected));
  manager.emit(sample("ET-001", Severity::High, 1000U));
  manager.emit(sample("ET-002", Severity::High, 2000U));
  manager.emit(sample("ET-003", Severity::High, 3000U));
  EXPECT_EQ(collected.size(), 2U);
  EXPECT_GE(manager.counters().rate_limited, 1U);
}

TEST(AlertTest, SeverityFilter) {
  AlertPolicy policy;
  policy.minimum_severity = Severity::Medium;
  policy.dedup_window_ms = 0U;
  policy.rule_cooldown_ms = 0U;
  AlertManager manager(policy);
  std::vector<Alert> collected;
  manager.add_sink(std::make_shared<CollectSink>(collected));
  manager.emit(sample("CL-001", Severity::Info));
  manager.emit(sample("ET-001", Severity::High));
  EXPECT_EQ(collected.size(), 1U);
  EXPECT_EQ(manager.counters().severity_filtered, 1U);
}

}  // namespace
}  // namespace newa
