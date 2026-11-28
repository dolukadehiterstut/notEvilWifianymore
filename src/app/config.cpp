#include "newa/app/config.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <yaml-cpp/yaml.h>

namespace newa {
namespace {

template <typename T>
T value_or(const YAML::Node& node, const char* key, T fallback) {
  if (!node || !node.IsMap() || !node[key] || node[key].IsNull()) {
    return fallback;
  }
  try {
    return node[key].as<T>();
  } catch (const YAML::Exception&) {
    return fallback;
  }
}

std::size_t size_or(const YAML::Node& node, const char* key, std::size_t fallback) {
  if (!node || !node.IsMap() || !node[key] || node[key].IsNull()) {
    return fallback;
  }
  try {
    const long long value = node[key].as<long long>();
    if (value < 0LL) {
      return fallback;
    }
    return static_cast<std::size_t>(value);
  } catch (const YAML::Exception&) {
    return fallback;
  }
}

bool bool_or(const YAML::Node& node, const char* key, bool fallback) {
  if (!node || !node.IsMap() || !node[key] || node[key].IsNull()) {
    return fallback;
  }
  try {
    const std::string text = node[key].as<std::string>();
    if (text == "true" || text == "yes" || text == "on" || text == "1") {
      return true;
    }
    if (text == "false" || text == "no" || text == "off" || text == "0") {
      return false;
    }
  } catch (const YAML::Exception&) {
    return fallback;
  }
  return fallback;
}

std::vector<std::string> string_vector(const YAML::Node& node, const char* key) {
  std::vector<std::string> result;
  if (!node || !node.IsMap() || !node[key] || !node[key].IsSequence()) {
    return result;
  }
  for (const auto& item : node[key]) {
    try {
      result.push_back(item.as<std::string>());
    } catch (const YAML::Exception&) {
      // Ignore non-string entries rather than failing the whole configuration.
    }
  }
  return result;
}

std::vector<std::uint16_t> frequency_vector(const YAML::Node& node, const char* key) {
  std::vector<std::uint16_t> result;
  if (!node || !node.IsMap() || !node[key] || !node[key].IsSequence()) {
    return result;
  }
  for (const auto& item : node[key]) {
    try {
      const int value = item.as<int>();
      if (value > 0 && value <= 65535) {
        result.push_back(static_cast<std::uint16_t>(value));
      }
    } catch (const YAML::Exception&) {
      // ignore
    }
  }
  return result;
}

bool env_bool(std::string_view name, bool fallback) {
  const std::string value = env_string(name, fallback ? "1" : "0");
  if (value == "1" || value == "true" || value == "yes" || value == "on") {
    return true;
  }
  if (value == "0" || value == "false" || value == "no" || value == "off") {
    return false;
  }
  return fallback;
}

bool path_exists(const std::string& path) noexcept {
  if (path.empty()) {
    return false;
  }
  std::error_code ec;
  return std::filesystem::is_regular_file(std::filesystem::path(path), ec) && !ec;
}

std::size_t size_from_env(std::string_view name, std::size_t fallback) {
  const std::string text = env_string(name, {});
  if (text.empty()) {
    return fallback;
  }
  unsigned long long parsed = 0ULL;
  try {
    std::size_t consumed = 0U;
    parsed = std::stoull(text, &consumed);
    if (consumed != text.size() || parsed > static_cast<unsigned long long>(SIZE_MAX)) {
      return fallback;
    }
  } catch (const std::exception&) {
    return fallback;
  }
  return static_cast<std::size_t>(parsed);
}

}  // namespace

std::string env_string(std::string_view name, std::string fallback) {
  const char* value = std::getenv(std::string(name).c_str());
  return value != nullptr ? std::string(value) : std::move(fallback);
}

std::string discover_config_path(std::string* source) {
  const std::string from_environment = env_string("NEWA_CONFIG", {});
  if (path_exists(from_environment)) {
    if (source != nullptr) {
      *source = "NEWA_CONFIG=" + from_environment;
    }
    return from_environment;
  }
  constexpr const char* kSystemPath = "/etc/notevilwifianymore/config.yaml";
  if (path_exists(kSystemPath)) {
    if (source != nullptr) {
      *source = kSystemPath;
    }
    return kSystemPath;
  }
  if (path_exists("./config.yaml")) {
    if (source != nullptr) {
      *source = "./config.yaml";
    }
    return "./config.yaml";
  }
  if (source != nullptr) {
    source->clear();
  }
  return {};
}

Config Config::defaults() {
  return Config{};
}

bool Config::load_rules(std::string* error) {
  if (rules_path.empty()) {
    rules = RuleSet::defaults();
    return true;
  }
  rules = RuleSet::load(rules_path, error);
  return error == nullptr || error->empty();
}

Config Config::load(const std::string& path, std::string* error) {
  Config config;
  if (path.empty()) {
    return config;
  }
  try {
    std::ifstream input(path);
    if (!input) {
      if (error != nullptr) {
        *error = "cannot open config: " + path;
      }
      return config;
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    const YAML::Node root = YAML::Load(buffer.str());
    if (!root || !root.IsMap()) {
      if (error != nullptr) {
        *error = "config root must be a YAML mapping";
      }
      return config;
    }

    config.interfaces = string_vector(root, "interfaces");
    config.baseline_path = value_or(root, "baseline", config.baseline_path);
    config.database_path = value_or(root, "database", config.database_path);
    config.json_log_path = value_or(root, "json_log", config.json_log_path);
    config.evidence_dir = value_or(root, "evidence_dir", config.evidence_dir);
    config.evidence.directory = config.evidence_dir;
    const YAML::Node evidence = root["evidence"];
    config.evidence.enabled = bool_or(evidence, "enabled", config.evidence.enabled);
    config.evidence.directory = value_or(evidence, "directory", config.evidence.directory);
    config.evidence.frame_capacity =
        size_or(evidence, "frame_capacity", config.evidence.frame_capacity);
    config.evidence.max_alerts = size_or(evidence, "max_alerts", config.evidence.max_alerts);
    config.evidence.max_bytes = size_or(evidence, "max_bytes", config.evidence.max_bytes);
    config.evidence_dir = config.evidence.directory;
    const YAML::Node history = root["history"];
    config.history.enabled = bool_or(history, "enabled", config.history.enabled);
    config.history.max_rows = size_or(history, "max_rows", config.history.max_rows);
    config.log_file = value_or(root, "log_file", config.log_file);
    config.rules_path = value_or(root, "rules_file", config.rules_path);
    config.learn_ssids = string_vector(root, "learn_ssids");
    config.client_salt = value_or(root, "client_salt", config.client_salt);

    const YAML::Node privacy = root["privacy"];
    config.privacy.raw_macs = bool_or(privacy, "raw_macs", config.privacy.raw_macs);

    const YAML::Node sandbox = root["sandbox"];
    config.sandbox.enabled = bool_or(sandbox, "enabled", config.sandbox.enabled);

    const YAML::Node capture = root["capture"];
    config.channels = frequency_vector(capture, "channels");
    config.dwell_ms = value_or(capture, "dwell_ms", config.dwell_ms);
    config.adaptive_dwell = bool_or(capture, "adaptive_dwell", config.adaptive_dwell);
    config.lock_channel = bool_or(capture, "lock_channel", config.lock_channel);
    const std::string band = value_or(capture, "band", std::string("all"));
    Band parsed = Band::Unknown;
    if (!band_from_string(band, parsed)) {
      if (error != nullptr) {
        *error = "invalid capture.band: " + band;
      }
      return config;
    }
    config.band = parsed;

    const YAML::Node detectors = root["detectors"];
    config.detectors.karma_ssid_threshold =
        value_or(detectors, "karma_ssid_threshold", config.detectors.karma_ssid_threshold);
    config.detectors.karma_window_ms =
        value_or(detectors, "karma_window_ms", config.detectors.karma_window_ms);
    config.detectors.beacon_flood_bssids =
        value_or(detectors, "beacon_flood_bssids", config.detectors.beacon_flood_bssids);
    config.detectors.beacon_flood_ssids =
        value_or(detectors, "beacon_flood_ssids", config.detectors.beacon_flood_ssids);
    config.detectors.beacon_flood_window_ms =
        value_or(detectors, "beacon_flood_window_ms", config.detectors.beacon_flood_window_ms);
    config.detectors.rssi_delta_threshold = static_cast<std::int8_t>(
        value_or(detectors, "rssi_delta_threshold",
                 static_cast<int>(config.detectors.rssi_delta_threshold)));
    config.detectors.sequence_backstep_threshold = static_cast<std::uint16_t>(
        value_or(detectors, "sequence_backstep_threshold",
                 static_cast<unsigned int>(config.detectors.sequence_backstep_threshold)));
    config.detectors.sequence_anomaly_count = static_cast<std::uint8_t>(
        value_or(detectors, "sequence_anomaly_count",
                 static_cast<unsigned int>(config.detectors.sequence_anomaly_count)));
    config.detectors.sequence_window_ms = value_or(
        detectors, "sequence_window_ms", config.detectors.sequence_window_ms);
    config.detectors.deauth_rate_threshold =
        value_or(detectors, "deauth_rate_threshold", config.detectors.deauth_rate_threshold);
    config.detectors.deauth_window_ms =
        value_or(detectors, "deauth_window_ms", config.detectors.deauth_window_ms);
    config.detectors.deauth_burst_threshold =
        value_or(detectors, "deauth_burst_threshold", config.detectors.deauth_burst_threshold);
    config.detectors.correlation_window_ms =
        value_or(detectors, "correlation_window_ms", config.detectors.correlation_window_ms);
    config.detectors.maximum_tracked_entries =
        value_or(detectors, "maximum_tracked_entries", config.detectors.maximum_tracked_entries);
    config.detectors.prune_batch =
        value_or(detectors, "prune_batch", config.detectors.prune_batch);

    const YAML::Node alerts = root["alerts"];
    config.alerts.dedup_window_ms =
        value_or(alerts, "dedup_window_ms", config.alerts.dedup_window_ms);
    config.alerts.rule_cooldown_ms =
        value_or(alerts, "rule_cooldown_ms", config.alerts.rule_cooldown_ms);
    config.alerts.global_rate_per_minute =
        value_or(alerts, "global_rate_per_minute", config.alerts.global_rate_per_minute);
    config.alerts.maximum_tracked_keys =
        value_or(alerts, "maximum_tracked_keys", config.alerts.maximum_tracked_keys);
    if (alerts && alerts["minimum_severity"] && !alerts["minimum_severity"].IsNull()) {
      const std::string severity_text = alerts["minimum_severity"].as<std::string>();
      if (!severity_from_string(severity_text, config.alerts.minimum_severity)) {
        if (error != nullptr) {
          *error = "invalid alerts.minimum_severity: " + severity_text;
        }
        return config;
      }
    }

  } catch (const YAML::Exception& exception) {
    if (error != nullptr) {
      *error = std::string("invalid YAML: ") + exception.what();
    }
  }
  return config;
}

std::vector<std::string> Config::validate() const {
  std::vector<std::string> errors;
  if (interfaces.empty()) {
    errors.push_back("no interfaces configured (use -i wlan1 or interfaces: in config)");
  }
  if (baseline_path.empty()) {
    errors.push_back("baseline path is empty");
  }
  if (dwell_ms < 10U || dwell_ms > 5000U) {
    errors.push_back("capture.dwell_ms must be between 10 and 5000");
  }
  if (detectors.deauth_rate_threshold == 0U || detectors.deauth_window_ms == 0U) {
    errors.push_back("deauth detector thresholds must be greater than zero");
  }
  if (detectors.karma_ssid_threshold == 0U || detectors.beacon_flood_bssids == 0U) {
    errors.push_back("evil-twin detector thresholds must be greater than zero");
  }
  if (detectors.sequence_backstep_threshold == 0U || detectors.sequence_anomaly_count == 0U ||
      detectors.sequence_window_ms == 0U) {
    errors.push_back("sequence detector thresholds must be greater than zero");
  }
  if (detectors.maximum_tracked_entries == 0U || detectors.prune_batch == 0U) {
    errors.push_back("detector state limits must be greater than zero");
  }
  if (detectors.prune_batch > detectors.maximum_tracked_entries) {
    errors.push_back("detectors.prune_batch must not exceed maximum_tracked_entries");
  }
  if (alerts.maximum_tracked_keys == 0U) {
    errors.push_back("alerts.maximum_tracked_keys must be greater than zero");
  }
  if (evidence.enabled) {
    if (evidence.directory.empty()) {
      errors.push_back("evidence.directory must not be empty when evidence is enabled");
    }
    if (evidence.frame_capacity == 0U) {
      errors.push_back("evidence.frame_capacity must be greater than zero");
    }
    if (evidence.max_alerts == 0U) {
      errors.push_back("evidence.max_alerts must be greater than zero");
    }
    if (evidence.max_bytes == 0U) {
      errors.push_back("evidence.max_bytes must be greater than zero");
    }
  }
  if (history.enabled) {
    if (database_path.empty()) {
      errors.push_back("database path must not be empty when history is enabled");
    }
    if (history.max_rows == 0U) {
      errors.push_back("history.max_rows must be greater than zero");
    }
  }
  return errors;
}

void Config::apply_environment() {
  baseline_path = env_string("NEWA_BASELINE", baseline_path);
  const std::string database_from_environment = env_string("NEWA_DB", {});
  if (!database_from_environment.empty()) {
    database_path = database_from_environment;
    history.enabled = true;
  }
  history.enabled = env_bool("NEWA_HISTORY", history.enabled);
  history.max_rows = size_from_env("NEWA_HISTORY_MAX_ROWS", history.max_rows);
  json_log_path = env_string("NEWA_JSON_LOG", json_log_path);
  evidence_dir = env_string("NEWA_EVIDENCE_DIR", evidence_dir);
  evidence.directory = evidence_dir;
  evidence.enabled = env_bool("NEWA_EVIDENCE", evidence.enabled);
  client_salt = env_string("NEWA_CLIENT_SALT", client_salt);
  log_file = env_string("NEWA_LOG_FILE", log_file);
  rules_path = env_string("NEWA_RULES", rules_path);
  privacy.raw_macs = env_bool("NEWA_RAW_MACS", privacy.raw_macs);
  sandbox.enabled = env_bool("NEWA_SANDBOX", sandbox.enabled);

  const std::string severity = env_string("NEWA_MIN_SEVERITY", {});
  if (!severity.empty()) {
    Severity parsed = Severity::Info;
    if (severity_from_string(severity, parsed)) {
      alerts.minimum_severity = parsed;
    }
  }
}

}  // namespace newa
