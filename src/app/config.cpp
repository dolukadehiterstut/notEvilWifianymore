#include "newa/app/config.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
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

}  // namespace

std::string env_string(std::string_view name, std::string fallback) {
  const char* value = std::getenv(std::string(name).c_str());
  return value != nullptr ? std::string(value) : std::move(fallback);
}

Config Config::defaults() {
  return Config{};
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
    config.log_file = value_or(root, "log_file", config.log_file);
    config.learn_ssids = string_vector(root, "learn_ssids");
    config.client_salt = value_or(root, "client_salt", config.client_salt);

    const YAML::Node capture = root["capture"];
    config.channels = frequency_vector(capture, "channels");
    config.dwell_ms = value_or(capture, "dwell_ms", config.dwell_ms);
    config.adaptive_dwell = value_or(capture, "adaptive_dwell", config.adaptive_dwell);
    config.lock_channel = value_or(capture, "lock_channel", config.lock_channel);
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
    config.detectors.deauth_rate_threshold =
        value_or(detectors, "deauth_rate_threshold", config.detectors.deauth_rate_threshold);
    config.detectors.deauth_window_ms =
        value_or(detectors, "deauth_window_ms", config.detectors.deauth_window_ms);
    config.detectors.deauth_burst_threshold =
        value_or(detectors, "deauth_burst_threshold", config.detectors.deauth_burst_threshold);
    config.detectors.correlation_window_ms =
        value_or(detectors, "correlation_window_ms", config.detectors.correlation_window_ms);

    const YAML::Node alerts = root["alerts"];
    config.alerts.dedup_window_ms =
        value_or(alerts, "dedup_window_ms", config.alerts.dedup_window_ms);
    config.alerts.rule_cooldown_ms =
        value_or(alerts, "rule_cooldown_ms", config.alerts.rule_cooldown_ms);
    config.alerts.global_rate_per_minute =
        value_or(alerts, "global_rate_per_minute", config.alerts.global_rate_per_minute);
    config.alerts.minimum_severity =
        Severity::Info;  // Phase 2 adds severity parsing from rules.yaml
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
  if (alerts.maximum_tracked_keys == 0U) {
    errors.push_back("alerts.maximum_tracked_keys must be greater than zero");
  }
  return errors;
}

void Config::apply_environment() {
  baseline_path = env_string("NEWA_BASELINE", baseline_path);
  database_path = env_string("NEWA_DB", database_path);
  json_log_path = env_string("NEWA_JSON_LOG", json_log_path);
  evidence_dir = env_string("NEWA_EVIDENCE_DIR", evidence_dir);
  client_salt = env_string("NEWA_CLIENT_SALT", client_salt);
  log_file = env_string("NEWA_LOG_FILE", log_file);
}

}  // namespace newa
