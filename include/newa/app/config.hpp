#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "newa/alert/alert_manager.hpp"
#include "newa/alert/evidence.hpp"
#include "newa/alert/rules.hpp"
#include "newa/core/seccomp.hpp"
#include "newa/detect/detector.hpp"

namespace newa {

struct PrivacyConfig {
  bool raw_macs = false;
};

struct HistoryConfig {
  bool enabled = false;
  std::size_t max_rows = 100000U;
};

struct Config {
  std::vector<std::string> interfaces;
  std::string baseline_path = "/etc/notevilwifianymore/baseline.json";
  std::string database_path = "/var/lib/notevilwifianymore/history.sqlite";
  std::string json_log_path;
  std::string evidence_dir = "/var/lib/notevilwifianymore/evidence";
  std::string log_file;
  std::string rules_path;
  EvidenceConfig evidence;
  HistoryConfig history;
  SandboxConfig sandbox;
  std::vector<std::string> learn_ssids;
  std::string client_salt = "notevilwifianymore";
  PrivacyConfig privacy;

  Band band = Band::Unknown;
  std::vector<std::uint16_t> channels;
  std::uint32_t dwell_ms = 250U;
  bool adaptive_dwell = false;
  bool lock_channel = false;

  DetectorConfig detectors;
  AlertPolicy alerts;
  RuleSet rules;

  static Config defaults();
  static Config load(const std::string& path, std::string* error);
  std::vector<std::string> validate() const;
  void apply_environment();
  bool load_rules(std::string* error);
};

std::string env_string(std::string_view name, std::string fallback);

// Returns the first existing config in precedence order and fills `source`
// with a human-readable description such as "NEWA_CONFIG" or "./config.yaml".
std::string discover_config_path(std::string* source = nullptr);

}  // namespace newa
