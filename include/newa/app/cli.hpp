#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "newa/app/config.hpp"

namespace newa {

struct CliOptions {
  enum class Mode {
    Learn,
    Monitor,
    Replay,
    BaselineDiff,
    Query,
    Dashboard,
    Export,
    Forward,
    Scenario,
    Benchmark,
    Regression
  };

  Mode mode = Mode::Monitor;
  Config config;
  std::string baseline_path;
  std::string replay_path;
  std::string baseline_left;
  std::string baseline_right;
  std::string config_path;
  std::string config_source;
  std::string band_text;
  std::string dwell_text;
  std::string database_text;
  std::string history_max_rows_text;
  std::string evidence_dir;
  std::string min_severity_text;
  std::string rules_text;
  std::vector<std::string> query_rules;
  std::string query_severity_text;
  std::string query_bssid;
  std::string query_ssid;
  std::uint64_t query_since_ms = 0U;
  std::uint64_t query_until_ms = 0U;
  std::size_t query_limit = 100U;
  std::string query_output;

  // Shared inputs for the file-only dashboard/export/forward modes.
  std::vector<std::string> source_databases;
  std::vector<std::string> source_jsonl;
  std::size_t source_limit = 1000U;

  std::string dashboard_output;
  std::string dashboard_title = "notEvilWifianymore passive WIDS";
  unsigned dashboard_refresh_seconds = 30U;

  std::string export_format = "jsonl";
  std::string export_output;

  std::string forward_target = "file";
  std::string forward_socket;
  std::string forward_format = "jsonl";

  // Startup-only live forwarding (monitor/replay). SIGHUP does not rebuild sinks.
  std::string live_forward_file;
  std::string live_forward_socket;
  std::string live_forward_format = "jsonl";

  std::string scenario_name;
  std::string scenario_output_dir;
  std::uint64_t scenario_start_us = 1000000ULL;
  bool scenario_list = false;
  std::vector<std::string> validation_captures;
  std::vector<std::string> validation_interfaces;
  std::string validation_baseline;
  std::string validation_client_salt = "newa-validation";
  std::size_t benchmark_max_alerts = 0U;
  std::string regression_suite;
  std::vector<std::string> interfaces;
  std::vector<std::uint16_t> channels;
  std::vector<std::string> learn_ssids;
  std::uint32_t learn_minutes = 5U;
  bool baseline_overridden = false;
  bool dry_run = false;
  bool json_log_stdout = false;
  bool raw_macs = false;
  bool lock_channel = false;
  bool adaptive_dwell = false;
  bool evidence = false;
  bool history = false;
  bool sandbox = false;
  bool query_json = false;
  bool query_count = false;
  bool syslog = false;
  bool version_requested = false;
  bool help_requested = false;
  bool quiet = false;
  int verbosity = 0;
  int verbose_count = 0;
};

bool parse_cli(int argc, char* argv[], CliOptions& options, std::string& error);

// Reloadable single source of truth for startup and SIGHUP. CLI values win over
// environment variables, which win over YAML.
bool load_effective_config(const CliOptions& options, Config& config, std::string& error,
                           std::string& source);
std::vector<std::string> validate_for_mode(CliOptions::Mode mode, const Config& config);

}  // namespace newa
