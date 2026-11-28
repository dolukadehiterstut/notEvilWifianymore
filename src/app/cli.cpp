#include "newa/app/cli.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include <CLI/CLI.hpp>

#include "newa/core/types.hpp"
#include "newa/scenario/scenario.hpp"

namespace newa {

namespace {

constexpr const char* kVersion = "notEvilWifianymore 0.1.0 (passive 802.11 WIDS)";

bool contains_version(int argc, char* argv[]) {
  for (int i = 1; i < argc; ++i) {
    if (std::string(argv[i]) == "--version") {
      return true;
    }
  }
  return false;
}

bool parse_dwell(const std::string& text, std::uint32_t& out, std::string& error) {
  try {
    const unsigned long long parsed = std::stoull(text);
    if (parsed < 10U || parsed > 5000U) {
      error = "--dwell-ms must be between 10 and 5000";
      return false;
    }
    out = static_cast<std::uint32_t>(parsed);
    return true;
  } catch (const std::exception&) {
    error = "invalid --dwell-ms value: " + text;
    return false;
  }
}

bool parse_positive_size(const std::string& text, std::size_t& out, std::string_view flag,
                         std::string& error) {
  try {
    std::size_t consumed = 0U;
    const unsigned long long parsed = std::stoull(text, &consumed);
    if (consumed != text.size() || parsed == 0ULL ||
        parsed > static_cast<unsigned long long>(std::numeric_limits<std::size_t>::max())) {
      error = "invalid " + std::string(flag) + " value: " + text;
      return false;
    }
    out = static_cast<std::size_t>(parsed);
    return true;
  } catch (const std::exception&) {
    error = "invalid " + std::string(flag) + " value: " + text;
    return false;
  }
}

}  // namespace

bool load_effective_config(const CliOptions& options, Config& config, std::string& error,
                           std::string& source) {
  error.clear();
  std::string path = options.config_path;
  if (!path.empty()) {
    source = "CLI -c " + path;
  } else {
    path = discover_config_path(&source);
    if (path.empty()) {
      source = "built-in defaults (no config file found)";
    }
  }
  config = Config::load(path, &error);
  if (!error.empty()) {
    return false;
  }
  config.apply_environment();

  // Explicit CLI values are applied last so they beat both environment and YAML.
  if (!options.interfaces.empty()) {
    config.interfaces = options.interfaces;
  }
  if (!options.channels.empty()) {
    config.channels = options.channels;
  }
  if (options.lock_channel) {
    config.lock_channel = true;
  }
  if (options.adaptive_dwell) {
    config.adaptive_dwell = true;
  }
  if (!options.learn_ssids.empty()) {
    config.learn_ssids = options.learn_ssids;
  }
  if (options.json_log_stdout) {
    config.json_log_path = "-";
  }
  if (options.raw_macs) {
    config.privacy.raw_macs = true;
  }
  if (options.evidence) {
    config.evidence.enabled = true;
  }
  if (!options.evidence_dir.empty()) {
    config.evidence.directory = options.evidence_dir;
    config.evidence.enabled = true;
  }
  config.evidence_dir = config.evidence.directory;
  if (!options.min_severity_text.empty()) {
    if (!severity_from_string(options.min_severity_text, config.alerts.minimum_severity)) {
      error = "invalid --min-severity value: " + options.min_severity_text;
      return false;
    }
  }
  if (!options.rules_text.empty()) {
    config.rules_path = options.rules_text;
  }
  if (!options.baseline_path.empty()) {
    config.baseline_path = options.baseline_path;
  }
  if (!options.database_text.empty()) {
    config.database_path = options.database_text;
    config.history.enabled = true;
  }
  if (options.history) {
    config.history.enabled = true;
  }
  if (options.sandbox) {
    config.sandbox.enabled = true;
  }
  if (!options.history_max_rows_text.empty()) {
    if (!parse_positive_size(options.history_max_rows_text, config.history.max_rows,
                             "--history-max-rows", error)) {
      return false;
    }
  }
  if (!options.band_text.empty()) {
    Band band = Band::Unknown;
    if (!band_from_string(options.band_text, band)) {
      error = "invalid --band value: " + options.band_text;
      return false;
    }
    config.band = band;
  }
  if (!options.dwell_text.empty()) {
    if (!parse_dwell(options.dwell_text, config.dwell_ms, error)) {
      return false;
    }
  }
  if (!config.load_rules(&error)) {
    return false;
  }
  const std::vector<std::string> validation = validate_for_mode(options.mode, config);
  if (!validation.empty()) {
    error = validation.front();
    return false;
  }
  return true;
}

std::vector<std::string> validate_for_mode(CliOptions::Mode mode, const Config& config) {
  if (mode == CliOptions::Mode::BaselineDiff || mode == CliOptions::Mode::Query ||
      mode == CliOptions::Mode::Scenario || mode == CliOptions::Mode::Benchmark ||
      mode == CliOptions::Mode::Regression) {
    return {};
  }
  if (mode == CliOptions::Mode::Replay) {
    Config validation_copy = config;
    if (validation_copy.interfaces.empty()) {
      validation_copy.interfaces.push_back("offline-replay");
    }
    return validation_copy.validate();
  }
  return config.validate();
}

bool parse_cli(int argc, char* argv[], CliOptions& options, std::string& error) {
  if (contains_version(argc, argv)) {
    options.version_requested = true;
    error = kVersion;
    return true;
  }

  CLI::App app{"notEvilWifianymore - passive wireless intrusion detection (listen-only)"};
  app.require_subcommand(1);
  app.set_help_all_flag("--help-all", "Show help for all subcommands");

  auto* learn = app.add_subcommand("learn", "Learn a baseline for your own SSIDs");
  auto* monitor = app.add_subcommand("monitor", "Live passive detection (default)");
  auto* replay = app.add_subcommand("replay", "Deterministic offline .pcap/.pcapng analysis");
  auto* diff = app.add_subcommand("baseline-diff", "Compare two baseline JSON files");
  auto* query = app.add_subcommand("query", "Query or export SQLite alert history");
  auto* scenario =
      app.add_subcommand("scenario", "Generate deterministic offline PCAP scenarios");
  auto* benchmark = app.add_subcommand(
      "benchmark", "Offline false-positive benchmark for benign captures");
  auto* regression = app.add_subcommand("regression", "Run an offline validation suite");

  auto add_common = [&](CLI::App* command) {
    command->add_option("-i,--interface", options.interfaces,
                        "Capture interface (repeatable; live modes only)");
    command->add_option("-c,--config", options.config_path,
                        "YAML configuration file");
    command->add_option("--baseline", options.baseline_path,
                        "Baseline JSON path");
    command->add_option("--channels", options.channels,
                        "Channel frequency in MHz (repeatable)");
    command->add_option("--band", options.band_text,
                        "Band: 2.4, 5, 6 or all");
    command->add_option("--dwell-ms", options.dwell_text, "Channel dwell in milliseconds");
    command->add_flag("--lock-channel", options.lock_channel,
                      "Do not hop channels");
    command->add_flag("--adaptive-dwell", options.adaptive_dwell,
                      "Stay longer on busy channels");
    command->add_flag("--json-log", options.json_log_stdout,
                      "Write versioned JSON Lines alerts to stdout");
    command->add_flag("--raw-macs", options.raw_macs,
                      "Show raw client MACs in alerts (lab use; off by default)");
    command->add_option("--min-severity", options.min_severity_text,
                        "Minimum emitted severity: INFO, LOW, MEDIUM, HIGH or CRITICAL");
    command->add_option("--rules", options.rules_text, "Per-rule YAML overrides");
    command->add_flag("--evidence", options.evidence,
                      "Enable the bounded evidence ring (raw captured frame bytes)");
    command->add_option("--evidence-dir", options.evidence_dir,
                        "Evidence directory; also enables evidence capture");
    command->add_flag("--syslog", options.syslog, "Also log through syslog");
    command->add_option("--db", options.database_text, "SQLite history path");
    command->add_flag("--history", options.history,
                      "Persist emitted alerts to the SQLite history database");
    command->add_option("--history-max-rows", options.history_max_rows_text,
                        "Maximum retained alert rows (oldest first)");
    command->add_flag("--sandbox", options.sandbox,
                      "Enable the opt-in libseccomp syscall sandbox");
    command->add_flag("-v,--verbose", options.verbose_count,
                      "Increase log verbosity (repeatable)");
    command->add_flag("-q,--quiet", options.quiet, "Reduce log verbosity");
    command->add_flag("--dry-run", options.dry_run, "Validate configuration and exit");
  };

  add_common(learn);
  add_common(monitor);
  add_common(replay);
  add_common(diff);
  add_common(query);

  learn->add_option("--minutes", options.learn_minutes, "Learning window in minutes");
  learn->add_option("--ssid", options.learn_ssids,
                    "Only learn this SSID (repeatable)");
  replay->add_option("-r,--read", options.replay_path, "Capture file to analyse")
      ->required();
  diff->add_option("--left", options.baseline_left, "First baseline JSON")->required();
  diff->add_option("--right", options.baseline_right, "Second baseline JSON")->required();

  query->add_option("--rule", options.query_rules, "Only this rule ID (repeatable)");
  query->add_option("--severity", options.query_severity_text, "Only this severity");
  query->add_option("--bssid", options.query_bssid, "Only this BSSID");
  query->add_option("--ssid", options.query_ssid, "Only this SSID");
  query->add_option("--since", options.query_since_ms, "Alerts at or after Unix milliseconds");
  query->add_option("--until", options.query_until_ms, "Alerts at or before Unix milliseconds");
  query->add_option("--limit", options.query_limit, "Maximum alerts returned (default 100)");
  query->add_option("--output", options.query_output, "Write results to this file, or - for stdout");
  query->add_flag("--json", options.query_json, "Emit versioned JSON Lines records");
  query->add_flag("--count", options.query_count, "Print only the matching alert count");

  scenario->add_flag("--list", options.scenario_list, "List scenario names and exit");
  scenario->add_option("--name", options.scenario_name,
                       "Scenario to generate (see scenario --list)");
  scenario->add_option("--output-dir", options.scenario_output_dir,
                       "Directory for the generated pcap, baseline and manifest");
  scenario->add_option("--start-us", options.scenario_start_us,
                       "First packet timestamp in microseconds (default 1000000)");
  scenario->add_flag("-v,--verbose", options.verbose_count,
                     "Increase log verbosity (repeatable)");
  scenario->add_flag("-q,--quiet", options.quiet, "Reduce log verbosity");

  benchmark->add_option("-b,--baseline", options.validation_baseline,
                        "Baseline JSON used by the benchmark")
      ->required();
  benchmark->add_option("-r,--read", options.validation_captures,
                        "Offline capture to replay (repeatable)")
      ->required();
  benchmark->add_option("--interface", options.validation_interfaces,
                        "Logical adapter name for each capture (repeatable)");
  benchmark->add_option("--max-alerts", options.benchmark_max_alerts,
                        "Maximum emitted alerts allowed (default 0)");
  benchmark->add_option("--client-salt", options.validation_client_salt,
                        "Pseudonymization salt (default newa-validation)");
  benchmark->add_flag("-v,--verbose", options.verbose_count,
                      "Increase log verbosity (repeatable)");
  benchmark->add_flag("-q,--quiet", options.quiet, "Reduce log verbosity");

  regression->add_option("-s,--suite", options.regression_suite,
                         "Validation suite JSON manifest")
      ->required();
  regression->add_flag("-v,--verbose", options.verbose_count,
                       "Increase log verbosity (repeatable)");
  regression->add_flag("-q,--quiet", options.quiet, "Reduce log verbosity");

  try {
    app.parse(argc, argv);
  } catch (const CLI::ParseError& parse_error) {
    const int exit_code = app.exit(parse_error);
    if (exit_code == 0) {
      options.help_requested = true;
      error.clear();  // CLI11 already printed the requested help text.
    } else {
      error = "command-line parsing failed";
    }
    return exit_code == 0;
  }

  if (learn->parsed()) {
    options.mode = CliOptions::Mode::Learn;
  } else if (replay->parsed()) {
    options.mode = CliOptions::Mode::Replay;
  } else if (diff->parsed()) {
    options.mode = CliOptions::Mode::BaselineDiff;
  } else if (query->parsed()) {
    options.mode = CliOptions::Mode::Query;
  } else if (scenario->parsed()) {
    options.mode = CliOptions::Mode::Scenario;
  } else if (benchmark->parsed()) {
    options.mode = CliOptions::Mode::Benchmark;
  } else if (regression->parsed()) {
    options.mode = CliOptions::Mode::Regression;
  } else if (monitor->parsed()) {
    options.mode = CliOptions::Mode::Monitor;
  }

  options.verbosity = options.verbose_count - (options.quiet ? 1 : 0);
  if (options.mode == CliOptions::Mode::Scenario) {
    // Generation is offline-only: do not discover, load or validate a runtime
    // config, and do not require capture interfaces or privileges.
    options.config = Config{};
    options.config_source.clear();
    if (options.scenario_list) {
      if (!options.scenario_name.empty() || !options.scenario_output_dir.empty()) {
        error = "scenario --list cannot be combined with --name or --output-dir";
        return false;
      }
      return true;
    }
    if (options.scenario_name.empty()) {
      error = "scenario requires --name (or use --list)";
      return false;
    }
    scenario::Kind kind = scenario::Kind::Mixed;
    if (!scenario::parse_name(options.scenario_name, kind, &error)) {
      return false;
    }
    if (options.scenario_output_dir.empty()) {
      error = "scenario requires --output-dir";
      return false;
    }
    return true;
  }
  if (options.mode == CliOptions::Mode::Benchmark) {
    // Validation is offline-only: no config discovery, interface discovery,
    // sandbox setup or live capture state is needed.
    options.config = Config{};
    options.config_source.clear();
    if (options.validation_baseline.empty()) {
      error = "benchmark requires --baseline";
      return false;
    }
    if (options.validation_captures.empty()) {
      error = "benchmark requires at least one --read capture";
      return false;
    }
    if (options.validation_interfaces.size() > options.validation_captures.size()) {
      error = "benchmark accepts at most one --interface per --read capture";
      return false;
    }
    for (const std::string& capture : options.validation_captures) {
      if (capture.empty()) {
        error = "benchmark --read path cannot be empty";
        return false;
      }
    }
    for (const std::string& interface : options.validation_interfaces) {
      if (interface.empty()) {
        error = "benchmark --interface cannot be empty";
        return false;
      }
    }
    if (options.validation_client_salt.empty()) {
      error = "benchmark --client-salt cannot be empty";
      return false;
    }
    return true;
  }
  if (options.mode == CliOptions::Mode::Regression) {
    options.config = Config{};
    options.config_source.clear();
    if (options.regression_suite.empty()) {
      error = "regression requires --suite";
      return false;
    }
    return true;
  }
  if (options.mode == CliOptions::Mode::Query) {
    if (!options.query_severity_text.empty()) {
      Severity parsed = Severity::Info;
      if (!severity_from_string(options.query_severity_text, parsed)) {
        error = "invalid query --severity value: " + options.query_severity_text;
        return false;
      }
    }
    if (options.query_limit == 0U) {
      error = "query --limit must be greater than zero";
      return false;
    }
    if (options.query_count && options.query_json) {
      error = "query --count cannot be combined with --json";
      return false;
    }
  }
  Config effective;
  const bool loaded = load_effective_config(options, effective, error, options.config_source);
  if (!loaded && options.mode != CliOptions::Mode::BaselineDiff) {
    error = "configuration error: " + error;
  }
  options.config = std::move(effective);
  return loaded;
}

}  // namespace newa
