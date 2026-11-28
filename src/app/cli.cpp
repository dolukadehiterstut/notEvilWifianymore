#include "newa/app/cli.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <CLI/CLI.hpp>

#include "newa/core/types.hpp"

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
  if (mode == CliOptions::Mode::BaselineDiff) {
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
    command->add_flag("-v,--verbose", options.verbose_count,
                      "Increase log verbosity (repeatable)");
    command->add_flag("-q,--quiet", options.quiet, "Reduce log verbosity");
    command->add_flag("--dry-run", options.dry_run, "Validate configuration and exit");
  };

  add_common(learn);
  add_common(monitor);
  add_common(replay);
  add_common(diff);

  learn->add_option("--minutes", options.learn_minutes, "Learning window in minutes");
  learn->add_option("--ssid", options.learn_ssids,
                    "Only learn this SSID (repeatable)");
  replay->add_option("-r,--read", options.replay_path, "Capture file to analyse")
      ->required();
  diff->add_option("--left", options.baseline_left, "First baseline JSON")->required();
  diff->add_option("--right", options.baseline_right, "Second baseline JSON")->required();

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
  } else if (monitor->parsed()) {
    options.mode = CliOptions::Mode::Monitor;
  }

  options.verbosity = options.verbose_count - (options.quiet ? 1 : 0);
  Config effective;
  const bool loaded = load_effective_config(options, effective, error, options.config_source);
  if (!loaded && options.mode != CliOptions::Mode::BaselineDiff) {
    error = "configuration error: " + error;
  }
  options.config = std::move(effective);
  return loaded;
}

}  // namespace newa
