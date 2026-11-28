#include "newa/app/cli.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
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

}  // namespace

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
    command->add_option("-i,--interface", options.config.interfaces,
                        "Capture interface (repeatable; monitor mode required)");
    command->add_option("-c,--config", options.config_path,
                        "YAML configuration file");
    command->add_option("--baseline", options.baseline_path,
                        "Baseline JSON path");
    command->add_option("--channels", options.config.channels,
                        "Channel frequency in MHz (repeatable)");
    command->add_option("--band", options.band_text,
                        "Band: 2.4, 5, 6 or all");
    command->add_option("--dwell-ms", options.dwell_text, "Channel dwell in milliseconds");
    command->add_flag("--lock-channel", options.config.lock_channel,
                      "Do not hop channels");
    command->add_flag("--adaptive-dwell", options.config.adaptive_dwell,
                      "Stay longer on busy channels");
    command->add_flag("--json-log", options.json_log_stdout,
                      "Write versioned JSON Lines alerts to stdout");
    command->add_flag("--syslog", options.syslog, "Also log through syslog");
    command->add_option("--db", options.database_text, "SQLite history path");
    command->add_option("--evidence-dir", options.config.evidence_dir,
                        "Evidence ring-buffer directory");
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
  learn->add_option("--ssid", options.config.learn_ssids,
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
      options.version_requested = true;  // --help handled as a successful early exit
    }
    error = exit_code == 0 ? kVersion : "command-line parsing failed";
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

  if (!options.config_path.empty()) {
    std::string config_error;
    options.config = Config::load(options.config_path, &config_error);
    if (!config_error.empty()) {
      error = config_error;
      return false;
    }
  }
  options.config.apply_environment();

  if (!options.baseline_path.empty()) {
    options.config.baseline_path = options.baseline_path;
    options.baseline_overridden = true;
  }
  if (!options.database_text.empty()) {
    options.config.database_path = options.database_text;
  }
  if (!options.band_text.empty()) {
    Band band = Band::Unknown;
    if (!band_from_string(options.band_text, band)) {
      error = "invalid --band value: " + options.band_text;
      return false;
    }
    options.config.band = band;
  }
  if (!options.dwell_text.empty()) {
    try {
      const unsigned long long parsed = std::stoull(options.dwell_text);
      if (parsed == 0U || parsed > 5000U) {
        error = "--dwell-ms must be between 1 and 5000";
        return false;
      }
      options.config.dwell_ms = static_cast<std::uint32_t>(parsed);
    } catch (const std::exception&) {
      error = "invalid --dwell-ms value: " + options.dwell_text;
      return false;
    }
  }
  options.verbosity = options.verbose_count - (options.quiet ? 1 : 0);

  const std::vector<std::string> validation = options.config.validate();
  if (!validation.empty() && options.mode != CliOptions::Mode::BaselineDiff) {
    error = "configuration error: " + validation.front();
    return false;
  }
  return true;
}

}  // namespace newa
