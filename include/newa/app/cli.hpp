#pragma once

#include <cstdint>
#include <string>

#include "newa/app/config.hpp"

namespace newa {

struct CliOptions {
  enum class Mode { Learn, Monitor, Replay, BaselineDiff };

  Mode mode = Mode::Monitor;
  Config config;
  std::string baseline_path;
  std::string replay_path;
  std::string baseline_left;
  std::string baseline_right;
  std::string config_path;
  std::string band_text;
  std::string dwell_text;
  std::string database_text;
  std::uint32_t learn_minutes = 5U;
  bool baseline_overridden = false;
  bool dry_run = false;
  bool json_log_stdout = false;
  bool syslog = false;
  bool version_requested = false;
  bool quiet = false;
  int verbosity = 0;
  int verbose_count = 0;
};

bool parse_cli(int argc, char* argv[], CliOptions& options, std::string& error);

}  // namespace newa
