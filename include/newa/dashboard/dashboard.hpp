#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace newa {
namespace dashboard {

struct Options {
  std::vector<std::string> databases;
  std::vector<std::string> jsonl_paths;
  std::string output_path;
  std::string title = "notEvilWifianymore passive WIDS";
  std::size_t max_alerts = 1000U;
  // 0 disables automatic refresh; otherwise seconds between local reloads.
  unsigned refresh_seconds = 30U;
};

struct Result {
  std::size_t alerts = 0U;
  std::size_t access_points = 0U;
  std::size_t timeline_buckets = 0U;
  std::string output_path;
};

// Generates a self-contained, self-refreshing local HTML report. The output
// contains no external URLs, scripts, fonts or network calls; the browser
// simply reloads the file so a separate local process can regenerate it.
bool generate(const Options& options, Result& result, std::string* error);

}  // namespace dashboard
}  // namespace newa
