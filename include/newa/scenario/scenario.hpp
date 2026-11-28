#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace newa {
namespace scenario {

// Fixed, offline-only scenarios. Every byte is derived from the enum, the
// optional start timestamp, and these constants; no randomness is involved.
enum class Kind : std::uint8_t {
  Benign,
  EvilTwin,
  SecurityDowngrade,
  UnexpectedChannel,
  FingerprintMismatch,
  SequenceAnomaly,
  Karma,
  BeaconFlood,
  Deauth,
  Mixed
};

struct Options {
  Kind kind = Kind::Mixed;
  std::uint64_t start_us = 1000000ULL;
};

struct Result {
  Kind kind = Kind::Mixed;
  std::string name;
  std::string description;
  std::string pcap_path;
  std::string baseline_path;
  std::string manifest_path;
  std::vector<std::string> target_rules;
  std::size_t frame_count = 0U;
  std::size_t baseline_ap_count = 0U;
};

std::string_view to_string(Kind kind) noexcept;
std::string_view description(Kind kind) noexcept;
bool parse_name(std::string_view name, Kind& kind, std::string* error = nullptr);
std::vector<std::string> available_names();

// Writes <name>.pcap, <name>.baseline.json, and <name>.manifest.json into
// output_dir. The capture uses radiotap link type 127 and is safe to feed to
// `replay`. This function never opens a radio, transmits, or generates frames
// for live use; it writes synthetic capture bytes to disk only.
bool generate(const Options& options, const std::string& output_dir, Result& result,
              std::string* error = nullptr);

}  // namespace scenario
}  // namespace newa
