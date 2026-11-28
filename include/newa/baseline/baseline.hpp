#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "newa/core/types.hpp"
#include "newa/parse/ies.hpp"

namespace newa {

struct ClockProfile {
  double slope_us_per_second = 0.0;  // TSF delta per wall-clock second
  double intercept_us = 0.0;         // TSF at the first observation
  std::uint32_t samples = 0;
};

struct ApBaseline {
  MacAddress bssid{};
  std::string ssid;
  std::vector<std::uint16_t> frequencies_mhz;
  std::vector<std::uint8_t> channels;
  std::string security;
  std::uint64_t fingerprint = 0;
  FeatureSet features;
  std::int8_t rssi_min = -128;
  std::int8_t rssi_max = -128;
  std::uint64_t beacons = 0;
  ClockProfile clock;
  std::string mobility_domain;
  std::vector<std::string> vendor_ouis;
  bool hidden = false;
  bool pmf_capable = false;
  bool pmf_required = false;
};

struct Baseline {
  std::string schema_version = "1.0";
  std::string generated_at;
  std::vector<ApBaseline> access_points;

  nlohmann::json to_json() const;
  static Baseline from_json(const nlohmann::json& data);
  bool save(const std::string& path, std::string* error = nullptr) const;
  static bool load(const std::string& path, Baseline& out, std::string* error = nullptr);
};

class BaselineView {
 public:
  explicit BaselineView(const Baseline& baseline);

  const ApBaseline* find_ap(const MacAddress& bssid) const noexcept;
  std::vector<const ApBaseline*> by_ssid(std::string_view ssid) const;
  std::vector<const ApBaseline*> by_frequency(std::uint16_t frequency_mhz) const;
  bool knows_ssid(std::string_view ssid) const noexcept;
  std::size_t size() const noexcept { return baseline_.access_points.size(); }

 private:
  const Baseline& baseline_;
  std::map<MacAddress, std::size_t> by_bssid_;
  std::map<std::string, std::vector<std::size_t>, std::less<>> by_ssid_;
};

// Observes beacons/probe responses for a configurable set of SSIDs (empty set
// means every SSID heard during the learning window). No interaction, no TX.
class BaselineLearner {
 public:
  explicit BaselineLearner(std::vector<std::string> included_ssids = {});

  void observe(const struct Frame& frame);
  Baseline finish() const;
  std::string summary() const;

 private:
  struct Observation {
    ApBaseline ap;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> tsf_samples;
  };

  std::vector<std::string> included_ssids_;
  std::map<MacAddress, Observation> observations_;
  std::uint64_t malformed_samples_ = 0;

  bool wanted(std::string_view ssid) const noexcept;
};

ClockProfile estimate_clock_profile(
    const std::vector<std::pair<std::uint64_t, std::uint64_t>>& samples) noexcept;

}  // namespace newa
