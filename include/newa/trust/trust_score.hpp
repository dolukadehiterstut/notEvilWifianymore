#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>

#include "newa/baseline/baseline.hpp"
#include "newa/core/types.hpp"

namespace newa {

struct TrustResult {
  int score = 0;
  std::string factors;
};

// Explainable per-AP trust score. All inputs come from passive observations
// and the learned baseline; no external reputation service is consulted.
class TrustScorer {
 public:
  explicit TrustScorer(const BaselineView& baseline) noexcept;

  void observe(std::string_view bssid, std::string_view ssid, std::string_view security,
               std::uint64_t fingerprint, std::int8_t rssi_dbm, std::uint64_t tsf_us,
               std::uint64_t now_ms);
  void note_alert(std::string_view bssid, Severity severity);

  TrustResult score(std::string_view bssid, std::uint64_t now_ms) const;

 private:
  struct Observation {
    bool observed = false;
    std::string ssid;
    std::string security;
    std::uint64_t fingerprint = 0U;
    std::int8_t rssi_min = 127;
    std::int8_t rssi_max = -128;
    std::uint64_t first_tsf = 0U;
    std::uint64_t last_tsf = 0U;
    std::uint64_t first_ms = 0U;
    std::uint64_t last_ms = 0U;
    std::uint64_t alerts = 0U;
    Severity worst_severity = Severity::Info;
  };

  const BaselineView& baseline_;
  std::map<std::string, Observation, std::less<>> observations_;
};

}  // namespace newa
