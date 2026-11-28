#include "newa/trust/trust_score.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

#include "newa/parse/ies.hpp"

namespace newa {
namespace {

constexpr int kBaselinePoints = 30;
constexpr int kFingerprintPoints = 20;
constexpr int kSecurityPoints = 15;
constexpr int kClockPoints = 15;
constexpr int kRssiPoints = 10;
constexpr int kAgePoints = 5;
constexpr int kAlertPoints = 5;

int clamp_points(int value, int maximum) noexcept {
  return std::max(0, std::min(maximum, value));
}

}  // namespace

TrustScorer::TrustScorer(const BaselineView& baseline) noexcept : baseline_(baseline) {}

void TrustScorer::observe(std::string_view bssid, std::string_view ssid,
                          std::string_view security, std::uint64_t fingerprint,
                          std::int8_t rssi_dbm, std::uint64_t tsf_us,
                          std::uint64_t now_ms) {
  if (bssid.empty()) {
    return;
  }
  Observation& observation = observations_[std::string(bssid)];
  if (!observation.observed) {
    observation.observed = true;
    observation.first_ms = now_ms;
    observation.first_tsf = tsf_us;
  }
  observation.ssid = std::string(ssid);
  observation.security = std::string(security);
  observation.fingerprint = fingerprint;
  observation.rssi_min = std::min(observation.rssi_min, rssi_dbm);
  observation.rssi_max = std::max(observation.rssi_max, rssi_dbm);
  observation.last_tsf = tsf_us;
  observation.last_ms = now_ms;
}

void TrustScorer::note_alert(std::string_view bssid, Severity severity) {
  if (bssid.empty()) {
    return;
  }
  Observation& observation = observations_[std::string(bssid)];
  ++observation.alerts;
  if (static_cast<std::uint8_t>(severity) > static_cast<std::uint8_t>(observation.worst_severity)) {
    observation.worst_severity = severity;
  }
}

TrustResult TrustScorer::score(std::string_view bssid, std::uint64_t now_ms) const {
  const auto found = observations_.find(bssid);
  if (found == observations_.end()) {
    return TrustResult{0, "baseline=0/30 fingerprint=0/20 security=0/15 clock=0/15 "
                          "rssi=0/10 age=0/5 alerts=0/5 => 0 (no observation)"};
  }
  const Observation& observation = found->second;
  const ApBaseline* ap = nullptr;
  MacAddress mac{};
  if (parse_mac(bssid, mac)) {
    ap = baseline_.find_ap(mac);
  }

  int baseline_points = 0;
  if (ap != nullptr) {
    baseline_points = 12;
    if (ap->ssid == observation.ssid) {
      baseline_points += 18;
    }
  } else if (baseline_.knows_ssid(observation.ssid)) {
    baseline_points = 8;
  }
  baseline_points = clamp_points(baseline_points, kBaselinePoints);

  int fingerprint_points = 0;
  if (ap != nullptr && ap->fingerprint == observation.fingerprint) {
    fingerprint_points = kFingerprintPoints;
  }

  int security_points = 0;
  if (ap != nullptr && ap->security == observation.security) {
    security_points = kSecurityPoints;
  } else if (observation.security.empty() || observation.security == "OPEN") {
    security_points = 0;
  } else {
    security_points = 8;
  }

  std::string clock_note;
  int clock_points = 0;
  const std::uint64_t span_ms =
      observation.last_ms > observation.first_ms ? observation.last_ms - observation.first_ms : 0U;
  if (observation.last_tsf < observation.first_tsf) {
    clock_points = 4;  // TSF reset/reboot: expected discontinuity, not a penalty
    clock_note = "(tsf-reset)";
  } else if (ap != nullptr && ap->clock.samples > 0U && span_ms >= 2000U) {
    const double observed_slope =
        static_cast<double>(observation.last_tsf - observation.first_tsf) * 1000.0 /
        static_cast<double>(span_ms);
    const double delta = observed_slope - ap->clock.slope_us_per_second;
    if (delta >= -5000.0 && delta <= 5000.0) {
      clock_points = kClockPoints;
    } else if (delta >= -20000.0 && delta <= 20000.0) {
      clock_points = 10;
    } else {
      clock_points = 3;
      clock_note = "(clock-drift)";
    }
  } else {
    clock_points = 5;
  }
  clock_points = clamp_points(clock_points, kClockPoints);

  int rssi_points = 0;
  if (ap != nullptr) {
    const int low = static_cast<int>(ap->rssi_min) - 6;
    const int high = static_cast<int>(ap->rssi_max) + 6;
    const int rssi = static_cast<int>(observation.rssi_min);
    if (rssi >= low && rssi <= high) {
      rssi_points = kRssiPoints;
    }
  } else if (observation.rssi_min >= -80) {
    rssi_points = 6;
  }

  const std::uint64_t age_ms = now_ms > observation.last_ms ? now_ms - observation.last_ms : 0U;
  int age_points = 1;
  if (age_ms <= 300000U) {
    age_points = kAgePoints;
  } else if (age_ms <= 1800000U) {
    age_points = 3;
  }

  int alert_points = kAlertPoints;
  const auto alert_penalty = static_cast<int>(observation.alerts * 2U);
  alert_points -= alert_penalty;
  if (static_cast<std::uint8_t>(observation.worst_severity) >=
      static_cast<std::uint8_t>(Severity::High)) {
    alert_points -= 2;
  }
  alert_points = clamp_points(alert_points, kAlertPoints);

  const int total = std::max(0, std::min(100, baseline_points + fingerprint_points +
                                                 security_points + clock_points + rssi_points +
                                                 age_points + alert_points));
  std::string factors = "baseline=" + std::to_string(baseline_points) + "/" +
                        std::to_string(kBaselinePoints) +
                        " fingerprint=" + std::to_string(fingerprint_points) + "/" +
                        std::to_string(kFingerprintPoints) +
                        " security=" + std::to_string(security_points) + "/" +
                        std::to_string(kSecurityPoints) +
                        " clock=" + std::to_string(clock_points) + "/" +
                        std::to_string(kClockPoints) + clock_note +
                        " rssi=" + std::to_string(rssi_points) + "/" +
                        std::to_string(kRssiPoints) +
                        " age=" + std::to_string(age_points) + "/" +
                        std::to_string(kAgePoints) +
                        " alerts=" + std::to_string(alert_points) + "/" +
                        std::to_string(kAlertPoints) + " => " + std::to_string(total);
  return TrustResult{total, std::move(factors)};
}

}  // namespace newa
