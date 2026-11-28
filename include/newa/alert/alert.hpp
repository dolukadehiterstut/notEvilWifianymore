#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "newa/core/types.hpp"

namespace newa {

constexpr std::string_view kAlertSchemaVersion = "1.0";
constexpr std::string_view kAlertIdPrefix = "newa-";

struct Alert {
  std::string id;
  std::string rule;
  Severity severity = Severity::Info;
  double confidence = 0.0;
  std::uint64_t timestamp_ms = 0;
  std::uint16_t channel = 0;
  std::string band;
  std::string bssid;
  std::string ssid;
  std::string src;
  std::string dst;
  std::int8_t rssi_dbm = -128;
  int trust_score = -1;
  std::string explanation;
  std::string evidence_ref;
  std::string recommended_action;

  nlohmann::json to_json() const;
  std::string to_json_line() const;
};

std::string make_alert_id(std::string_view rule, std::string_view bssid,
                          std::string_view ssid, std::uint64_t timestamp_ms,
                          std::uint64_t nonce) noexcept;

}  // namespace newa
