#include "newa/alert/alert_io.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <limits>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace newa {
namespace {

using json = nlohmann::json;

constexpr std::size_t kAlertFieldCount = 17U;

void set_error(std::string* error, std::string message) {
  if (error != nullptr) {
    *error = std::move(message);
  }
}

const json* required(const json& object, const char* key, std::string* error) {
  const auto found = object.find(key);
  if (found == object.end()) {
    set_error(error, std::string("alert is missing field: ") + key);
    return nullptr;
  }
  return &(*found);
}

bool required_string(const json& object, const char* key, std::string& out,
                     std::string* error) {
  const json* value = required(object, key, error);
  if (value == nullptr) {
    return false;
  }
  if (!value->is_string()) {
    set_error(error, std::string("alert field must be a string: ") + key);
    return false;
  }
  out = value->get<std::string>();
  return true;
}

bool required_uint64(const json& object, const char* key, std::uint64_t& out,
                     std::string* error) {
  const json* value = required(object, key, error);
  if (value == nullptr) {
    return false;
  }
  if (value->is_number_unsigned()) {
    out = value->get<std::uint64_t>();
    return true;
  }
  if (value->is_number_integer()) {
    const auto parsed = value->get<std::int64_t>();
    if (parsed >= 0) {
      out = static_cast<std::uint64_t>(parsed);
      return true;
    }
  }
  set_error(error, std::string("alert field must be an unsigned integer: ") + key);
  return false;
}

bool required_int64(const json& object, const char* key, std::int64_t minimum,
                    std::int64_t maximum, std::int64_t& out, std::string* error) {
  const json* value = required(object, key, error);
  if (value == nullptr) {
    return false;
  }
  if (!value->is_number_integer()) {
    set_error(error, std::string("alert field must be an integer: ") + key);
    return false;
  }
  const auto parsed = value->get<std::int64_t>();
  if (parsed < minimum || parsed > maximum) {
    set_error(error, std::string("alert field is out of range: ") + key);
    return false;
  }
  out = parsed;
  return true;
}

bool matches_filter(const Alert& alert, const HistoryFilter& filter) noexcept {
  if (!filter.rules.empty() &&
      std::find(filter.rules.begin(), filter.rules.end(), alert.rule) == filter.rules.end()) {
    return false;
  }
  if (filter.has_severity && alert.severity != filter.severity) {
    return false;
  }
  if (!filter.bssid.empty() && alert.bssid != filter.bssid) {
    return false;
  }
  if (!filter.ssid.empty() && alert.ssid != filter.ssid) {
    return false;
  }
  if (filter.since_ms != 0U && alert.timestamp_ms < filter.since_ms) {
    return false;
  }
  if (filter.until_ms != 0U && alert.timestamp_ms > filter.until_ms) {
    return false;
  }
  return true;
}

bool newest_first(const Alert& left, const Alert& right) noexcept {
  if (left.timestamp_ms != right.timestamp_ms) {
    return left.timestamp_ms > right.timestamp_ms;
  }
  return left.id > right.id;
}

bool should_keep(const Alert& alert, std::set<std::string>& seen_ids,
                 const HistoryFilter& filter) {
  if (!matches_filter(alert, filter)) {
    return false;
  }
  if (alert.id.empty()) {
    return true;
  }
  return seen_ids.insert(alert.id).second;
}

bool load_jsonl(const std::string& path, const HistoryFilter& filter,
                std::vector<Alert>& out, std::set<std::string>& seen_ids,
                std::string* error) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    set_error(error, "cannot open JSONL input: " + path);
    return false;
  }

  std::string line;
  std::size_t line_number = 0U;
  while (std::getline(input, line)) {
    ++line_number;
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.find_first_not_of(" \t\r\n") == std::string::npos) {
      continue;
    }
    Alert alert;
    if (!parse_alert_line(line, alert, error)) {
      const std::string detail = error != nullptr ? *error : "invalid alert";
      set_error(error, path + ":" + std::to_string(line_number) + ": " + detail);
      return false;
    }
    if (should_keep(alert, seen_ids, filter)) {
      out.push_back(std::move(alert));
    }
  }
  if (input.bad()) {
    set_error(error, "failed while reading JSONL input: " + path);
    return false;
  }
  return true;
}

}  // namespace

bool alert_from_json(const json& data, Alert& out, std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  if (!data.is_object()) {
    set_error(error, "alert JSON value must be an object");
    return false;
  }

  Alert parsed;
  std::string schema;
  std::string severity;
  std::int64_t channel = 0;
  std::int64_t rssi = 0;
  std::int64_t trust = 0;
  if (!required_string(data, "schema_version", schema, error) ||
      !required_string(data, "id", parsed.id, error) ||
      !required_string(data, "rule", parsed.rule, error) ||
      !required_string(data, "severity", severity, error) ||
      !required_string(data, "band", parsed.band, error) ||
      !required_string(data, "bssid", parsed.bssid, error) ||
      !required_string(data, "ssid", parsed.ssid, error) ||
      !required_string(data, "src", parsed.src, error) ||
      !required_string(data, "dst", parsed.dst, error) ||
      !required_string(data, "explanation", parsed.explanation, error) ||
      !required_string(data, "evidence_ref", parsed.evidence_ref, error) ||
      !required_string(data, "recommended_action", parsed.recommended_action, error)) {
    return false;
  }
  if (schema != kAlertSchemaVersion) {
    set_error(error, "unsupported alert schema version: " + schema);
    return false;
  }
  if (!severity_from_string(severity, parsed.severity)) {
    set_error(error, "unknown alert severity: " + severity);
    return false;
  }
  if (!required_uint64(data, "timestamp", parsed.timestamp_ms, error)) {
    return false;
  }

  const json* confidence = required(data, "confidence", error);
  if (confidence == nullptr) {
    return false;
  }
  if (!confidence->is_number()) {
    set_error(error, "alert field must be a number: confidence");
    return false;
  }
  parsed.confidence = confidence->get<double>();
  if (!std::isfinite(parsed.confidence)) {
    set_error(error, "alert field must be finite: confidence");
    return false;
  }

  if (!required_int64(data, "channel", 0, 65535, channel, error) ||
      !required_int64(data, "rssi_dbm", -128, 127, rssi, error) ||
      !required_int64(data, "trust_score",
                      std::numeric_limits<std::int32_t>::min(),
                      std::numeric_limits<std::int32_t>::max(), trust, error)) {
    return false;
  }
  parsed.channel = static_cast<std::uint16_t>(channel);
  parsed.rssi_dbm = static_cast<std::int8_t>(rssi);
  parsed.trust_score = static_cast<int>(trust);

  if (data.size() != kAlertFieldCount) {
    set_error(error, "alert object contains unexpected fields");
    return false;
  }

  out = std::move(parsed);
  return true;
}

bool parse_alert_line(std::string_view line, Alert& out, std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  if (line.find_first_not_of(" \t\r\n") == std::string_view::npos) {
    set_error(error, "empty alert record");
    return false;
  }
  json data = json::parse(line.begin(), line.end(), nullptr, false);
  if (data.is_discarded()) {
    set_error(error, "invalid JSON alert record");
    return false;
  }
  return alert_from_json(data, out, error);
}

bool load_alerts(const AlertSourceOptions& options, std::vector<Alert>& out,
                 std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  out.clear();
  std::set<std::string> seen_ids;

  for (const std::string& path : options.databases) {
    std::string open_error;
    SqliteHistory history(path, &open_error, false);
    if (!history.is_open()) {
      set_error(error, "cannot open history database: " + path + ": " + open_error);
      return false;
    }
    HistoryFilter filter = options.filter;
    filter.limit = options.max_alerts;
    std::vector<Alert> found;
    if (!history.query(filter, found, &open_error)) {
      set_error(error, "cannot query history database: " + path + ": " + open_error);
      return false;
    }
    for (Alert& alert : found) {
      if (should_keep(alert, seen_ids, filter)) {
        out.push_back(std::move(alert));
      }
    }
  }

  for (const std::string& path : options.jsonl_paths) {
    if (!load_jsonl(path, options.filter, out, seen_ids, error)) {
      return false;
    }
  }

  std::sort(out.begin(), out.end(), newest_first);
  if (options.max_alerts != 0U && out.size() > options.max_alerts) {
    out.resize(options.max_alerts);
  }
  return true;
}

}  // namespace newa
