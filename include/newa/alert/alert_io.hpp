#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "newa/alert/alert.hpp"
#include "newa/db/sqlite_history.hpp"

namespace newa {

// Strict decoder for the versioned alert JSON object emitted by
// Alert::to_json(). It accepts only schema 1.0 objects with all expected
// fields; new information must still use an existing 1.0 field.
bool alert_from_json(const nlohmann::json& data, Alert& out, std::string* error);

// Decodes one Alert::to_json_line() record. Blank input is rejected.
bool parse_alert_line(std::string_view line, Alert& out, std::string* error);

struct AlertSourceOptions {
  std::vector<std::string> databases;
  std::vector<std::string> jsonl_paths;
  HistoryFilter filter;
  // 0 means unlimited. Otherwise only the newest alerts are retained after
  // all sources are merged and sorted.
  std::size_t max_alerts = 1000U;
};

// Loads alerts from read-only SQLite history files and JSONL files, applies
// the shared HistoryFilter, removes duplicate alert IDs, and returns the
// newest alerts first.
bool load_alerts(const AlertSourceOptions& options, std::vector<Alert>& out,
                 std::string* error);

}  // namespace newa
