#include "newa/db/sqlite_history.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <sqlite3.h>
#include <sys/stat.h>

namespace newa {
namespace {

constexpr const char* kSelectColumns =
    "id, timestamp_ms, rule, severity, confidence, channel, band, bssid, ssid, "
    "src, dst, rssi_dbm, trust_score, explanation, evidence_ref, recommended_action";

void set_error(std::string* error, std::string message) {
  if (error != nullptr) {
    *error = std::move(message);
  }
}

std::string sqlite_message(sqlite3* handle, int code) {
  const char* text = handle != nullptr ? sqlite3_errmsg(handle) : nullptr;
  return text != nullptr ? std::string(text) : std::string(sqlite3_errstr(code));
}

bool check(int code, sqlite3* handle, std::string_view action, std::string* error) {
  if (code == SQLITE_OK) {
    return true;
  }
  set_error(error, std::string(action) + ": " + sqlite_message(handle, code));
  return false;
}

bool bind_text(sqlite3_stmt* statement, int index, std::string_view value, sqlite3* handle,
               std::string* error) {
  if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    set_error(error, "history value is too large");
    return false;
  }
  const int code = sqlite3_bind_text(statement, index, value.data(),
                                     static_cast<int>(value.size()), SQLITE_TRANSIENT);
  return check(code, handle, "cannot bind history text", error);
}

bool bind_integer(sqlite3_stmt* statement, int index, std::int64_t value, sqlite3* handle,
                  std::string* error) {
  return check(sqlite3_bind_int64(statement, index, value), handle,
               "cannot bind history integer", error);
}

bool bind_real(sqlite3_stmt* statement, int index, double value, sqlite3* handle,
               std::string* error) {
  return check(sqlite3_bind_double(statement, index, value), handle,
               "cannot bind history number", error);
}

std::string column_text(sqlite3_stmt* statement, int index) {
  const unsigned char* text = sqlite3_column_text(statement, index);
  if (text == nullptr) {
    return {};
  }
  const int bytes = std::max(0, sqlite3_column_bytes(statement, index));
  return std::string(reinterpret_cast<const char*>(text), static_cast<std::size_t>(bytes));
}

bool positive_to_int(std::size_t value, int& out, std::string* error) {
  if (value == 0U || value > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    set_error(error, "history row limit is out of range");
    return false;
  }
  out = static_cast<int>(value);
  return true;
}

bool uint64_to_int(std::uint64_t value, std::int64_t& out, std::string* error) {
  if (value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    set_error(error, "history timestamp filter is out of range");
    return false;
  }
  out = static_cast<std::int64_t>(value);
  return true;
}

bool prepare_parent(const std::string& path, std::string* error) {
  const std::filesystem::path parent = std::filesystem::path(path).parent_path();
  if (parent.empty()) {
    return true;
  }
  std::error_code ec;
  std::filesystem::create_directories(parent, ec);
  if (ec) {
    set_error(error, "cannot create history directory: " + parent.string() + ": " + ec.message());
    return false;
  }
  return true;
}

struct BoundValue {
  enum class Kind { Text, Integer };

  Kind kind = Kind::Text;
  std::string text;
  std::int64_t integer = 0;
};

bool build_where(const HistoryFilter& filter, std::vector<BoundValue>& values,
                 std::string& where, std::string* error) {
  std::vector<std::string> clauses;
  if (!filter.rules.empty()) {
    std::string placeholders = "rule IN (";
    for (std::size_t i = 0U; i < filter.rules.size(); ++i) {
      if (i != 0U) {
        placeholders += ',';
      }
      placeholders += '?';
      values.push_back({BoundValue::Kind::Text, filter.rules[i], 0});
    }
    placeholders += ')';
    clauses.push_back(std::move(placeholders));
  }
  if (filter.has_severity) {
    clauses.emplace_back("severity = ?");
    values.push_back({BoundValue::Kind::Text, std::string(to_string(filter.severity)), 0});
  }
  if (!filter.bssid.empty()) {
    clauses.emplace_back("bssid = ?");
    values.push_back({BoundValue::Kind::Text, filter.bssid, 0});
  }
  if (!filter.ssid.empty()) {
    clauses.emplace_back("ssid = ?");
    values.push_back({BoundValue::Kind::Text, filter.ssid, 0});
  }
  if (filter.since_ms != 0U) {
    std::int64_t value = 0;
    if (!uint64_to_int(filter.since_ms, value, error)) {
      return false;
    }
    clauses.emplace_back("timestamp_ms >= ?");
    values.push_back({BoundValue::Kind::Integer, {}, value});
  }
  if (filter.until_ms != 0U) {
    std::int64_t value = 0;
    if (!uint64_to_int(filter.until_ms, value, error)) {
      return false;
    }
    clauses.emplace_back("timestamp_ms <= ?");
    values.push_back({BoundValue::Kind::Integer, {}, value});
  }
  if (clauses.empty()) {
    where.clear();
    return true;
  }
  where = " WHERE ";
  for (std::size_t i = 0U; i < clauses.size(); ++i) {
    if (i != 0U) {
      where += " AND ";
    }
    where += clauses[i];
  }
  return true;
}

bool bind_values(sqlite3_stmt* statement, const std::vector<BoundValue>& values, sqlite3* handle,
                 std::string* error) {
  for (std::size_t i = 0U; i < values.size(); ++i) {
    const int index = static_cast<int>(i) + 1;
    if (values[i].kind == BoundValue::Kind::Text) {
      if (!bind_text(statement, index, values[i].text, handle, error)) {
        return false;
      }
    } else if (!bind_integer(statement, index, values[i].integer, handle, error)) {
      return false;
    }
  }
  return true;
}

Alert alert_from_row(sqlite3_stmt* statement) {
  Alert alert;
  alert.id = column_text(statement, 0);
  const std::int64_t timestamp = sqlite3_column_int64(statement, 1);
  alert.timestamp_ms = timestamp > 0 ? static_cast<std::uint64_t>(timestamp) : 0U;
  alert.rule = column_text(statement, 2);
  const std::string severity = column_text(statement, 3);
  (void)severity_from_string(severity, alert.severity);
  alert.confidence = sqlite3_column_double(statement, 4);
  const int channel = sqlite3_column_int(statement, 5);
  alert.channel = channel > 0 && channel <= 65535 ? static_cast<std::uint16_t>(channel) : 0U;
  alert.band = column_text(statement, 6);
  alert.bssid = column_text(statement, 7);
  alert.ssid = column_text(statement, 8);
  alert.src = column_text(statement, 9);
  alert.dst = column_text(statement, 10);
  alert.rssi_dbm = static_cast<std::int8_t>(sqlite3_column_int(statement, 11));
  alert.trust_score = sqlite3_column_int(statement, 12);
  alert.explanation = column_text(statement, 13);
  alert.evidence_ref = column_text(statement, 14);
  alert.recommended_action = column_text(statement, 15);
  return alert;
}

}  // namespace

struct SqliteHistory::Impl {
  sqlite3* handle = nullptr;

  ~Impl() {
    if (handle != nullptr) {
      sqlite3_close(handle);
      handle = nullptr;
    }
  }

  bool exec(const char* sql, std::string* error) {
    char* message = nullptr;
    const int code = sqlite3_exec(handle, sql, nullptr, nullptr, &message);
    if (code != SQLITE_OK) {
      const std::string detail = message != nullptr ? std::string(message) : sqlite_message(handle, code);
      sqlite3_free(message);
      set_error(error, "history schema error: " + detail);
      return false;
    }
    sqlite3_free(message);
    return true;
  }

  sqlite3_stmt* prepare(const char* sql, std::string* error) {
    sqlite3_stmt* statement = nullptr;
    if (!check(sqlite3_prepare_v2(handle, sql, -1, &statement, nullptr), handle,
               "cannot prepare history statement", error)) {
      return nullptr;
    }
    return statement;
  }

  bool read_meta(const char* key, std::string& value, std::string* error) {
    constexpr const char* kSql = "SELECT value FROM history_meta WHERE key = ?";
    sqlite3_stmt* statement = prepare(kSql, error);
    if (statement == nullptr) {
      return false;
    }
    bool ok = bind_text(statement, 1, key, handle, error);
    if (ok && sqlite3_step(statement) == SQLITE_ROW) {
      value = column_text(statement, 0);
    } else if (ok) {
      set_error(error, std::string("missing history metadata: ") + key);
      ok = false;
    }
    const int finalize_code = sqlite3_finalize(statement);
    if (ok && finalize_code != SQLITE_OK) {
      ok = check(finalize_code, handle, "cannot finalize history statement", error);
    }
    return ok;
  }

  bool initialize_schema(std::string* error) {
    if (!exec("BEGIN IMMEDIATE;", error)) {
      return false;
    }
    constexpr const char* kStatements[] = {
        "CREATE TABLE IF NOT EXISTS history_meta ("
        "key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS alerts ("
        "id TEXT PRIMARY KEY,"
        "timestamp_ms INTEGER NOT NULL,"
        "rule TEXT NOT NULL,"
        "severity TEXT NOT NULL,"
        "confidence REAL NOT NULL,"
        "channel INTEGER NOT NULL,"
        "band TEXT NOT NULL,"
        "bssid TEXT NOT NULL,"
        "ssid TEXT NOT NULL,"
        "src TEXT NOT NULL,"
        "dst TEXT NOT NULL,"
        "rssi_dbm INTEGER NOT NULL,"
        "trust_score INTEGER NOT NULL,"
        "explanation TEXT NOT NULL,"
        "evidence_ref TEXT NOT NULL,"
        "recommended_action TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS alerts_timestamp_idx ON alerts(timestamp_ms DESC, id DESC)",
        "CREATE INDEX IF NOT EXISTS alerts_rule_idx ON alerts(rule)",
        "CREATE INDEX IF NOT EXISTS alerts_bssid_idx ON alerts(bssid)",
        "INSERT OR IGNORE INTO history_meta(key, value) VALUES('history_schema', '1')",
        "INSERT OR IGNORE INTO history_meta(key, value) VALUES('alert_schema', '1.0')"};
    for (const char* statement : kStatements) {
      if (!exec(statement, error)) {
        exec("ROLLBACK;", nullptr);
        return false;
      }
    }
    if (!exec("COMMIT;", error)) {
      exec("ROLLBACK;", nullptr);
      return false;
    }
    std::string version;
    if (!read_meta("history_schema", version, error)) {
      return false;
    }
    if (version != kHistorySchemaVersion) {
      set_error(error, "unsupported history schema version: " + version);
      return false;
    }
    return true;
  }
};

SqliteHistory::SqliteHistory(std::string path, std::string* error, bool create)
    : impl_(std::make_unique<Impl>()), path_(std::move(path)) {
  if (error != nullptr) {
    error->clear();
  }
  if (path_.empty()) {
    set_error(error, "history database path is empty");
    return;
  }
  if (create && !prepare_parent(path_, error)) {
    return;
  }

  const int flags = create
                        ? SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
                        : SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX;
  const int code = sqlite3_open_v2(path_.c_str(), &impl_->handle, flags, nullptr);
  if (!check(code, impl_->handle, "cannot open history database", error)) {
    if (impl_->handle != nullptr) {
      sqlite3_close(impl_->handle);
      impl_->handle = nullptr;
    }
    return;
  }
  sqlite3_busy_timeout(impl_->handle, 5000);

  auto close_on_failure = [this]() noexcept {
    if (impl_->handle != nullptr) {
      sqlite3_close(impl_->handle);
      impl_->handle = nullptr;
    }
  };

  if (create) {
    if (!impl_->exec("PRAGMA journal_mode=WAL;", error) ||
        !impl_->exec("PRAGMA synchronous=NORMAL;", error) ||
        !impl_->initialize_schema(error)) {
      close_on_failure();
      return;
    }
    for (const char* suffix : {"", "-wal", "-shm"}) {
      const std::string file = path_ + suffix;
      std::error_code ec;
      if (!std::filesystem::exists(file, ec) || ec) {
        continue;
      }
      if (::chmod(file.c_str(), static_cast<mode_t>(0600)) != 0) {
        set_error(error, "cannot restrict history database permissions: " + file);
        close_on_failure();
        return;
      }
    }
    return;
  }

  std::string version;
  if (!impl_->read_meta("history_schema", version, error)) {
    close_on_failure();
    return;
  }
  if (version != kHistorySchemaVersion) {
    set_error(error, "unsupported history schema version: " + version);
    close_on_failure();
  }
}

SqliteHistory::~SqliteHistory() = default;

bool SqliteHistory::is_open() const noexcept {
  return impl_ != nullptr && impl_->handle != nullptr;
}

bool SqliteHistory::insert(const Alert& alert, std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  if (impl_->handle == nullptr) {
    set_error(error, "history database is not open");
    return false;
  }
  constexpr const char* kSql =
      "INSERT OR REPLACE INTO alerts ("
      "id, timestamp_ms, rule, severity, confidence, channel, band, bssid, ssid, "
      "src, dst, rssi_dbm, trust_score, explanation, evidence_ref, recommended_action) "
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
  sqlite3_stmt* statement = impl_->prepare(kSql, error);
  if (statement == nullptr) {
    return false;
  }

  bool ok = true;
  ok = ok && bind_text(statement, 1, alert.id, impl_->handle, error);
  ok = ok && bind_integer(statement, 2, static_cast<std::int64_t>(alert.timestamp_ms),
                          impl_->handle, error);
  ok = ok && bind_text(statement, 3, alert.rule, impl_->handle, error);
  ok = ok && bind_text(statement, 4, to_string(alert.severity), impl_->handle, error);
  ok = ok && bind_real(statement, 5, alert.confidence, impl_->handle, error);
  ok = ok && bind_integer(statement, 6, static_cast<std::int64_t>(alert.channel), impl_->handle,
                          error);
  ok = ok && bind_text(statement, 7, alert.band, impl_->handle, error);
  ok = ok && bind_text(statement, 8, alert.bssid, impl_->handle, error);
  ok = ok && bind_text(statement, 9, alert.ssid, impl_->handle, error);
  ok = ok && bind_text(statement, 10, alert.src, impl_->handle, error);
  ok = ok && bind_text(statement, 11, alert.dst, impl_->handle, error);
  ok = ok && bind_integer(statement, 12, static_cast<std::int64_t>(alert.rssi_dbm),
                          impl_->handle, error);
  ok = ok && bind_integer(statement, 13, static_cast<std::int64_t>(alert.trust_score),
                          impl_->handle, error);
  ok = ok && bind_text(statement, 14, alert.explanation, impl_->handle, error);
  ok = ok && bind_text(statement, 15, alert.evidence_ref, impl_->handle, error);
  ok = ok && bind_text(statement, 16, alert.recommended_action, impl_->handle, error);
  if (ok) {
    const int step = sqlite3_step(statement);
    ok = step == SQLITE_DONE;
    if (!ok) {
      set_error(error, "cannot insert alert: " + sqlite_message(impl_->handle, step));
    }
  }
  const int finalize_code = sqlite3_finalize(statement);
  if (ok && finalize_code != SQLITE_OK) {
    ok = check(finalize_code, impl_->handle, "cannot finalize history statement", error);
  }
  return ok;
}

bool SqliteHistory::query(const HistoryFilter& filter, std::vector<Alert>& out,
                          std::string* error) const {
  if (error != nullptr) {
    error->clear();
  }
  out.clear();
  if (impl_->handle == nullptr) {
    set_error(error, "history database is not open");
    return false;
  }

  std::vector<BoundValue> values;
  std::string where;
  if (!build_where(filter, values, where, error)) {
    return false;
  }
  std::string sql = std::string("SELECT ") + kSelectColumns + " FROM alerts" + where +
                    " ORDER BY timestamp_ms DESC, id DESC";
  if (filter.limit != 0U) {
    int limit = 0;
    if (!positive_to_int(filter.limit, limit, error)) {
      return false;
    }
    sql += " LIMIT ?";
  }

  sqlite3_stmt* statement = impl_->prepare(sql.c_str(), error);
  if (statement == nullptr) {
    return false;
  }
  bool ok = bind_values(statement, values, impl_->handle, error);
  if (ok && filter.limit != 0U) {
    ok = bind_integer(statement, static_cast<int>(values.size()) + 1,
                      static_cast<std::int64_t>(filter.limit), impl_->handle, error);
  }
  while (ok) {
    const int step = sqlite3_step(statement);
    if (step == SQLITE_DONE) {
      break;
    }
    if (step != SQLITE_ROW) {
      set_error(error, "cannot query alerts: " + sqlite_message(impl_->handle, step));
      ok = false;
      break;
    }
    out.push_back(alert_from_row(statement));
  }
  const int finalize_code = sqlite3_finalize(statement);
  if (ok && finalize_code != SQLITE_OK) {
    ok = check(finalize_code, impl_->handle, "cannot finalize history statement", error);
  }
  return ok;
}

bool SqliteHistory::count(const HistoryFilter& filter, std::uint64_t& out,
                          std::string* error) const {
  if (error != nullptr) {
    error->clear();
  }
  out = 0U;
  if (impl_->handle == nullptr) {
    set_error(error, "history database is not open");
    return false;
  }

  std::vector<BoundValue> values;
  std::string where;
  if (!build_where(filter, values, where, error)) {
    return false;
  }
  const std::string sql = "SELECT COUNT(*) FROM alerts" + where;
  sqlite3_stmt* statement = impl_->prepare(sql.c_str(), error);
  if (statement == nullptr) {
    return false;
  }
  bool ok = bind_values(statement, values, impl_->handle, error);
  if (ok) {
    const int step = sqlite3_step(statement);
    if (step == SQLITE_ROW) {
      const std::int64_t value = sqlite3_column_int64(statement, 0);
      out = value > 0 ? static_cast<std::uint64_t>(value) : 0U;
    } else {
      set_error(error, "cannot count alerts: " + sqlite_message(impl_->handle, step));
      ok = false;
    }
  }
  const int finalize_code = sqlite3_finalize(statement);
  if (ok && finalize_code != SQLITE_OK) {
    ok = check(finalize_code, impl_->handle, "cannot finalize history statement", error);
  }
  return ok;
}

bool SqliteHistory::prune(std::size_t max_rows, std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  if (impl_->handle == nullptr) {
    set_error(error, "history database is not open");
    return false;
  }
  if (max_rows == 0U) {
    set_error(error, "history row limit must be greater than zero");
    return false;
  }
  std::int64_t offset = 0;
  if (!uint64_to_int(static_cast<std::uint64_t>(max_rows), offset, error)) {
    return false;
  }
  constexpr const char* kSql =
      "DELETE FROM alerts WHERE rowid IN ("
      "SELECT rowid FROM alerts ORDER BY timestamp_ms DESC, rowid DESC LIMIT -1 OFFSET ?)";
  sqlite3_stmt* statement = impl_->prepare(kSql, error);
  if (statement == nullptr) {
    return false;
  }
  bool ok = bind_integer(statement, 1, offset, impl_->handle, error);
  if (ok) {
    const int step = sqlite3_step(statement);
    ok = step == SQLITE_DONE;
    if (!ok) {
      set_error(error, "cannot prune alerts: " + sqlite_message(impl_->handle, step));
    }
  }
  const int finalize_code = sqlite3_finalize(statement);
  if (ok && finalize_code != SQLITE_OK) {
    ok = check(finalize_code, impl_->handle, "cannot finalize history statement", error);
  }
  return ok;
}

}  // namespace newa
