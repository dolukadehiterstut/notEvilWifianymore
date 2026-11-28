#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "newa/alert/alert.hpp"
#include "newa/core/types.hpp"

namespace newa {

constexpr const char* kHistorySchemaVersion = "1";

struct HistoryFilter {
  std::vector<std::string> rules;
  bool has_severity = false;
  Severity severity = Severity::Info;
  std::string bssid;
  std::string ssid;
  std::uint64_t since_ms = 0U;
  std::uint64_t until_ms = 0U;
  std::size_t limit = 100U;
};

// Passive, local-only alert history. The database stores the same versioned
// alert fields as JSONL output; no frame payloads or credentials are retained.
class SqliteHistory {
 public:
  // create=true opens or creates the database and initialises its schema.
  // create=false opens an existing database read-only for queries.
  SqliteHistory(std::string path, std::string* error, bool create = true);
  ~SqliteHistory();

  SqliteHistory(const SqliteHistory&) = delete;
  SqliteHistory& operator=(const SqliteHistory&) = delete;
  SqliteHistory(SqliteHistory&&) = delete;
  SqliteHistory& operator=(SqliteHistory&&) = delete;

  bool insert(const Alert& alert, std::string* error);
  bool query(const HistoryFilter& filter, std::vector<Alert>& out,
             std::string* error) const;
  bool count(const HistoryFilter& filter, std::uint64_t& out,
             std::string* error) const;
  bool prune(std::size_t max_rows, std::string* error);

  bool is_open() const noexcept;
  const std::string& path() const noexcept { return path_; }

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
  std::string path_;
};

}  // namespace newa
