#pragma once

#include <cstddef>
#include <memory>
#include <mutex>
#include <string>

#include "newa/alert/alert_manager.hpp"
#include "newa/db/sqlite_history.hpp"

namespace newa {

// AlertSink that persists emitted alerts to the bounded SQLite history ring.
class SqliteSink final : public AlertSink {
 public:
  SqliteSink(std::shared_ptr<SqliteHistory> history, std::size_t max_rows);

  void on_alert(const Alert& alert) override;

 private:
  std::shared_ptr<SqliteHistory> history_;
  std::size_t max_rows_;
  std::size_t stored_ = 0U;
  mutable std::mutex mutex_;
};

std::shared_ptr<SqliteSink> make_sqlite_sink(const std::string& path, std::size_t max_rows,
                                             std::string* error);

}  // namespace newa
