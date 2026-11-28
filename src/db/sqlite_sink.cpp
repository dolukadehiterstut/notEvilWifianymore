#include "newa/db/sqlite_sink.hpp"

#include <cstddef>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

#include "newa/core/log.hpp"

namespace newa {
namespace {

constexpr std::size_t kPruneInterval = 64U;

}  // namespace

SqliteSink::SqliteSink(std::shared_ptr<SqliteHistory> history, std::size_t max_rows)
    : history_(std::move(history)), max_rows_(max_rows) {}

void SqliteSink::on_alert(const Alert& alert) {
  if (history_ == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> guard(mutex_);
  std::string error;
  if (!history_->insert(alert, &error)) {
    log_error("cannot persist alert {}: {}", alert.id, error);
    return;
  }
  if ((stored_ % kPruneInterval) == 0U) {
    if (!history_->prune(max_rows_, &error)) {
      log_error("cannot prune alert history: {}", error);
    }
  }
  ++stored_;
}

std::shared_ptr<SqliteSink> make_sqlite_sink(const std::string& path, std::size_t max_rows,
                                             std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  auto history = std::make_shared<SqliteHistory>(path, error, true);
  if (!history->is_open()) {
    if (error != nullptr && error->empty()) {
      *error = "history database could not be opened";
    }
    return {};
  }
  return std::make_shared<SqliteSink>(std::move(history), max_rows);
}

}  // namespace newa
