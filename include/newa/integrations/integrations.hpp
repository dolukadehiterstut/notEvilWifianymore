#pragma once

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

#include "newa/alert/alert.hpp"
#include "newa/alert/alert_manager.hpp"

namespace newa {
namespace integrations {

enum class ExportFormat { Jsonl, Cef, Leef, Splunk };

std::string_view to_string(ExportFormat format) noexcept;
bool parse_format(std::string_view text, ExportFormat& out, std::string* error);

// Returns one newline-terminated structured alert record. JSONL output is
// byte-identical to Alert::to_json_line(); CEF/LEEF/Splunk are deterministic
// local encodings of the same version 1.0 fields.
std::string format_alert(const Alert& alert, ExportFormat format);

struct ForwarderOptions {
  ExportFormat format = ExportFormat::Jsonl;
  // "-" writes to stdout. Empty disables the file target.
  std::string file_path;
  // Local AF_UNIX datagram socket only. Empty disables the syslog target.
  std::string syslog_socket;
  std::string source_name = "notevilwifianymore";
};

struct ForwarderStats {
  std::uint64_t file_records = 0U;
  std::uint64_t syslog_records = 0U;
  std::uint64_t failures = 0U;
  std::string last_error;
};

// AlertSink that forwards alerts to a local file and/or a local AF_UNIX
// syslog socket. It never opens an AF_INET/AF_INET6 socket or performs DNS.
class AlertForwarder final : public AlertSink {
 public:
  explicit AlertForwarder(ForwarderOptions options);
  ~AlertForwarder() override;

  AlertForwarder(const AlertForwarder&) = delete;
  AlertForwarder& operator=(const AlertForwarder&) = delete;

  void on_alert(const Alert& alert) override;
  bool flush(std::string* error);
  ForwarderStats stats() const;

 private:
  mutable std::mutex mutex_;
  ForwarderOptions options_;
  std::ofstream file_;
  int syslog_fd_ = -1;
  ForwarderStats stats_;
};

// Returns nullptr with an error when no target is configured or a target
// cannot be initialized. Runtime delivery failures are reported via stats().
std::shared_ptr<AlertForwarder> make_alert_forwarder(const ForwarderOptions& options,
                                                     std::string* error);

}  // namespace integrations
}  // namespace newa
