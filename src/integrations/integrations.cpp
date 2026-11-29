#include "newa/integrations/integrations.hpp"

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "newa/core/time.hpp"
#include "newa/core/types.hpp"

namespace newa {
namespace integrations {
namespace {

using json = nlohmann::json;

void set_error(std::string* error, std::string message) {
  if (error != nullptr) {
    *error = std::move(message);
  }
}

std::string lower(std::string_view value) {
  std::string out;
  out.reserve(value.size());
  for (const char character : value) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(character))));
  }
  return out;
}

std::string escape_for(const std::string& value, char separator, bool escape_equals) {
  std::string out;
  out.reserve(value.size());
  for (const char character : value) {
    switch (character) {
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (character == separator) {
          out.push_back('\\');
          out.push_back(character);
        } else if (escape_equals && character == '=') {
          out += "\\=";
        } else {
          out.push_back(character);
        }
        break;
    }
  }
  return out;
}

std::string cef_header(const std::string& value) {
  return escape_for(value, '|', false);
}

std::string cef_value(const std::string& value) {
  return escape_for(value, '\0', true);
}

std::string leef_value(const std::string& value) {
  return escape_for(value, '\t', true);
}

std::string quoted(const std::string& value) {
  return json(value).dump();
}

int cef_severity(Severity severity) noexcept {
  switch (severity) {
    case Severity::Info: return 1;
    case Severity::Low: return 3;
    case Severity::Medium: return 5;
    case Severity::High: return 7;
    case Severity::Critical: return 10;
  }
  return 1;
}

int syslog_priority(Severity severity) noexcept {
  // local0 facility (16) with a severity 0..4 mapped from the alert level.
  switch (severity) {
    case Severity::Info: return 16 + 6;
    case Severity::Low: return 16 + 5;
    case Severity::Medium: return 16 + 4;
    case Severity::High: return 16 + 3;
    case Severity::Critical: return 16 + 2;
  }
  return 16 + 6;
}

std::string format_cef(const Alert& alert) {
  std::string extension;
  auto add = [&extension](const char* key, const std::string& value) {
    if (!extension.empty()) {
      extension.push_back(' ');
    }
    extension += key;
    extension.push_back('=');
    extension += cef_value(value);
  };
  add("rt", std::to_string(alert.timestamp_ms));
  add("suid", alert.id);
  add("app", alert.rule);
  add("msg", alert.explanation);
  add("sourceAddress", alert.src);
  add("destinationAddress", alert.dst);
  add("cs1", alert.bssid);
  add("cs2", alert.ssid);
  add("cs3", alert.band);
  add("cs4", alert.evidence_ref);
  add("cs5", alert.recommended_action);
  add("cn1", std::to_string(alert.channel));
  add("cfp1", std::to_string(alert.confidence));
  add("cfp2", std::to_string(alert.trust_score));
  add("cfp3", std::to_string(static_cast<int>(alert.rssi_dbm)));
  return "CEF:0|notEvilWifianymore|passive-wids|1.0|" + cef_header(alert.rule) + "|" +
         cef_header(std::string(to_string(alert.severity))) + "|" +
         std::to_string(cef_severity(alert.severity)) + "|" + extension + "\n";
}

std::string format_leef(const Alert& alert) {
  std::string extension;
  auto add = [&extension](const char* key, const std::string& value) {
    if (!extension.empty()) {
      extension.push_back('\t');
    }
    extension += key;
    extension.push_back('=');
    extension += leef_value(value);
  };
  add("devTime", iso8601(alert.timestamp_ms));
  add("severity", std::string(to_string(alert.severity)));
  add("alertId", alert.id);
  add("rule", alert.rule);
  add("explanation", alert.explanation);
  add("sourceAddress", alert.src);
  add("destinationAddress", alert.dst);
  add("bssid", alert.bssid);
  add("ssid", alert.ssid);
  add("band", alert.band);
  add("evidenceRef", alert.evidence_ref);
  add("recommendedAction", alert.recommended_action);
  add("channel", std::to_string(alert.channel));
  add("confidence", std::to_string(alert.confidence));
  add("trustScore", std::to_string(alert.trust_score));
  add("rssiDbm", std::to_string(static_cast<int>(alert.rssi_dbm)));
  return "LEEF:1.0|notEvilWifianymore|passive-wids|1.0|" + cef_header(alert.rule) + "\t" +
         extension + "\n";
}

std::string format_splunk(const Alert& alert) {
  std::string out;
  auto add_text = [&out](const char* key, const std::string& value) {
    if (!out.empty()) {
      out.push_back(' ');
    }
    out += key;
    out.push_back('=');
    out += quoted(value);
  };
  auto add_number = [&out](const char* key, const std::string& value) {
    if (!out.empty()) {
      out.push_back(' ');
    }
    out += key;
    out.push_back('=');
    out += value;
  };
  add_text("time", iso8601(alert.timestamp_ms));
  add_text("severity", std::string(to_string(alert.severity)));
  add_text("alert_id", alert.id);
  add_text("rule", alert.rule);
  add_text("bssid", alert.bssid);
  add_text("ssid", alert.ssid);
  add_text("src", alert.src);
  add_text("dst", alert.dst);
  add_text("band", alert.band);
  add_text("explanation", alert.explanation);
  add_text("evidence_ref", alert.evidence_ref);
  add_text("recommended_action", alert.recommended_action);
  add_number("timestamp", std::to_string(alert.timestamp_ms));
  add_number("channel", std::to_string(alert.channel));
  add_number("rssi_dbm", std::to_string(static_cast<int>(alert.rssi_dbm)));
  add_number("confidence", std::to_string(alert.confidence));
  add_number("trust_score", std::to_string(alert.trust_score));
  out.push_back('\n');
  return out;
}

bool open_file(const std::string& path, std::ofstream& file, std::string* error) {
  std::error_code ec;
  const std::filesystem::path parent = std::filesystem::path(path).parent_path();
  if (!parent.empty() && !std::filesystem::create_directories(parent, ec) && ec) {
    set_error(error, "cannot create forwarding directory: " + parent.string());
    return false;
  }
  file.open(path, std::ios::binary | std::ios::app);
  if (!file) {
    set_error(error, "cannot open forwarding file: " + path);
    return false;
  }
  if (::chmod(path.c_str(), static_cast<mode_t>(0600)) != 0) {
    file.close();
    set_error(error, "cannot restrict forwarding file permissions: " + path);
    return false;
  }
  return true;
}

int open_syslog(const std::string& path, std::string* error) {
  if (path.empty() || path.size() >= sizeof(sockaddr_un::sun_path)) {
    set_error(error, "invalid local syslog socket path");
    return -1;
  }
  const int descriptor = ::socket(AF_UNIX, SOCK_DGRAM, 0);
  if (descriptor < 0) {
    set_error(error, std::string("cannot create local syslog socket: ") + std::strerror(errno));
    return -1;
  }
  if (::fcntl(descriptor, F_SETFD, FD_CLOEXEC) < 0) {
    ::close(descriptor);
    set_error(error, std::string("cannot configure local syslog socket: ") + std::strerror(errno));
    return -1;
  }

  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, path.c_str(), path.size() + 1U);
  if (::connect(descriptor, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
    ::close(descriptor);
    set_error(error, std::string("cannot connect to local syslog socket ") + path + ": " +
                         std::strerror(errno));
    return -1;
  }
  return descriptor;
}

}  // namespace

std::string_view to_string(ExportFormat format) noexcept {
  switch (format) {
    case ExportFormat::Jsonl: return "jsonl";
    case ExportFormat::Cef: return "cef";
    case ExportFormat::Leef: return "leef";
    case ExportFormat::Splunk: return "splunk";
  }
  return "jsonl";
}

bool parse_format(std::string_view text, ExportFormat& out, std::string* error) {
  const std::string normalized = lower(text);
  if (normalized == "jsonl") {
    out = ExportFormat::Jsonl;
  } else if (normalized == "cef") {
    out = ExportFormat::Cef;
  } else if (normalized == "leef") {
    out = ExportFormat::Leef;
  } else if (normalized == "splunk") {
    out = ExportFormat::Splunk;
  } else {
    set_error(error, "unsupported export format: " + std::string(text));
    return false;
  }
  return true;
}

std::string format_alert(const Alert& alert, ExportFormat format) {
  switch (format) {
    case ExportFormat::Jsonl: return alert.to_json_line();
    case ExportFormat::Cef: return format_cef(alert);
    case ExportFormat::Leef: return format_leef(alert);
    case ExportFormat::Splunk: return format_splunk(alert);
  }
  return alert.to_json_line();
}

AlertForwarder::AlertForwarder(ForwarderOptions options) : options_(std::move(options)) {
  if (!options_.file_path.empty() && options_.file_path != "-") {
    std::string error;
    if (!open_file(options_.file_path, file_, &error)) {
      stats_.failures = 1U;
      stats_.last_error = std::move(error);
    }
  }
  if (options_.syslog_socket.empty()) {
    return;
  }
  std::string socket_error;
  syslog_fd_ = open_syslog(options_.syslog_socket, &socket_error);
  if (syslog_fd_ < 0) {
    ++stats_.failures;
    stats_.last_error = stats_.last_error.empty() ? std::move(socket_error)
                                                  : stats_.last_error + "; " + socket_error;
  }
}

AlertForwarder::~AlertForwarder() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (file_.is_open()) {
    file_.flush();
    file_.close();
  }
  if (syslog_fd_ >= 0) {
    ::close(syslog_fd_);
    syslog_fd_ = -1;
  }
}

void AlertForwarder::on_alert(const Alert& alert) {
  std::string payload;
  try {
    payload = format_alert(alert, options_.format);
  } catch (const std::exception& exception) {
    std::lock_guard<std::mutex> lock(mutex_);
    ++stats_.failures;
    stats_.last_error = std::string("cannot format alert: ") + exception.what();
    return;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  if (!options_.file_path.empty()) {
    bool delivered = false;
    if (options_.file_path == "-") {
      std::cout << payload;
      std::cout.flush();
      delivered = static_cast<bool>(std::cout);
    } else if (file_.is_open()) {
      file_ << payload;
      delivered = static_cast<bool>(file_);
    }
    if (delivered) {
      ++stats_.file_records;
    } else {
      ++stats_.failures;
      stats_.last_error = "cannot write alert to forwarding target: " + options_.file_path;
    }
  }

  if (!options_.syslog_socket.empty()) {
    if (syslog_fd_ < 0) {
      ++stats_.failures;
      if (stats_.last_error.empty()) {
        stats_.last_error = "local syslog socket is unavailable: " + options_.syslog_socket;
      }
    } else {
      std::string framed = "<" + std::to_string(syslog_priority(alert.severity)) + ">" + payload;
      if (framed.size() > static_cast<std::size_t>(std::numeric_limits<ssize_t>::max())) {
        ++stats_.failures;
        stats_.last_error = "syslog record is too large";
      } else {
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
#endif
        const ssize_t sent = ::send(syslog_fd_, framed.data(), framed.size(), flags);
        if (sent == static_cast<ssize_t>(framed.size())) {
          ++stats_.syslog_records;
        } else {
          ++stats_.failures;
          stats_.last_error = std::string("cannot send local syslog record: ") +
                              std::strerror(errno);
        }
      }
    }
  }
}

bool AlertForwarder::flush(std::string* error) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (file_.is_open()) {
    file_.flush();
    if (!file_) {
      set_error(error, "cannot flush forwarding file: " + options_.file_path);
      return false;
    }
  }
  if (options_.file_path == "-") {
    std::cout.flush();
    if (!std::cout) {
      set_error(error, "cannot flush stdout forwarding target");
      return false;
    }
  }
  return true;
}

ForwarderStats AlertForwarder::stats() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return stats_;
}

std::shared_ptr<AlertForwarder> make_alert_forwarder(const ForwarderOptions& options,
                                                     std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  if (options.file_path.empty() && options.syslog_socket.empty()) {
    set_error(error, "forwarding requires a file path or local syslog socket");
    return {};
  }
  auto forwarder = std::make_shared<AlertForwarder>(options);
  const ForwarderStats stats = forwarder->stats();
  if (stats.failures != 0U) {
    set_error(error, stats.last_error.empty() ? "cannot initialize forwarding target"
                                              : stats.last_error);
    return {};
  }
  return forwarder;
}

}  // namespace integrations
}  // namespace newa
