#include "newa/output/console.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

#include "newa/core/time.hpp"

namespace newa {

namespace {

bool stdout_is_terminal() noexcept {
  return ::isatty(STDOUT_FILENO) != 0;
}

std::string short_mac(const MacAddress& mac) {
  const std::string full = to_string(mac);
  return full.substr(9U);  // last three octets keep the compact table readable
}

std::string truncate(std::string_view text, std::size_t width) {
  if (text.size() <= width) {
    return std::string(text);
  }
  return std::string(text.substr(0U, width - 1U)) + "~";
}

}  // namespace

const char* severity_color(Severity severity) noexcept {
  switch (severity) {
    case Severity::Info: return "\033[36m";
    case Severity::Low: return "\033[32m";
    case Severity::Medium: return "\033[33m";
    case Severity::High: return "\033[91m";
    case Severity::Critical: return "\033[1;97;41m";
  }
  return "\033[0m";
}

const char* color_reset() noexcept { return "\033[0m"; }

ConsoleOutput::ConsoleOutput(bool enable_color, bool use_stderr)
    : color_(enable_color && !use_stderr && stdout_is_terminal()), use_stderr_(use_stderr) {}

std::ostream& ConsoleOutput::stream() const noexcept {
  return use_stderr_ ? std::cerr : std::cout;
}

void ConsoleOutput::on_alert(const Alert& alert) {
  std::lock_guard<std::mutex> guard(mutex_);
  ++alert_count_;
  const char* begin = color_ ? severity_color(alert.severity) : "";
  const char* end = color_ ? color_reset() : "";
  stream() << begin << '[' << to_string(alert.severity) << "] " << alert.rule << end
            << ' ' << iso8601(alert.timestamp_ms) << "  " << alert.explanation;
  if (!alert.bssid.empty()) {
    stream() << "  bssid=" << alert.bssid;
  }
  if (!alert.ssid.empty()) {
    stream() << "  ssid='" << truncate(alert.ssid, 32U) << "'";
  }
  stream() << "  conf=" << std::fixed << std::setprecision(2) << alert.confidence
            << '\n';
  if (color_) {
    stream() << color_reset();
  }
}

void ConsoleOutput::on_frame(const Frame& frame) {
  if (frame.kind != FrameKind::Beacon && frame.kind != FrameKind::ProbeResponse) {
    return;
  }
  const MacAddress bssid = frame.dot11.address2;
  if (is_multicast(bssid)) {
    return;
  }
  std::lock_guard<std::mutex> guard(mutex_);
  AccessPointRow& row = access_points_[bssid];
  if (row.frames == 0U || !frame.ssid().empty()) {
    row.ssid = truncate(frame.ssid(), 20U);
  }
  row.channel = frame.channel().number;
  row.rssi_dbm = frame.rssi_dbm;
  row.last_seen_ms = frame.meta.timestamp_us / 1000U;
  ++row.frames;
}

void ConsoleOutput::on_stats(const std::vector<InterfaceStats>& stats) {
  const std::lock_guard<std::mutex> guard(mutex_);
  stream() << "Captured: ";
  for (std::size_t i = 0; i < stats.size(); ++i) {
    if (i != 0U) {
      stream() << "  ";
    }
    stream() << stats[i].name << " seen=" << stats[i].counters.seen
              << " malformed=" << stats[i].counters.malformed
              << " drops=" << stats[i].ring_drops;
  }
  stream() << "  alerts=" << alert_count_ << '\n';
}

void ConsoleOutput::flush() {
  std::lock_guard<std::mutex> guard(mutex_);
  stream().flush();
}

void ConsoleOutput::render(std::uint64_t now_ms) {
  std::lock_guard<std::mutex> guard(mutex_);
  if (now_ms < last_render_ms_ + 900U) {
    return;
  }
  last_render_ms_ = now_ms;
  std::vector<std::pair<MacAddress, AccessPointRow>> rows(access_points_.begin(),
                                                          access_points_.end());
  std::sort(rows.begin(), rows.end(), [](const auto& left, const auto& right) {
    return left.second.frames > right.second.frames;
  });
  if (rows.size() > 15U) {
    rows.resize(15U);
  }
  stream() << "\n  BSSID       SSID                 CH  RSSI  FRAMES  LAST-SEEN\n";
  stream() << "  ----------------------------------------------------------------\n";
  for (const auto& [mac, row] : rows) {
    const std::uint64_t age = now_ms >= row.last_seen_ms ? now_ms - row.last_seen_ms : 0U;
    stream() << "  " << short_mac(mac) << "    " << std::left << std::setw(20)
              << row.ssid << "  " << std::right << std::setw(2)
              << static_cast<unsigned int>(row.channel) << "  " << std::setw(4)
              << static_cast<int>(row.rssi_dbm) << "  " << std::setw(6) << row.frames
              << "  " << std::setw(5) << age / 1000U << "s\n";
  }
  stream() << '\n';
}

}  // namespace newa
