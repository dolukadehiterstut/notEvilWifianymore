#pragma once

#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include <spdlog/fmt/fmt.h>
#include <spdlog/spdlog.h>

namespace newa {

struct LogConfig {
  bool json_console = false;
  bool quiet = false;
  bool verbose = false;
  bool syslog = false;
  std::string file;
};

class Log {
 public:
  static void initialize(const LogConfig& config);
  static std::shared_ptr<spdlog::logger>& get() noexcept;

  Log() = delete;
};

namespace detail {

template <typename... Args>
inline std::string format_message(std::string_view pattern, Args&&... args) {
  return fmt::vformat(fmt::string_view(pattern.data(), pattern.size()),
                      fmt::make_format_args(args...));
}

}  // namespace detail

template <typename... Args>
inline void log_info(std::string_view pattern, Args&&... args) {
  Log::get()->info("{}", detail::format_message(pattern, std::forward<Args>(args)...));
}

template <typename... Args>
inline void log_warn(std::string_view pattern, Args&&... args) {
  Log::get()->warn("{}", detail::format_message(pattern, std::forward<Args>(args)...));
}

template <typename... Args>
inline void log_error(std::string_view pattern, Args&&... args) {
  Log::get()->error("{}", detail::format_message(pattern, std::forward<Args>(args)...));
}

template <typename... Args>
inline void log_debug(std::string_view pattern, Args&&... args) {
  Log::get()->debug("{}", detail::format_message(pattern, std::forward<Args>(args)...));
}

}  // namespace newa
