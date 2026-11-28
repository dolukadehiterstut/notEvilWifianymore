#include "newa/core/log.hpp"

#include <memory>
#include <vector>

#include <syslog.h>

#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/sinks/syslog_sink.h>

namespace newa {
namespace {

std::shared_ptr<spdlog::logger> g_logger;

spdlog::level::level_enum make_level(const LogConfig& config) noexcept {
  if (config.quiet) {
    return spdlog::level::warn;
  }
  if (config.verbose) {
    return spdlog::level::debug;
  }
  return spdlog::level::info;
}

}  // namespace

void Log::initialize(const LogConfig& config) {
  std::vector<spdlog::sink_ptr> sinks;
  auto console = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
  if (config.json_console) {
    console->set_pattern(
        "{\"ts\":\"%Y-%m-%dT%H:%M:%S.%eZ\",\"level\":\"%l\",\"logger\":\"%n\",\"msg\":\"%v\"}");
  } else {
    console->set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%^%l%$] [newa] %v");
  }
  console->set_level(make_level(config));
  sinks.push_back(console);

  if (config.syslog) {
    auto system = std::make_shared<spdlog::sinks::syslog_sink_mt>(
        "notevilwifianymore", LOG_PID, LOG_DAEMON, true);
    system->set_pattern("%v");
    system->set_level(spdlog::level::info);
    sinks.push_back(std::move(system));
  }

  if (!config.file.empty()) {
    auto file = std::make_shared<spdlog::sinks::basic_file_sink_mt>(config.file, true);
    file->set_pattern("[%Y-%m-%dT%H:%M:%S.%eZ] [%l] [newa] %v");
    file->set_level(spdlog::level::debug);
    sinks.push_back(std::move(file));
  }

  g_logger = std::make_shared<spdlog::logger>("notevilwifianymore", sinks.begin(), sinks.end());
  g_logger->set_level(make_level(config));
  g_logger->flush_on(spdlog::level::warn);
  spdlog::register_logger(g_logger);
  spdlog::set_default_logger(g_logger);
}

std::shared_ptr<spdlog::logger>& Log::get() noexcept {
  if (!g_logger) {
    static const auto fallback = spdlog::stdout_color_mt("notevilwifianymore");
    g_logger = fallback;
  }
  return g_logger;
}

}  // namespace newa
