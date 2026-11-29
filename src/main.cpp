#include <atomic>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <ostream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <pcap.h>
#include <sys/stat.h>

#include "newa/alert/alert_io.hpp"
#include "newa/app/cli.hpp"
#include "newa/app/pipeline.hpp"
#include "newa/baseline/baseline.hpp"
#include "newa/capture/capture.hpp"
#include "newa/capture/channel_hopper.hpp"
#include "newa/core/log.hpp"
#include "newa/core/privileges.hpp"
#include "newa/core/seccomp.hpp"
#include "newa/core/time.hpp"
#include "newa/dashboard/dashboard.hpp"
#include "newa/db/sqlite_history.hpp"
#include "newa/db/sqlite_sink.hpp"
#include "newa/integrations/integrations.hpp"
#include "newa/output/console.hpp"
#include "newa/output/jsonl.hpp"
#include "newa/parse/frame.hpp"
#include "newa/scenario/scenario.hpp"
#include "newa/validation/validation.hpp"

namespace {

std::atomic<bool> g_stop{false};
std::atomic<bool> g_reload{false};

void set_error(std::string* error, std::string message) {
  if (error != nullptr) {
    *error = std::move(message);
  }
}

void handle_signal(int) noexcept {
  g_stop.store(true, std::memory_order_relaxed);
}

void handle_reload(int) noexcept {
  g_reload.store(true, std::memory_order_relaxed);
}

void install_signal_handlers() noexcept {
  std::signal(SIGINT, handle_signal);
  std::signal(SIGTERM, handle_signal);
  std::signal(SIGHUP, handle_reload);
}

bool json_stdout(const newa::CliOptions& options) noexcept {
  return options.config.json_log_path == "-";
}

std::ostream& human_stream(const newa::CliOptions& options) noexcept {
  return json_stdout(options) ? std::cerr : std::cout;
}

void print_banner() {
  std::cerr
      << "\n"
      << "  _   _ _____ ____   ___  _   _ _____ _   _ _____ ____  _____ _   _\n"
      << " | \\ | | ____|  _ \\ / _ \\| \\ | | ____| \\ | |_   _|  _ \\| ____| \\ | |\n"
      << " |  \\| |  _| | |_) | | | |  \\| |  _| |  \\| | | | | |_) |  _| |  \\| |\n"
      << " | |\\  | |___|  _ <| |_| | |\\  | |___| |\\  | | | |  _ <| |___| |\\  |\n"
      << " |_| \\_|_____|_| \\_\\\\___/|_| \\_|_____|_| \\_| |_| |_| \\_\\_____|_| \\_|\n"
      << "\n"
      << "  notEvilWifianymore - passive 802.11 WIDS (v0.1.0)\n"
      << "  LISTEN ONLY: this process never transmits, injects or captures credentials.\n"
      << "  Monitor only networks you own or are explicitly authorised to observe.\n\n";
}

newa::CaptureConfig to_capture_config(const newa::Config& config) {
  newa::CaptureConfig result;
  result.interfaces = config.interfaces;
  return result;
}

newa::EvidenceConfig to_evidence_config(const newa::Config& config) {
  newa::EvidenceConfig result = config.evidence;
  if (!config.evidence_dir.empty()) {
    result.directory = config.evidence_dir;
  }
  return result;
}

newa::AlertSourceOptions to_source_options(const newa::CliOptions& options) {
  newa::AlertSourceOptions source;
  source.databases = options.source_databases;
  source.jsonl_paths = options.source_jsonl;
  source.max_alerts = options.source_limit;
  source.filter.rules = options.query_rules;
  source.filter.bssid = options.query_bssid;
  source.filter.ssid = options.query_ssid;
  source.filter.since_ms = options.query_since_ms;
  source.filter.until_ms = options.query_until_ms;
  if (!options.query_severity_text.empty()) {
    (void)newa::severity_from_string(options.query_severity_text, source.filter.severity);
    source.filter.has_severity = true;
  }
  return source;
}

std::shared_ptr<newa::integrations::AlertForwarder> make_live_forwarder(
    const newa::CliOptions& options, std::string* error) {
  if (options.live_forward_file.empty() && options.live_forward_socket.empty()) {
    return {};
  }
  newa::integrations::ExportFormat format = newa::integrations::ExportFormat::Jsonl;
  if (!newa::integrations::parse_format(options.live_forward_format, format, error)) {
    return {};
  }
  newa::integrations::ForwarderOptions forwarder_options;
  forwarder_options.format = format;
  forwarder_options.file_path = options.live_forward_file;
  forwarder_options.syslog_socket = options.live_forward_socket;
  return newa::integrations::make_alert_forwarder(forwarder_options, error);
}

void log_forwarder_stats(const newa::integrations::AlertForwarder& forwarder) {
  const newa::integrations::ForwarderStats stats = forwarder.stats();
  newa::log_info("forwarding: {} file record(s), {} syslog record(s), {} failure(s)",
                 stats.file_records, stats.syslog_records, stats.failures);
  if (!stats.last_error.empty()) {
    newa::log_warn("forwarding warning: {}", stats.last_error);
  }
}

std::vector<std::uint16_t> resolve_frequencies(const newa::Config& config) {
  if (!config.channels.empty()) {
    return config.channels;
  }
  if (config.band == newa::Band::Unknown) {
    std::vector<std::uint16_t> all = newa::channel_frequencies(newa::Band::Band2_4);
    const auto five = newa::channel_frequencies(newa::Band::Band5);
    const auto six = newa::channel_frequencies(newa::Band::Band6);
    all.insert(all.end(), five.begin(), five.end());
    all.insert(all.end(), six.begin(), six.end());
    return all;
  }
  return newa::channel_frequencies(config.band);
}

bool prepare_baseline_path(const std::string& path, const newa::PrivilegeTarget& target,
                           std::string* error) {
  std::error_code ec;
  const std::filesystem::path parent = std::filesystem::path(path).parent_path();
  if (!parent.empty() && !std::filesystem::create_directories(parent, ec) && ec) {
    if (error != nullptr) {
      *error = "cannot create baseline directory: " + parent.string();
    }
    return false;
  }
  std::ofstream probe(path, std::ios::app);
  if (!probe) {
    if (error != nullptr) {
      *error = "baseline path is not writable: " + path;
    }
    return false;
  }
  probe.close();
  if (target.enabled && ::chown(path.c_str(), static_cast<uid_t>(target.uid),
                                 static_cast<gid_t>(target.gid)) != 0) {
    if (error != nullptr) {
      *error = "cannot chown baseline file for privilege drop";
    }
    return false;
  }
  return true;
}

// Created before privilege drop so the service account can keep writing to it.
std::shared_ptr<newa::SqliteSink> prepare_sqlite_sink(const newa::Config& config,
                                                      const newa::PrivilegeTarget& target,
                                                      std::string* error) {
  auto sink = newa::make_sqlite_sink(config.database_path, config.history.max_rows, error);
  if (sink == nullptr) {
    return {};
  }
  if (target.enabled) {
    for (const char* suffix : {"", "-wal", "-shm"}) {
      const std::string path = config.database_path + suffix;
      std::error_code ec;
      if (!std::filesystem::exists(path, ec) || ec) {
        continue;
      }
      if (::chown(path.c_str(), static_cast<uid_t>(target.uid),
                  static_cast<gid_t>(target.gid)) != 0) {
        if (error != nullptr) {
          *error = "cannot chown history database for privilege drop: " + path;
        }
        return {};
      }
    }
  }
  return sink;
}

bool apply_reload(const newa::CliOptions& options, newa::Pipeline& pipeline,
                  newa::Config& current_config) {
  newa::Config refreshed;
  std::string error;
  std::string source;
  if (!newa::load_effective_config(options, refreshed, error, source)) {
    newa::log_error("configuration reload rejected: {}", error);
    return false;
  }
  const auto validation = newa::validate_for_mode(options.mode, refreshed);
  if (!validation.empty()) {
    newa::log_error("configuration reload rejected: {}", validation.front());
    return false;
  }
  pipeline.update_runtime(refreshed.detectors, refreshed.alerts, refreshed.rules,
                          refreshed.client_salt, refreshed.privacy.raw_macs,
                          to_evidence_config(refreshed));
  current_config = std::move(refreshed);
  newa::log_info("configuration reloaded from {}", source);
  return true;
}

bool activate_sandbox(const newa::CliOptions& options) {
  std::string error;
  if (!newa::install_sandbox(options.config.sandbox, &error)) {
    newa::log_error("sandbox activation failed: {}", error);
    return false;
  }
  if (options.config.sandbox.enabled) {
    newa::log_info("libseccomp sandbox enabled (deny by default, EPERM, TSYNC)");
  }
  return true;
}

int run_learn(const newa::CliOptions& options) {
  newa::Config config = options.config;
  const auto target = newa::privilege_target_from_environment();
  std::string error;
  if (!prepare_baseline_path(config.baseline_path, target, &error)) {
    newa::log_error("{}", error);
    return 1;
  }

  newa::CaptureManager capture(to_capture_config(config));
  capture.open();  // capture handles are opened while still privileged
  newa::ChannelHopper hopper({config.interfaces, resolve_frequencies(config),
                              config.dwell_ms, config.adaptive_dwell,
                              config.lock_channel});
  hopper.open();
  hopper.start();
  if (!newa::drop_privileges(target, &error)) {
    newa::log_error("{}", error);
    return 1;
  }
  capture.start();
  // All worker threads now exist; the TSYNC filter covers them too, and no
  // clone3() call is needed after the policy is active.
  if (!activate_sandbox(options)) {
    capture.stop();
    hopper.stop();
    return 1;
  }

  newa::BaselineLearner learner(config.learn_ssids);
  auto console = std::make_shared<newa::ConsoleOutput>(true, json_stdout(options));
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::minutes(options.learn_minutes);
  newa::RawPacket packet;
  while (!g_stop.load(std::memory_order_relaxed) &&
         std::chrono::steady_clock::now() < deadline) {
    if (!capture.pop(packet)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      continue;
    }
    newa::CaptureMeta meta;
    meta.interface_index = packet.interface_index;
    meta.interface_name = packet.interface();
    meta.timestamp_us = packet.timestamp_us;
    meta.link_type = packet.link_type;
    newa::Frame frame;
    if (!newa::parse_frame(newa::ByteView(packet.data.data(), packet.size), meta, frame,
                           &error)) {
      capture.note_malformed(packet.interface_index);
      continue;
    }
    capture.note_parsed(packet.interface_index);
    learner.observe(frame);
    console->on_frame(frame);
  }
  g_stop.store(false, std::memory_order_relaxed);
  capture.stop();
  hopper.stop();

  newa::Baseline baseline = learner.finish();
  if (!baseline.save(config.baseline_path, &error)) {
    newa::log_error("cannot save baseline: {}", error);
    return 1;
  }
  human_stream(options) << learner.summary() << "\nBaseline written to "
                        << config.baseline_path << '\n';
  return 0;
}

int run_monitor(const newa::CliOptions& options) {
  newa::Baseline baseline;
  std::string error;
  if (!newa::Baseline::load(options.config.baseline_path, baseline, &error)) {
    newa::log_warn("no usable baseline ({}); running with an empty baseline", error);
    baseline = newa::Baseline{};
    baseline.generated_at = newa::iso8601(newa::now_ms());
  }
  newa::Config current_config = options.config;
  newa::Pipeline pipeline(std::move(baseline), options.config.detectors,
                          options.config.alerts, options.config.client_salt,
                          to_evidence_config(options.config), options.config.rules);

  auto console = std::make_shared<newa::ConsoleOutput>(true, json_stdout(options));
  pipeline.add_output(console);
  if (!options.config.json_log_path.empty()) {
    pipeline.add_output(newa::make_jsonl_output(options.config.json_log_path));
  }
  if (options.config.history.enabled) {
    const auto target = newa::privilege_target_from_environment();
    auto sink = prepare_sqlite_sink(options.config, target, &error);
    if (sink == nullptr) {
      newa::log_error("{}", error);
      return 1;
    }
    pipeline.alerts().add_sink(std::move(sink));
    newa::log_info("alert history enabled at {}", options.config.database_path);
  }
  auto forwarder = make_live_forwarder(options, &error);
  if (forwarder == nullptr && !error.empty()) {
    newa::log_error("{}", error);
    return 1;
  }
  if (forwarder != nullptr) {
    pipeline.alerts().add_sink(forwarder);
  }

  newa::CaptureManager capture(to_capture_config(options.config));
  capture.open();
  newa::ChannelHopper hopper({options.config.interfaces, resolve_frequencies(options.config),
                              options.config.dwell_ms, options.config.adaptive_dwell,
                              options.config.lock_channel});
  hopper.open();
  hopper.start();
  if (!newa::drop_privileges(newa::privilege_target_from_environment(), &error)) {
    newa::log_error("{}", error);
    return 1;
  }
  capture.start();
  if (!activate_sandbox(options)) {
    capture.stop();
    hopper.stop();
    return 1;
  }

  auto last_report = std::chrono::steady_clock::now();
  auto last_tick = std::chrono::steady_clock::now();
  newa::RawPacket packet;
  while (!g_stop.load(std::memory_order_relaxed)) {
    if (g_reload.exchange(false, std::memory_order_relaxed)) {
      apply_reload(options, pipeline, current_config);
    }
    if (!capture.pop(packet)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } else {
      newa::CaptureMeta meta;
      meta.interface_index = packet.interface_index;
      meta.interface_name = packet.interface();
      meta.timestamp_us = packet.timestamp_us;
      meta.link_type = packet.link_type;
      newa::Frame frame;
      std::string parse_error;
      const newa::ByteView bytes(packet.data.data(), packet.size);
      if (!newa::parse_frame(bytes, meta, frame, &parse_error)) {
        capture.note_malformed(packet.interface_index);
        continue;
      }
      capture.note_parsed(packet.interface_index);
      pipeline.process(frame, meta.timestamp_us / 1000U, bytes);
    }
    const auto now = std::chrono::steady_clock::now();
    if (now >= last_tick + std::chrono::seconds(1)) {
      last_tick = now;
      pipeline.tick(newa::now_ms());
    }
    if (now >= last_report + std::chrono::seconds(5)) {
      last_report = now;
      pipeline.on_stats(capture.stats());
      console->render(newa::now_ms());
    }
  }
  capture.stop();
  hopper.stop();
  console->flush();
  if (forwarder != nullptr) {
    std::string flush_error;
    if (!forwarder->flush(&flush_error)) {
      newa::log_error("{}", flush_error);
    }
    log_forwarder_stats(*forwarder);
  }
  return 0;
}

int run_replay(const newa::CliOptions& options) {
  newa::Baseline baseline;
  std::string error;
  if (!newa::Baseline::load(options.config.baseline_path, baseline, &error)) {
    newa::log_warn("replay with empty baseline: {}", error);
    baseline = newa::Baseline{};
    baseline.generated_at = newa::iso8601(newa::now_ms());
  }
  newa::Config current_config = options.config;
  newa::Pipeline pipeline(std::move(baseline), options.config.detectors,
                          options.config.alerts, options.config.client_salt,
                          to_evidence_config(options.config), options.config.rules);
  auto console = std::make_shared<newa::ConsoleOutput>(true, json_stdout(options));
  pipeline.add_output(console);
  if (!options.config.json_log_path.empty()) {
    pipeline.add_output(newa::make_jsonl_output(options.config.json_log_path));
  }
  if (options.config.history.enabled) {
    auto sink = prepare_sqlite_sink(options.config, newa::PrivilegeTarget{}, &error);
    if (sink == nullptr) {
      newa::log_error("{}", error);
      return 1;
    }
    pipeline.alerts().add_sink(std::move(sink));
    newa::log_info("alert history enabled at {}", options.config.database_path);
  }
  auto forwarder = make_live_forwarder(options, &error);
  if (forwarder == nullptr && !error.empty()) {
    newa::log_error("{}", error);
    return 1;
  }
  if (forwarder != nullptr) {
    pipeline.alerts().add_sink(forwarder);
  }

  char error_buffer[PCAP_ERRBUF_SIZE]{};
  pcap_t* handle = pcap_open_offline(options.replay_path.c_str(), error_buffer);
  if (handle == nullptr) {
    newa::log_error("cannot open capture file '{}': {}", options.replay_path, error_buffer);
    return 1;
  }
  struct HandleGuard {
    pcap_t* handle;
    ~HandleGuard() { pcap_close(handle); }
  } guard{handle};
  (void)guard;

  const int link_type = pcap_datalink(handle);
  if (link_type != 127 && link_type != 105) {
    newa::log_error("unsupported capture link type {}", link_type);
    return 1;
  }
  if (!activate_sandbox(options)) {
    return 1;
  }

  std::uint64_t frames = 0;
  std::uint64_t malformed = 0;
  pcap_pkthdr* header = nullptr;
  const u_char* data = nullptr;
  while (pcap_next_ex(handle, &header, &data) == 1) {
    if (header == nullptr || data == nullptr || header->caplen > newa::kMaxPacketBytes) {
      ++malformed;
      continue;
    }
    newa::CaptureMeta meta;
    meta.timestamp_us = static_cast<std::uint64_t>(header->ts.tv_sec) * 1000000ULL +
                        static_cast<std::uint64_t>(header->ts.tv_usec);
    meta.interface_name = options.replay_path;
    meta.link_type = static_cast<std::uint16_t>(link_type);
    newa::Frame frame;
    std::string parse_error;
    const newa::ByteView bytes(data, header->caplen);
    if (!newa::parse_frame(bytes, meta, frame, &parse_error)) {
      ++malformed;
      continue;
    }
    ++frames;
    pipeline.process(frame, meta.timestamp_us / 1000U, bytes);
    pipeline.tick(meta.timestamp_us / 1000U);
  }
  console->flush();
  if (forwarder != nullptr) {
    std::string flush_error;
    if (!forwarder->flush(&flush_error)) {
      newa::log_error("{}", flush_error);
    }
    log_forwarder_stats(*forwarder);
  }
  const auto counters = pipeline.alerts().counters();
  human_stream(options) << "Replay complete: " << frames << " frames parsed, " << malformed
                        << " malformed, " << counters.emitted << " alerts emitted, "
                        << counters.deduplicated << " deduplicated\n";
  return 0;
}

int run_scenario(const newa::CliOptions& options) {
  std::string error;
  if (options.scenario_list) {
    for (const std::string& name : newa::scenario::available_names()) {
      newa::scenario::Kind kind = newa::scenario::Kind::Mixed;
      if (!newa::scenario::parse_name(name, kind, &error)) {
        newa::log_error("{}", error);
        return 1;
      }
      std::cout << name << "  " << newa::scenario::description(kind) << '\n';
    }
    return 0;
  }

  newa::scenario::Kind kind = newa::scenario::Kind::Mixed;
  if (!newa::scenario::parse_name(options.scenario_name, kind, &error)) {
    newa::log_error("{}", error);
    return 1;
  }
  newa::scenario::Options scenario_options;
  scenario_options.kind = kind;
  scenario_options.start_us = options.scenario_start_us;

  newa::scenario::Result result;
  if (!newa::scenario::generate(scenario_options, options.scenario_output_dir, result,
                                &error)) {
    newa::log_error("scenario generation failed: {}", error);
    return 1;
  }

  std::cout << "Generated scenario '" << result.name << "': " << result.description << '\n'
            << "  capture:  " << result.pcap_path << '\n'
            << "  baseline: " << result.baseline_path << '\n'
            << "  manifest: " << result.manifest_path << '\n'
            << "  frames:   " << result.frame_count << " (baseline APs: "
            << result.baseline_ap_count << ")\n";
  return 0;
}

int run_baseline_diff(const newa::CliOptions& options) {
  if (!activate_sandbox(options)) {
    return 1;
  }
  newa::Baseline left;
  newa::Baseline right;
  std::string error;
  if (!newa::Baseline::load(options.baseline_left, left, &error)) {
    newa::log_error("{}", error);
    return 1;
  }
  if (!newa::Baseline::load(options.baseline_right, right, &error)) {
    newa::log_error("{}", error);
    return 1;
  }
  const newa::BaselineView left_view(left);
  const newa::BaselineView right_view(right);
  std::size_t added = 0;
  std::size_t removed = 0;
  std::size_t changed = 0;
  std::ostream& out = human_stream(options);
  for (const auto& ap : right.access_points) {
    const auto* before = left_view.find_ap(ap.bssid);
    if (before == nullptr) {
      out << "ADDED    " << newa::to_string(ap.bssid) << "  " << ap.ssid << '\n';
      ++added;
      continue;
    }
    bool modified = before->fingerprint != ap.fingerprint ||
                    before->security != ap.security || before->ssid != ap.ssid ||
                    before->frequencies_mhz != ap.frequencies_mhz;
    if (modified) {
      out << "CHANGED  " << newa::to_string(ap.bssid) << "  " << before->ssid << " -> "
          << ap.ssid << "  " << before->security << " -> " << ap.security << '\n';
      ++changed;
    }
  }
  for (const auto& ap : left.access_points) {
    if (right_view.find_ap(ap.bssid) == nullptr) {
      out << "REMOVED  " << newa::to_string(ap.bssid) << "  " << ap.ssid << '\n';
      ++removed;
    }
  }
  out << "baseline-diff: " << added << " added, " << removed << " removed, " << changed
      << " changed\n";
  return 0;
}

int run_query(const newa::CliOptions& options) {
  if (!activate_sandbox(options)) {
    return 1;
  }
  std::string error;
  newa::SqliteHistory history(options.config.database_path, &error, false);
  if (!history.is_open()) {
    newa::log_error("cannot open alert history: {}", error);
    return 1;
  }

  newa::HistoryFilter filter;
  filter.rules = options.query_rules;
  if (!options.query_severity_text.empty()) {
    (void)newa::severity_from_string(options.query_severity_text, filter.severity);
    filter.has_severity = true;
  }
  filter.bssid = options.query_bssid;
  filter.ssid = options.query_ssid;
  filter.since_ms = options.query_since_ms;
  filter.until_ms = options.query_until_ms;
  filter.limit = options.query_limit;

  std::ofstream file;
  if (!options.query_output.empty() && options.query_output != "-") {
    std::error_code ec;
    const std::filesystem::path parent =
        std::filesystem::path(options.query_output).parent_path();
    if (!parent.empty() && !std::filesystem::create_directories(parent, ec) && ec) {
      newa::log_error("cannot create query output directory: {}", parent.string());
      return 1;
    }
    file.open(options.query_output, std::ios::binary | std::ios::trunc);
    if (!file) {
      newa::log_error("cannot open query output: {}", options.query_output);
      return 1;
    }
  }
  std::ostream* out = file.is_open() ? static_cast<std::ostream*>(&file) : &std::cout;

  if (options.query_count) {
    std::uint64_t count = 0U;
    if (!history.count(filter, count, &error)) {
      newa::log_error("{}", error);
      return 1;
    }
    *out << count << '\n';
  } else {
    std::vector<newa::Alert> alerts;
    if (!history.query(filter, alerts, &error)) {
      newa::log_error("{}", error);
      return 1;
    }
    if (options.query_json) {
      for (const auto& alert : alerts) {
        *out << alert.to_json_line();
      }
    } else {
      for (const auto& alert : alerts) {
        *out << newa::iso8601(alert.timestamp_ms) << "  " << newa::to_string(alert.severity)
             << "  " << alert.id << "  " << alert.rule << "  " << alert.bssid << "  "
             << alert.ssid << "  score=" << alert.trust_score << "  " << alert.explanation
             << '\n';
      }
    }
    newa::log_info("query returned {} alert(s)", alerts.size());
  }

  out->flush();
  if (file.is_open() && !file) {
    newa::log_error("cannot write query output: {}", options.query_output);
    return 1;
  }
  return 0;
}

int run_dashboard(const newa::CliOptions& options) {
  newa::dashboard::Options dashboard;
  dashboard.databases = options.source_databases;
  dashboard.jsonl_paths = options.source_jsonl;
  dashboard.output_path = options.dashboard_output;
  dashboard.title = options.dashboard_title;
  dashboard.max_alerts = options.source_limit;
  dashboard.refresh_seconds = options.dashboard_refresh_seconds;

  newa::dashboard::Result result;
  std::string error;
  if (!newa::dashboard::generate(dashboard, result, &error)) {
    newa::log_error("dashboard generation failed: {}", error);
    return 1;
  }
  std::cout << "Dashboard written to " << result.output_path << " (" << result.alerts
            << " alerts, " << result.access_points << " access points, "
            << result.timeline_buckets << " timeline buckets)\n";
  return 0;
}

bool write_export(const std::string& path, const std::vector<newa::Alert>& alerts,
                  newa::integrations::ExportFormat format, std::string* error) {
  auto emit = [&](std::ostream& out) {
    for (const newa::Alert& alert : alerts) {
      out << newa::integrations::format_alert(alert, format);
    }
    out.flush();
    return static_cast<bool>(out);
  };
  if (path == "-") {
    if (!emit(std::cout)) {
      set_error(error, "cannot write export to stdout");
      return false;
    }
    return true;
  }

  std::error_code ec;
  const std::filesystem::path parent = std::filesystem::path(path).parent_path();
  if (!parent.empty() && !std::filesystem::create_directories(parent, ec) && ec) {
    set_error(error, "cannot create export directory: " + parent.string());
    return false;
  }
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  if (!output) {
    set_error(error, "cannot open export output: " + path);
    return false;
  }
  if (!emit(output)) {
    set_error(error, "cannot write export output: " + path);
    return false;
  }
  if (::chmod(path.c_str(), static_cast<mode_t>(0600)) != 0) {
    set_error(error, "cannot restrict export output permissions: " + path);
    return false;
  }
  return true;
}

int run_export(const newa::CliOptions& options) {
  std::string error;
  const newa::AlertSourceOptions source = to_source_options(options);
  std::vector<newa::Alert> alerts;
  if (!newa::load_alerts(source, alerts, &error)) {
    newa::log_error("export failed: {}", error);
    return 1;
  }
  newa::integrations::ExportFormat format = newa::integrations::ExportFormat::Jsonl;
  if (!newa::integrations::parse_format(options.export_format, format, &error)) {
    newa::log_error("{}", error);
    return 1;
  }
  if (!write_export(options.export_output, alerts, format, &error)) {
    newa::log_error("{}", error);
    return 1;
  }
  std::cerr << "Exported " << alerts.size() << " alert(s) as "
            << newa::integrations::to_string(format) << " to " << options.export_output << '\n';
  return 0;
}

int run_forward(const newa::CliOptions& options) {
  std::string error;
  const newa::AlertSourceOptions source = to_source_options(options);
  std::vector<newa::Alert> alerts;
  if (!newa::load_alerts(source, alerts, &error)) {
    newa::log_error("forward failed: {}", error);
    return 1;
  }
  newa::integrations::ExportFormat format = newa::integrations::ExportFormat::Jsonl;
  if (!newa::integrations::parse_format(options.forward_format, format, &error)) {
    newa::log_error("{}", error);
    return 1;
  }
  newa::integrations::ForwarderOptions forwarder_options;
  forwarder_options.format = format;
  if (options.forward_target == "syslog") {
    forwarder_options.syslog_socket = options.forward_socket;
  } else {
    forwarder_options.file_path = options.export_output;
  }
  auto forwarder = newa::integrations::make_alert_forwarder(forwarder_options, &error);
  if (forwarder == nullptr) {
    newa::log_error("{}", error);
    return 1;
  }
  for (const newa::Alert& alert : alerts) {
    forwarder->on_alert(alert);
  }
  if (!forwarder->flush(&error)) {
    newa::log_error("{}", error);
    return 1;
  }
  const newa::integrations::ForwarderStats stats = forwarder->stats();
  std::cerr << "Forwarded " << alerts.size() << " alert(s): " << stats.file_records
            << " file, " << stats.syslog_records << " syslog, " << stats.failures
            << " failure(s)\n";
  if (!stats.last_error.empty()) {
    newa::log_warn("{}", stats.last_error);
  }
  return stats.failures == 0U ? 0 : 1;
}

int run_benchmark(const newa::CliOptions& options) {
  std::vector<newa::validation::CaptureInput> captures;
  captures.reserve(options.validation_captures.size());
  for (std::size_t i = 0U; i < options.validation_captures.size(); ++i) {
    newa::validation::CaptureInput capture;
    capture.path = options.validation_captures[i];
    capture.interface_name = i < options.validation_interfaces.size()
                                 ? options.validation_interfaces[i]
                                 : "adapter-" + std::to_string(i);
    captures.push_back(std::move(capture));
  }

  newa::validation::BenchmarkOptions benchmark;
  benchmark.captures = std::move(captures);
  benchmark.baseline_path = options.validation_baseline;
  benchmark.client_salt = options.validation_client_salt;
  benchmark.max_alerts = options.benchmark_max_alerts;

  newa::validation::BenchmarkResult result;
  std::string error;
  if (!newa::validation::run_false_positive_benchmark(benchmark, result, &error)) {
    std::cerr << "notevilwifianymore: benchmark failed: " << error << '\n';
    return 1;
  }
  std::cout << newa::validation::to_json(result);
  std::cerr << "False-positive benchmark: " << result.frames << " frames, " << result.alerts
            << " alerts (" << result.alerts_per_1000_frames << " per 1000 frames), "
            << (result.passed ? "PASS" : "FAIL") << '\n';
  return result.passed ? 0 : 1;
}

int run_regression(const newa::CliOptions& options) {
  newa::validation::ValidationSuite suite;
  std::string error;
  if (!newa::validation::load_suite(options.regression_suite, suite, &error)) {
    std::cerr << "notevilwifianymore: invalid validation suite: " << error << '\n';
    return 1;
  }
  newa::validation::SuiteResult result;
  if (!newa::validation::run_suite(suite, result, &error)) {
    std::cerr << "notevilwifianymore: regression failed: " << error << '\n';
    return 1;
  }
  std::cout << newa::validation::to_json(result);
  for (const newa::validation::CaseResult& item : result.cases) {
    for (const std::string& failure : item.failures) {
      std::cerr << "  " << item.name << ": " << failure << '\n';
    }
  }
  std::cerr << "Regression suite: " << result.passed_cases << " passed, "
            << result.failed_cases << " failed\n";
  return result.passed() ? 0 : 1;
}

}  // namespace

int main(int argc, char* argv[]) {
  newa::CliOptions options;
  std::string error;
  if (!newa::parse_cli(argc, argv, options, error)) {
    std::cerr << "notevilwifianymore: " << error << '\n';
    return 2;
  }
  if (options.version_requested) {
    std::cout << error << '\n';
    return 0;
  }
  if (options.help_requested) {
    return 0;
  }

  newa::LogConfig log_config;
  log_config.quiet = options.quiet;
  log_config.verbose = options.verbosity > 0;
  log_config.syslog = options.syslog;
  log_config.file = options.config.log_file;
  newa::Log::initialize(log_config);

  try {
    // Dashboard, export, forward, scenario, benchmark and regression are
    // file-only modes. They must not inherit config discovery, sandbox setup,
    // signal handlers, or the banner.
    if (options.mode == newa::CliOptions::Mode::Dashboard) {
      return run_dashboard(options);
    }
    if (options.mode == newa::CliOptions::Mode::Export) {
      return run_export(options);
    }
    if (options.mode == newa::CliOptions::Mode::Forward) {
      return run_forward(options);
    }
    if (options.mode == newa::CliOptions::Mode::Scenario) {
      return run_scenario(options);
    }
    if (options.mode == newa::CliOptions::Mode::Benchmark) {
      return run_benchmark(options);
    }
    if (options.mode == newa::CliOptions::Mode::Regression) {
      return run_regression(options);
    }

    if (!options.config_source.empty()) {
      newa::log_info("configuration source: {}", options.config_source);
    }
    install_signal_handlers();

    if (options.dry_run) {
      const auto validation = newa::validate_for_mode(options.mode, options.config);
      if (validation.empty()) {
        std::cerr << "Configuration OK (interfaces: " << options.config.interfaces.size()
                  << ", baseline: " << options.config.baseline_path
                  << ", dwell: " << options.config.dwell_ms
                  << " ms, history: " << (options.config.history.enabled ? "on" : "off")
                  << " (" << options.config.database_path
                  << ", max_rows=" << options.config.history.max_rows << ")"
                  << ", sandbox: " << (options.config.sandbox.enabled ? "on" : "off")
                  << ", source: " << options.config_source << ")\n";
        return 0;
      }
      for (const auto& item : validation) {
        std::cerr << "Configuration error: " << item << '\n';
      }
      return 2;
    }

    if (!newa::prepare_sandbox(options.config.sandbox, &error)) {
      newa::log_error("sandbox preparation failed: {}", error);
      return 1;
    }

    print_banner();
    switch (options.mode) {
      case newa::CliOptions::Mode::Learn:
        return run_learn(options);
      case newa::CliOptions::Mode::Monitor:
        return run_monitor(options);
      case newa::CliOptions::Mode::Replay:
        return run_replay(options);
      case newa::CliOptions::Mode::BaselineDiff:
        return run_baseline_diff(options);
      case newa::CliOptions::Mode::Query:
        return run_query(options);
      case newa::CliOptions::Mode::Dashboard:
        return run_dashboard(options);
      case newa::CliOptions::Mode::Export:
        return run_export(options);
      case newa::CliOptions::Mode::Forward:
        return run_forward(options);
      case newa::CliOptions::Mode::Scenario:
        return run_scenario(options);
      case newa::CliOptions::Mode::Benchmark:
        return run_benchmark(options);
      case newa::CliOptions::Mode::Regression:
        return run_regression(options);
    }
  } catch (const std::exception& exception) {
    newa::log_error("fatal: {}", exception.what());
    return 1;
  }
  return 2;
}
