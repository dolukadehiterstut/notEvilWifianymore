#include <atomic>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <pcap.h>
#include <sys/stat.h>

#include "newa/app/cli.hpp"
#include "newa/app/pipeline.hpp"
#include "newa/baseline/baseline.hpp"
#include "newa/capture/capture.hpp"
#include "newa/capture/channel_hopper.hpp"
#include "newa/core/log.hpp"
#include "newa/core/privileges.hpp"
#include "newa/core/time.hpp"
#include "newa/output/console.hpp"
#include "newa/output/jsonl.hpp"
#include "newa/parse/frame.hpp"

namespace {

std::atomic<bool> g_stop{false};

void handle_signal(int) noexcept {
  g_stop.store(true, std::memory_order_relaxed);
}

void install_signal_handlers() noexcept {
  std::signal(SIGINT, handle_signal);
  std::signal(SIGTERM, handle_signal);
}

void print_banner() {
  std::cout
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

  newa::BaselineLearner learner(config.learn_ssids);
  auto console = std::make_shared<newa::ConsoleOutput>();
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
  std::cout << learner.summary() << "\nBaseline written to " << config.baseline_path << '\n';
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
  newa::Pipeline pipeline(std::move(baseline), options.config.detectors,
                          options.config.alerts, options.config.client_salt);

  auto console = std::make_shared<newa::ConsoleOutput>();
  pipeline.add_output(console);
  if (!options.config.json_log_path.empty()) {
    pipeline.add_output(newa::make_jsonl_output(options.config.json_log_path));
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

  auto last_report = std::chrono::steady_clock::now();
  auto last_tick = std::chrono::steady_clock::now();
  newa::RawPacket packet;
  while (!g_stop.load(std::memory_order_relaxed)) {
    if (!capture.pop(packet)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } else {
      newa::CaptureMeta meta;
      meta.interface_index = packet.interface_index;
      meta.interface_name = packet.interface();
      meta.timestamp_us = packet.timestamp_us;
      newa::Frame frame;
      std::string parse_error;
      if (!newa::parse_frame(newa::ByteView(packet.data.data(), packet.size), meta, frame,
                             &parse_error)) {
        capture.note_malformed(packet.interface_index);
        continue;
      }
      capture.note_parsed(packet.interface_index);
      pipeline.process(frame, meta.timestamp_us / 1000U);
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
  newa::Pipeline pipeline(std::move(baseline), options.config.detectors,
                          options.config.alerts, options.config.client_salt);
  auto console = std::make_shared<newa::ConsoleOutput>();
  pipeline.add_output(console);
  if (!options.config.json_log_path.empty()) {
    pipeline.add_output(newa::make_jsonl_output(options.config.json_log_path));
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
    newa::Frame frame;
    std::string parse_error;
    const newa::ByteView bytes(data, header->caplen);
    if (!newa::parse_frame(bytes, meta, frame, &parse_error)) {
      ++malformed;
      continue;
    }
    ++frames;
    pipeline.process(frame, meta.timestamp_us / 1000U);
    pipeline.tick(meta.timestamp_us / 1000U);
  }
  console->flush();
  const auto counters = pipeline.alerts().counters();
  std::cout << "Replay complete: " << frames << " frames parsed, " << malformed
            << " malformed, " << counters.emitted << " alerts emitted, "
            << counters.deduplicated << " deduplicated\n";
  return 0;
}

int run_baseline_diff(const newa::CliOptions& options) {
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
  for (const auto& ap : right.access_points) {
    const auto* before = left_view.find_ap(ap.bssid);
    if (before == nullptr) {
      std::cout << "ADDED    " << newa::to_string(ap.bssid) << "  " << ap.ssid << '\n';
      ++added;
      continue;
    }
    bool modified = before->fingerprint != ap.fingerprint ||
                    before->security != ap.security || before->ssid != ap.ssid ||
                    before->frequencies_mhz != ap.frequencies_mhz;
    if (modified) {
      std::cout << "CHANGED  " << newa::to_string(ap.bssid) << "  " << before->ssid
                << " -> " << ap.ssid << "  " << before->security << " -> "
                << ap.security << '\n';
      ++changed;
    }
  }
  for (const auto& ap : left.access_points) {
    if (right_view.find_ap(ap.bssid) == nullptr) {
      std::cout << "REMOVED  " << newa::to_string(ap.bssid) << "  " << ap.ssid << '\n';
      ++removed;
    }
  }
  std::cout << "baseline-diff: " << added << " added, " << removed << " removed, "
            << changed << " changed\n";
  return 0;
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

  newa::LogConfig log_config;
  log_config.quiet = options.quiet;
  log_config.verbose = options.verbosity > 0;
  log_config.syslog = options.syslog;
  log_config.file = options.config.log_file;
  newa::Log::initialize(log_config);
  install_signal_handlers();

  if (options.dry_run) {
    const auto validation = options.config.validate();
    if (validation.empty()) {
      std::cout << "Configuration OK (interfaces: " << options.config.interfaces.size()
                << ", baseline: " << options.config.baseline_path
                << ", dwell: " << options.config.dwell_ms << " ms)\n";
      return 0;
    }
    for (const auto& item : validation) {
      std::cerr << "Configuration error: " << item << '\n';
    }
    return 2;
  }

  print_banner();
  try {
    switch (options.mode) {
      case newa::CliOptions::Mode::Learn:
        return run_learn(options);
      case newa::CliOptions::Mode::Monitor:
        return run_monitor(options);
      case newa::CliOptions::Mode::Replay:
        return run_replay(options);
      case newa::CliOptions::Mode::BaselineDiff:
        return run_baseline_diff(options);
    }
  } catch (const std::exception& exception) {
    newa::log_error("fatal: {}", exception.what());
    return 1;
  }
  return 2;
}
