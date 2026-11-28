#include "newa/capture/capture.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <pcap.h>
#include <pthread.h>

namespace newa {

namespace {

constexpr int kLinkTypeRadiotap = 127;
constexpr int kLinkTypePlainDot11 = 105;

struct InterfaceState {
  std::string name;
  pcap_t* handle = nullptr;
  std::unique_ptr<SpscRing<RawPacket>> ring;
  std::thread worker;
  std::atomic<bool> running{false};
  std::atomic<std::uint64_t> seen{0};
  std::atomic<std::uint64_t> parsed{0};
  std::atomic<std::uint64_t> malformed{0};
  std::atomic<std::uint64_t> ring_drops{0};
  std::uint32_t index = 0;
};

void set_thread_name(std::string_view name) {
#if defined(__linux__)
  if (name.size() > 15U) {
    name = name.substr(0, 15U);
  }
  std::array<char, 16> buffer{};
  std::memcpy(buffer.data(), name.data(), name.size());
  pthread_setname_np(pthread_self(), buffer.data());
#else
  (void)name;
#endif
}

}  // namespace

std::string monitor_mode_instructions(std::string_view interface) {
  return "Interface '" + std::string(interface) +
         "' is not capturing 802.11 frames in monitor mode with radiotap headers.\n"
         "  sudo ip link set " + std::string(interface) + " down\n"
         "  sudo iw dev " + std::string(interface) + " set type monitor\n"
         "  sudo ip link set " + std::string(interface) + " up\n"
         "  sudo iw dev " + std::string(interface) +
         " set channel 6  # or use --channels / --band\n"
         "Verify with: iw dev " + std::string(interface) + " info";
}

struct CaptureManager::Impl {
  explicit Impl(CaptureConfig value) : config(std::move(value)) {}

  CaptureConfig config;
  std::vector<std::unique_ptr<InterfaceState>> interfaces;
  std::atomic<bool> stopping{false};
  std::atomic<std::size_t> pop_cursor{0};

  void capture_loop(InterfaceState& state) {
    set_thread_name("newa-cap");
    while (!stopping.load(std::memory_order_acquire) &&
           state.running.load(std::memory_order_acquire)) {
      pcap_pkthdr* header = nullptr;
      const u_char* data = nullptr;
      const int result = pcap_next_ex(state.handle, &header, &data);
      if (result == 1) {
        state.seen.fetch_add(1U, std::memory_order_relaxed);
        if (header == nullptr || data == nullptr || header->caplen > kMaxPacketBytes) {
          state.malformed.fetch_add(1U, std::memory_order_relaxed);
          continue;
        }
        RawPacket packet;
        packet.size = static_cast<std::uint32_t>(header->caplen);
        std::memcpy(packet.data.data(), data, header->caplen);
        packet.interface_index = state.index;
        packet.timestamp_us = static_cast<std::uint64_t>(header->ts.tv_sec) * 1000000ULL +
                              static_cast<std::uint64_t>(header->ts.tv_usec);
        const int datalink = pcap_datalink(state.handle);
        packet.link_type = datalink >= 0 && datalink <= 65535
                               ? static_cast<std::uint16_t>(datalink)
                               : std::uint16_t{127U};
        const std::size_t length = std::min<std::size_t>(state.name.size(),
                                                          packet.interface_name.size());
        std::memcpy(packet.interface_name.data(), state.name.data(), length);
        packet.interface_name_length = static_cast<std::uint8_t>(length);
        if (!state.ring->try_push(std::move(packet))) {
          state.ring_drops.fetch_add(1U, std::memory_order_relaxed);
        }
      } else if (result == -1) {
        state.running.store(false, std::memory_order_release);
      } else if (result == -2) {
        break;  // live capture interrupted
      }
    }
  }
};

CaptureManager::CaptureManager(CaptureConfig config)
    : impl_(std::make_unique<Impl>(std::move(config))) {}

CaptureManager::~CaptureManager() {
  stop();
}

void CaptureManager::open() {
  const std::vector<std::string>& names = impl_->config.interfaces;
  if (names.empty()) {
    throw std::runtime_error("no capture interfaces configured");
  }
  for (std::size_t i = 0; i < names.size(); ++i) {
    char error_buffer[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = pcap_create(names[i].c_str(), error_buffer);
    if (handle == nullptr) {
      throw std::runtime_error("cannot open '" + names[i] + "': " + error_buffer + "\n" +
                               monitor_mode_instructions(names[i]));
    }
    if (pcap_set_snaplen(handle, impl_->config.snap_length) != 0 ||
        pcap_set_promisc(handle, 1) != 0 ||
        pcap_set_timeout(handle, impl_->config.read_timeout_ms) != 0 ||
        pcap_set_immediate_mode(handle, 1) != 0) {
      pcap_close(handle);
      throw std::runtime_error("cannot configure '" + names[i] + "': " +
                               monitor_mode_instructions(names[i]));
    }
    const int activation = pcap_activate(handle);
    if (activation != 0) {
      const std::string reason = pcap_geterr(handle);
      pcap_close(handle);
      throw std::runtime_error("cannot activate '" + names[i] + "': " + reason + "\n" +
                               monitor_mode_instructions(names[i]));
    }
    const int link_type = pcap_datalink(handle);
    if (link_type != kLinkTypeRadiotap && link_type != kLinkTypePlainDot11) {
      pcap_close(handle);
      throw std::runtime_error("unexpected link type " + std::to_string(link_type) +
                               " on '" + names[i] + "'\n" +
                               monitor_mode_instructions(names[i]));
    }

    auto state = std::make_unique<InterfaceState>();
    state->name = names[i];
    state->index = static_cast<std::uint32_t>(i);
    state->handle = handle;
    state->ring = std::make_unique<SpscRing<RawPacket>>(impl_->config.ring_capacity);
    impl_->interfaces.push_back(std::move(state));
  }
}

void CaptureManager::note_parsed(std::uint32_t interface_index) noexcept {
  if (interface_index < impl_->interfaces.size()) {
    impl_->interfaces[interface_index]->parsed.fetch_add(1U, std::memory_order_relaxed);
  }
}

void CaptureManager::note_malformed(std::uint32_t interface_index) noexcept {
  if (interface_index < impl_->interfaces.size()) {
    impl_->interfaces[interface_index]->malformed.fetch_add(1U, std::memory_order_relaxed);
  }
}

void CaptureManager::start() {
  for (auto& state : impl_->interfaces) {
    state->running.store(true, std::memory_order_release);
    state->worker = std::thread([this, pointer = state.get()]() {
      impl_->capture_loop(*pointer);
    });
  }
}

void CaptureManager::stop() noexcept {
  impl_->stopping.store(true, std::memory_order_release);
  for (auto& state : impl_->interfaces) {
    state->running.store(false, std::memory_order_release);
    if (state->worker.joinable()) {
      state->worker.join();
    }
  }
  for (auto& state : impl_->interfaces) {
    if (state->handle != nullptr) {
      pcap_close(state->handle);
      state->handle = nullptr;
    }
  }
}

bool CaptureManager::pop(RawPacket& packet) noexcept {
  if (impl_->interfaces.empty()) {
    return false;
  }
  const std::size_t count = impl_->interfaces.size();
  for (std::size_t attempt = 0; attempt < count; ++attempt) {
    const std::size_t index =
        impl_->pop_cursor.fetch_add(1U, std::memory_order_relaxed) % count;
    if (impl_->interfaces[index]->ring->try_pop(packet)) {
      return true;
    }
  }
  return false;
}

std::vector<InterfaceStats> CaptureManager::stats() const noexcept {
  std::vector<InterfaceStats> result;
  result.reserve(impl_->interfaces.size());
  for (const auto& state : impl_->interfaces) {
    InterfaceStats item;
    item.name = state->name;
    item.counters.seen = state->seen.load(std::memory_order_relaxed);
    item.counters.parsed = state->parsed.load(std::memory_order_relaxed);
    item.counters.malformed = state->malformed.load(std::memory_order_relaxed);
    item.ring_drops = state->ring_drops.load(std::memory_order_relaxed);
    result.push_back(std::move(item));
  }
  return result;
}

std::size_t CaptureManager::interface_count() const noexcept {
  return impl_->interfaces.size();
}

}  // namespace newa
