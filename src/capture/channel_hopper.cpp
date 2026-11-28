#include "newa/capture/channel_hopper.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <linux/nl80211.h>
#include <net/if.h>
#include <netlink/attr.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <netlink/msg.h>
#include <netlink/netlink.h>

#include "newa/capture/capture.hpp"
#include "newa/core/log.hpp"

namespace newa {
namespace {

using SocketPtr = std::unique_ptr<nl_sock, decltype(&nl_socket_free)>;

struct InterfaceQuery {
  std::uint32_t wiphy = 0;
  std::uint16_t frequency = 0;
  std::uint32_t interface_type = 0;
};

int interface_callback(nl_msg* message, void* context) {
  auto* query = static_cast<InterfaceQuery*>(context);
  nlmsghdr* header = nlmsg_hdr(message);
  auto* payload = static_cast<genlmsghdr*>(nlmsg_data(header));
  nlattr* attributes[NL80211_ATTR_MAX + 1]{};
  const int parsed = nla_parse(attributes, NL80211_ATTR_MAX,
                               genlmsg_attrdata(payload, 0), genlmsg_attrlen(payload, 0),
                               nullptr);
  if (parsed != 0) {
    return NL_SKIP;
  }
  if (attributes[NL80211_ATTR_WIPHY] != nullptr) {
    query->wiphy = nla_get_u32(attributes[NL80211_ATTR_WIPHY]);
  }
  if (attributes[NL80211_ATTR_WIPHY_FREQ] != nullptr) {
    query->frequency =
        static_cast<std::uint16_t>(nla_get_u32(attributes[NL80211_ATTR_WIPHY_FREQ]));
  }
  if (attributes[NL80211_ATTR_IFTYPE] != nullptr) {
    query->interface_type = nla_get_u32(attributes[NL80211_ATTR_IFTYPE]);
  }
  return NL_SKIP;
}

bool query_interface(nl_sock* socket, int family, unsigned int ifindex,
                     InterfaceQuery& out, std::string* error) {
  nl_msg* raw = nlmsg_alloc();
  if (raw == nullptr) {
    if (error != nullptr) {
      *error = "cannot allocate nl80211 message";
    }
    return false;
  }
  std::unique_ptr<nl_msg, decltype(&nlmsg_free)> message(raw, &nlmsg_free);
  if (genlmsg_put(message.get(), 0, 0, family, 0, 0, NL80211_CMD_GET_INTERFACE, 0) ==
          nullptr ||
      nla_put_u32(message.get(), NL80211_ATTR_IFINDEX, ifindex) != 0) {
    if (error != nullptr) {
      *error = "cannot build nl80211 GET_INTERFACE request";
    }
    return false;
  }
  nl_socket_modify_cb(socket, NL_CB_VALID, NL_CB_CUSTOM, interface_callback, &out);
  if (nl_send_auto(socket, message.get()) < 0 || nl_recvmsgs_default(socket) < 0) {
    if (error != nullptr) {
      *error = "nl80211 GET_INTERFACE failed: " + std::string(nl_geterror(errno));
    }
    return false;
  }
  return true;
}

bool set_frequency(nl_sock* socket, int family, std::uint32_t wiphy,
                   unsigned int ifindex, std::uint16_t frequency, std::string* error) {
  auto build = [&](bool include_width) {
    nl_msg* raw = nlmsg_alloc();
    if (raw == nullptr) {
      return static_cast<nl_msg*>(nullptr);
    }
    nl_msg* message = raw;
    if (genlmsg_put(message, 0, 0, family, 0, 0, NL80211_CMD_SET_WIPHY, 0) == nullptr ||
        nla_put_u32(message, NL80211_ATTR_WIPHY, wiphy) != 0 ||
        nla_put_u32(message, NL80211_ATTR_IFINDEX, ifindex) != 0 ||
        nla_put_u32(message, NL80211_ATTR_WIPHY_FREQ, frequency) != 0) {
      nlmsg_free(message);
      return static_cast<nl_msg*>(nullptr);
    }
    if (include_width) {
      if (nla_put_u32(message, NL80211_ATTR_CHANNEL_WIDTH, NL80211_CHAN_WIDTH_20) != 0 ||
          nla_put_u32(message, NL80211_ATTR_CENTER_FREQ1, frequency) != 0) {
        nlmsg_free(message);
        return static_cast<nl_msg*>(nullptr);
      }
    }
    return message;
  };

  for (const bool include_width : {true, false}) {
    nl_msg* raw = build(include_width);
    if (raw == nullptr) {
      continue;
    }
    std::unique_ptr<nl_msg, decltype(&nlmsg_free)> message(raw, &nlmsg_free);
    if (nl_send_auto(socket, message.get()) >= 0 && nl_recvmsgs_default(socket) >= 0) {
      return true;
    }
  }
  if (error != nullptr) {
    *error = "nl80211 SET_WIPHY failed: " + std::string(nl_geterror(errno));
  }
  return false;
}

struct ManagedInterface {
  std::string name;
  unsigned int ifindex = 0;
  std::uint32_t wiphy = 0;
  std::uint16_t original_frequency = 0;
};

}  // namespace

struct ChannelHopper::Impl {
  explicit Impl(HopperConfig value) : config(std::move(value)) {}

  HopperConfig config;
  SocketPtr socket{nullptr, &nl_socket_free};
  int family = 0;
  std::vector<ManagedInterface> interfaces;
  std::thread worker;
  std::atomic<bool> stopping{false};
  std::atomic<bool> running{false};
  std::atomic<std::size_t> cursor{0};
  std::array<std::atomic<std::uint32_t>, 256> activity{};

  void hop_forever() {
    while (!stopping.load(std::memory_order_acquire) && !config.frequencies_mhz.empty() &&
           !interfaces.empty()) {
      const std::size_t index = cursor.fetch_add(1U, std::memory_order_relaxed) %
                                config.frequencies_mhz.size();
      const std::uint16_t frequency = config.frequencies_mhz[index];
      for (const ManagedInterface& interface : interfaces) {
        if (stopping.load(std::memory_order_acquire)) {
          break;
        }
        std::string error;
        if (!set_frequency(socket.get(), family, interface.wiphy, interface.ifindex,
                           frequency, &error)) {
          log_warn("channel hop: {}", error);
        }
      }
      std::uint32_t dwell = config.dwell_ms;
      if (config.adaptive) {
        const std::uint32_t frames = activity[frequency % activity.size()].exchange(
            0U, std::memory_order_relaxed);
        dwell = std::min(1200U, config.dwell_ms + frames / 4U);
      }
      if (config.lock_channel) {
        while (!stopping.load(std::memory_order_acquire)) {
          std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        break;
      }
      const auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::milliseconds(dwell);
      while (!stopping.load(std::memory_order_acquire) &&
             std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
    }
  }
};

ChannelHopper::ChannelHopper(HopperConfig config)
    : impl_(std::make_unique<Impl>(std::move(config))) {}

ChannelHopper::~ChannelHopper() {
  stop();
}

bool ChannelHopper::is_monitor_interface(const std::string& interface, std::string* error) {
  SocketPtr socket(nl_socket_alloc(), &nl_socket_free);
  if (!socket || genl_connect(socket.get()) != 0) {
    if (error != nullptr) {
      *error = "cannot open nl80211 socket (CAP_NET_ADMIN may be required)";
    }
    return false;
  }
  const int family = genl_ctrl_resolve(socket.get(), "nl80211");
  if (family < 0) {
    if (error != nullptr) {
      *error = "nl80211 generic netlink family unavailable";
    }
    return false;
  }
  const unsigned int ifindex = if_nametoindex(interface.c_str());
  if (ifindex == 0U) {
    if (error != nullptr) {
      *error = "no such interface: " + interface;
    }
    return false;
  }
  InterfaceQuery query;
  if (!query_interface(socket.get(), family, ifindex, query, error)) {
    return false;
  }
  if (query.interface_type != NL80211_IFTYPE_MONITOR) {
    if (error != nullptr) {
      *error = monitor_mode_instructions(interface);
    }
    return false;
  }
  return true;
}

void ChannelHopper::open() {
  impl_->socket = SocketPtr(nl_socket_alloc(), &nl_socket_free);
  if (!impl_->socket || genl_connect(impl_->socket.get()) != 0) {
    throw std::runtime_error("cannot open nl80211 socket (CAP_NET_ADMIN may be required)");
  }
  impl_->family = genl_ctrl_resolve(impl_->socket.get(), "nl80211");
  if (impl_->family < 0) {
    throw std::runtime_error("nl80211 generic netlink family unavailable");
  }

  for (const std::string& name : impl_->config.interfaces) {
    const unsigned int ifindex = if_nametoindex(name.c_str());
    if (ifindex == 0U) {
      throw std::runtime_error("no such interface: " + name);
    }
    InterfaceQuery query;
    std::string error;
    if (!query_interface(impl_->socket.get(), impl_->family, ifindex, query, &error)) {
      throw std::runtime_error(error);
    }
    if (query.interface_type != NL80211_IFTYPE_MONITOR) {
      log_warn("skipping channel control for '{}':\n{}", name,
               monitor_mode_instructions(name));
      continue;
    }
    ManagedInterface managed;
    managed.name = name;
    managed.ifindex = ifindex;
    managed.wiphy = query.wiphy;
    managed.original_frequency = query.frequency;
    impl_->interfaces.push_back(managed);
  }
}

void ChannelHopper::start() {
  if (impl_->interfaces.empty() || impl_->config.frequencies_mhz.empty()) {
    return;
  }
  impl_->running.store(true, std::memory_order_release);
  impl_->worker = std::thread([this]() { impl_->hop_forever(); });
}

void ChannelHopper::stop() noexcept {
  impl_->stopping.store(true, std::memory_order_release);
  if (impl_->worker.joinable()) {
    impl_->worker.join();
  }
  for (const ManagedInterface& interface : impl_->interfaces) {
    if (interface.original_frequency != 0U) {
      std::string error;
      if (!set_frequency(impl_->socket.get(), impl_->family, interface.wiphy,
                         interface.ifindex, interface.original_frequency, &error)) {
        log_warn("could not restore channel on '{}': {}", interface.name, error);
      }
    }
  }
  impl_->interfaces.clear();
}

void ChannelHopper::note_activity(std::uint16_t frequency_mhz, std::uint32_t frames) noexcept {
  std::size_t index = static_cast<std::size_t>(frequency_mhz) % impl_->activity.size();
  impl_->activity[index].fetch_add(frames, std::memory_order_relaxed);
}

}  // namespace newa
