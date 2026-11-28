#include "newa/detect/detector.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "newa/core/hash.hpp"
#include "newa/detect/da001.hpp"
#include "newa/detect/da002.hpp"
#include "newa/detect/da003.hpp"
#include "newa/detect/da004.hpp"
#include "newa/detect/da005.hpp"
#include "newa/detect/et001.hpp"
#include "newa/detect/et002.hpp"
#include "newa/detect/et003.hpp"
#include "newa/detect/et004.hpp"
#include "newa/detect/et005.hpp"
#include "newa/detect/et006.hpp"
#include "newa/detect/et007.hpp"
#include "newa/detect/et008.hpp"

namespace newa {

FrameEvent make_frame_event(const Frame& frame, std::string_view client_salt,
                            std::uint64_t now_ms, bool raw_macs) noexcept {
  FrameEvent event;
  event.frame = &frame;
  event.now_ms = now_ms;
  event.kind = frame.kind;
  const MacAddress bssid_mac = frame.kind == FrameKind::ProbeRequest
                                   ? frame.dot11.address3
                                   : frame.dot11.address2;
  event.bssid = to_string(bssid_mac);
  const auto address_label = [&](const MacAddress& mac) {
    if (raw_macs || mac == bssid_mac || is_group_addressed(mac)) {
      return to_string(mac);
    }
    return pseudonymize_mac(mac, client_salt);
  };
  event.src = address_label(frame.dot11.address2);
  event.dst = address_label(frame.dot11.address1);
  event.ssid = frame.ssid();
  event.client_id = pseudonymize_mac(frame.dot11.address2, client_salt);
  return event;
}

void DetectorContext::emit(const FrameEvent& event, Alert alert) {
  if (alert.timestamp_ms == 0U) {
    alert.timestamp_ms = now_ms_;
  }
  if (alert.bssid.empty()) {
    alert.bssid = event.bssid;
  }
  if (alert.ssid.empty()) {
    alert.ssid = event.ssid;
  }
  if (alert.src.empty()) {
    alert.src = event.src;
  }
  if (alert.dst.empty()) {
    alert.dst = event.dst;
  }
  if (event.frame != nullptr) {
    const ChannelInfo channel = event.frame->channel();
    if (alert.channel == 0U) {
      alert.channel = channel.number;
    }
    if (alert.band.empty()) {
      alert.band = std::string(to_string(channel.band));
    }
    if (alert.rssi_dbm > -127) {
      alert.rssi_dbm = event.frame->rssi_dbm;
    }
  }
  alerts_.emit(std::move(alert));
}

std::vector<DetectorPtr> make_default_detectors() {
  std::vector<DetectorPtr> detectors;
  detectors.reserve(13U);
  detectors.push_back(std::make_unique<Et001Detector>());
  detectors.push_back(std::make_unique<Et002Detector>());
  detectors.push_back(std::make_unique<Et003Detector>());
  detectors.push_back(std::make_unique<Et004Detector>());
  detectors.push_back(std::make_unique<Et005Detector>());
  detectors.push_back(std::make_unique<Et006Detector>());
  detectors.push_back(std::make_unique<Et007Detector>());
  detectors.push_back(std::make_unique<Et008Detector>());
  detectors.push_back(std::make_unique<Da001Detector>());
  detectors.push_back(std::make_unique<Da002Detector>());
  detectors.push_back(std::make_unique<Da003Detector>());
  detectors.push_back(std::make_unique<Da004Detector>());
  detectors.push_back(std::make_unique<Da005Detector>());
  return detectors;
}

}  // namespace newa
