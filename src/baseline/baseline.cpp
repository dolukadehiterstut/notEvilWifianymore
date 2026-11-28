#include "newa/baseline/baseline.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "newa/core/hash.hpp"
#include "newa/core/log.hpp"
#include "newa/core/time.hpp"
#include "newa/parse/frame.hpp"

namespace newa {
namespace {

using json = nlohmann::json;

int hex_digit(char character) noexcept {
  if (character >= '0' && character <= '9') {
    return character - '0';
  }
  if (character >= 'a' && character <= 'f') {
    return character - 'a' + 10;
  }
  if (character >= 'A' && character <= 'F') {
    return character - 'A' + 10;
  }
  return -1;
}

json feature_to_json(const FeatureSet& features) {
  json out;
  out["ie_ids"] = features.ie_ids;
  out["rates"] = features.rates;
  out["ht_capabilities"] = features.ht_capabilities;
  out["vht_capabilities"] = features.vht_capabilities;
  out["he_capabilities"] = features.he_capabilities;
  out["vendor_ouis"] = features.vendor_ouis;
  out["beacon_interval"] = features.beacon_interval;
  out["capabilities"] = features.capabilities;
  out["ds_channel"] = features.ds_channel;
  out["mobility_domain"] = features.mobility_domain;
  out["rm_enabled"] = features.rm_enabled;
  out["bss_load_present"] = features.bss_load_present;
  out["channel_switch_present"] = features.channel_switch_present;
  return out;
}

FeatureSet feature_from_json(const json& data) {
  FeatureSet features;
  if (!data.is_object()) {
    return features;
  }
  auto read_u8_vector = [&](const char* key) {
    std::vector<std::uint8_t> result;
    if (data.contains(key) && data.at(key).is_array()) {
      for (const auto& item : data.at(key)) {
        if (item.is_number_integer()) {
          const int value = item.get<int>();
          if (value >= 0 && value <= 255) {
            result.push_back(static_cast<std::uint8_t>(value));
          }
        }
      }
    }
    return result;
  };
  auto read_array = [&](const char* key, std::size_t count) {
    std::vector<std::uint8_t> values = read_u8_vector(key);
    std::vector<std::uint8_t> result(count, 0U);
    for (std::size_t i = 0; i < count && i < values.size(); ++i) {
      result[i] = values[i];
    }
    return result;
  };
  features.ie_ids = read_u8_vector("ie_ids");
  features.rates = read_u8_vector("rates");
  const auto ht = read_array("ht_capabilities", 2U);
  const auto vht = read_array("vht_capabilities", 4U);
  const auto he = read_array("he_capabilities", 6U);
  std::copy(ht.begin(), ht.end(), features.ht_capabilities.begin());
  std::copy(vht.begin(), vht.end(), features.vht_capabilities.begin());
  std::copy(he.begin(), he.end(), features.he_capabilities.begin());
  if (data.contains("vendor_ouis") && data.at("vendor_ouis").is_array()) {
    for (const auto& item : data.at("vendor_ouis")) {
      if (!item.is_string()) {
        continue;
      }
      const std::string text = item.get<std::string>();
      if (text.size() != 6U) {
        continue;
      }
      Oui oui{};
      bool valid = true;
      for (std::size_t i = 0; i < 3U; ++i) {
        const int high = hex_digit(text[i * 2U]);
        const int low = hex_digit(text[i * 2U + 1U]);
        if (high < 0 || low < 0) {
          valid = false;
          break;
        }
        oui[i] = static_cast<std::uint8_t>((high << 4) | low);
      }
      if (valid) {
        features.vendor_ouis.push_back(oui);
      }
    }
  }
  features.beacon_interval = static_cast<std::uint16_t>(data.value("beacon_interval", 0));
  features.capabilities = static_cast<std::uint16_t>(data.value("capabilities", 0));
  features.ds_channel = static_cast<std::uint8_t>(data.value("ds_channel", 0));
  features.mobility_domain = data.value("mobility_domain", "");
  features.rm_enabled = data.value("rm_enabled", false);
  features.bss_load_present = data.value("bss_load_present", false);
  features.channel_switch_present = data.value("channel_switch_present", false);
  return features;
}

json clock_to_json(const ClockProfile& clock) {
  return json{{"slope_us_per_second", clock.slope_us_per_second},
              {"intercept_us", clock.intercept_us},
              {"samples", clock.samples}};
}

ClockProfile clock_from_json(const json& data) {
  ClockProfile clock;
  if (!data.is_object()) {
    return clock;
  }
  clock.slope_us_per_second = data.value("slope_us_per_second", 0.0);
  clock.intercept_us = data.value("intercept_us", 0.0);
  clock.samples = data.value("samples", 0U);
  return clock;
}

double median(std::vector<double> values) noexcept {
  if (values.empty()) {
    return 0.0;
  }
  std::sort(values.begin(), values.end());
  const std::size_t middle = values.size() / 2U;
  if ((values.size() % 2U) == 1U) {
    return values[middle];
  }
  return (values[middle - 1U] + values[middle]) / 2.0;
}

bool contains_string(const std::vector<std::string>& list, std::string_view value) noexcept {
  return std::any_of(list.begin(), list.end(), [&](const std::string& item) {
    return std::string_view(item) == value;
  });
}

void add_frequency(std::vector<std::uint16_t>& list, std::uint16_t value) {
  if (value != 0U && std::find(list.begin(), list.end(), value) == list.end()) {
    list.push_back(value);
  }
}

void add_channel(std::vector<std::uint8_t>& list, std::uint8_t value) {
  if (value != 0U && std::find(list.begin(), list.end(), value) == list.end()) {
    list.push_back(value);
  }
}

}  // namespace

ClockProfile estimate_clock_profile(
    const std::vector<std::pair<std::uint64_t, std::uint64_t>>& samples) noexcept {
  ClockProfile profile;
  if (samples.size() < 3U) {
    return profile;
  }
  std::vector<std::pair<std::uint64_t, std::uint64_t>> ordered = samples;
  std::sort(ordered.begin(), ordered.end());
  ordered.erase(std::unique(ordered.begin(), ordered.end()), ordered.end());
  if (ordered.size() < 3U) {
    return profile;
  }

  std::vector<std::size_t> indices;
  const std::size_t maximum = 32U;
  const std::size_t step = std::max<std::size_t>(1U, ordered.size() / maximum);
  for (std::size_t i = 0; i < ordered.size(); i += step) {
    indices.push_back(i);
    if (indices.size() >= maximum) {
      break;
    }
  }
  if (indices.back() != ordered.size() - 1U) {
    indices.push_back(ordered.size() - 1U);
  }

  const std::uint64_t origin_x = ordered.front().first;
  const std::uint64_t origin_y = ordered.front().second;
  std::vector<double> slopes;
  for (std::size_t i = 0; i < indices.size(); ++i) {
    for (std::size_t j = i + 1U; j < indices.size(); ++j) {
      const auto& left = ordered[indices[i]];
      const auto& right = ordered[indices[j]];
      const double dx = static_cast<double>(right.first - left.first) / 1000000.0;
      if (dx <= 0.0) {
        continue;
      }
      const double dy = static_cast<double>(right.second) - static_cast<double>(left.second);
      if (dy < 0.0) {
        continue;  // TSF discontinuity: not usable for slope estimation
      }
      slopes.push_back(dy / dx);
    }
  }
  if (slopes.empty()) {
    profile.samples = static_cast<std::uint32_t>(ordered.size());
    return profile;
  }
  profile.slope_us_per_second = median(std::move(slopes));
  std::vector<double> intercepts;
  for (const auto& sample : ordered) {
    const double seconds = static_cast<double>(sample.first - origin_x) / 1000000.0;
    const double expected = profile.slope_us_per_second * seconds;
    intercepts.push_back(static_cast<double>(sample.second - origin_y) - expected);
  }
  profile.intercept_us = median(std::move(intercepts));
  profile.samples = static_cast<std::uint32_t>(ordered.size());
  return profile;
}

json Baseline::to_json() const {
  json aps = json::array();
  for (const ApBaseline& ap : access_points) {
    json item;
    item["bssid"] = to_string(ap.bssid);
    item["ssid"] = ap.ssid;
    item["frequencies_mhz"] = ap.frequencies_mhz;
    item["channels"] = ap.channels;
    item["security"] = ap.security;
    item["fingerprint"] = ap.fingerprint;
    item["features"] = feature_to_json(ap.features);
    item["rssi_min"] = ap.rssi_min;
    item["rssi_max"] = ap.rssi_max;
    item["beacons"] = ap.beacons;
    item["clock"] = clock_to_json(ap.clock);
    item["mobility_domain"] = ap.mobility_domain;
    item["vendor_ouis"] = ap.vendor_ouis;
    item["hidden"] = ap.hidden;
    item["pmf_capable"] = ap.pmf_capable;
    item["pmf_required"] = ap.pmf_required;
    aps.push_back(std::move(item));
  }
  return json{{"schema_version", schema_version},
              {"generated_at", generated_at},
              {"access_points", std::move(aps)}};
}

Baseline Baseline::from_json(const json& data) {
  Baseline baseline;
  if (!data.is_object()) {
    return baseline;
  }
  baseline.schema_version = data.value("schema_version", "1.0");
  baseline.generated_at = data.value("generated_at", "");
  if (!data.contains("access_points") || !data.at("access_points").is_array()) {
    return baseline;
  }
  for (const auto& item : data.at("access_points")) {
    if (!item.is_object()) {
      continue;
    }
    ApBaseline ap;
    if (!parse_mac(item.value("bssid", ""), ap.bssid)) {
      continue;
    }
    ap.ssid = item.value("ssid", "");
    if (item.contains("frequencies_mhz") && item.at("frequencies_mhz").is_array()) {
      for (const auto& frequency : item.at("frequencies_mhz")) {
        if (frequency.is_number_integer()) {
          ap.frequencies_mhz.push_back(
              static_cast<std::uint16_t>(frequency.get<std::uint32_t>() & 0xffffU));
        }
      }
    }
    if (item.contains("channels") && item.at("channels").is_array()) {
      for (const auto& channel : item.at("channels")) {
        if (channel.is_number_integer()) {
          ap.channels.push_back(
              static_cast<std::uint8_t>(channel.get<std::uint32_t>() & 0xffU));
        }
      }
    }
    ap.security = item.value("security", "unknown");
    ap.fingerprint = item.value("fingerprint", std::uint64_t{0});
    if (item.contains("features")) {
      ap.features = feature_from_json(item.at("features"));
    }
    ap.rssi_min = static_cast<std::int8_t>(item.value("rssi_min", -128));
    ap.rssi_max = static_cast<std::int8_t>(item.value("rssi_max", -128));
    ap.beacons = item.value("beacons", std::uint64_t{0});
    if (item.contains("clock")) {
      ap.clock = clock_from_json(item.at("clock"));
    }
    ap.mobility_domain = item.value("mobility_domain", "");
    if (item.contains("vendor_ouis") && item.at("vendor_ouis").is_array()) {
      for (const auto& oui : item.at("vendor_ouis")) {
        if (oui.is_string()) {
          ap.vendor_ouis.push_back(oui.get<std::string>());
        }
      }
    }
    ap.hidden = item.value("hidden", false);
    ap.pmf_capable = item.value("pmf_capable", false);
    ap.pmf_required = item.value("pmf_required", false);
    baseline.access_points.push_back(std::move(ap));
  }
  return baseline;
}

bool Baseline::save(const std::string& path, std::string* error) const {
  const std::string temporary = path + ".tmp";
  try {
    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    if (!output) {
      if (error != nullptr) {
        *error = "cannot open " + temporary + " for writing";
      }
      return false;
    }
    output << to_json().dump(2) << '\n';
    output.close();
    if (!output) {
      if (error != nullptr) {
        *error = "failed while writing " + temporary;
      }
      return false;
    }
    if (std::rename(temporary.c_str(), path.c_str()) != 0) {
      if (error != nullptr) {
        *error = "cannot rename " + temporary + " to " + path;
      }
      return false;
    }
  } catch (const std::exception& exception) {
    if (error != nullptr) {
      *error = exception.what();
    }
    return false;
  }
  return true;
}

bool Baseline::load(const std::string& path, Baseline& out, std::string* error) {
  try {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
      if (error != nullptr) {
        *error = "cannot open baseline: " + path;
      }
      return false;
    }
    json data;
    input >> data;
    out = from_json(data);
  } catch (const std::exception& exception) {
    if (error != nullptr) {
      *error = "invalid baseline JSON: " + std::string(exception.what());
    }
    return false;
  }
  return true;
}

BaselineView::BaselineView(const Baseline& baseline) : baseline_(baseline) {
  for (std::size_t i = 0; i < baseline.access_points.size(); ++i) {
    const ApBaseline& ap = baseline.access_points[i];
    by_bssid_[ap.bssid] = i;
    by_ssid_[ap.ssid].push_back(i);
  }
}

const ApBaseline* BaselineView::find_ap(const MacAddress& bssid) const noexcept {
  const auto found = by_bssid_.find(bssid);
  return found == by_bssid_.end() ? nullptr : &baseline_.access_points[found->second];
}

std::vector<const ApBaseline*> BaselineView::by_ssid(std::string_view ssid) const {
  std::vector<const ApBaseline*> result;
  const auto found = by_ssid_.find(ssid);
  if (found == by_ssid_.end()) {
    return result;
  }
  for (const std::size_t index : found->second) {
    result.push_back(&baseline_.access_points[index]);
  }
  return result;
}

std::vector<const ApBaseline*> BaselineView::by_frequency(std::uint16_t frequency_mhz) const {
  std::vector<const ApBaseline*> result;
  for (const ApBaseline& ap : baseline_.access_points) {
    if (std::find(ap.frequencies_mhz.begin(), ap.frequencies_mhz.end(), frequency_mhz) !=
        ap.frequencies_mhz.end()) {
      result.push_back(&ap);
    }
  }
  return result;
}

bool BaselineView::knows_ssid(std::string_view ssid) const noexcept {
  return by_ssid_.find(ssid) != by_ssid_.end();
}

BaselineLearner::BaselineLearner(std::vector<std::string> included_ssids)
    : included_ssids_(std::move(included_ssids)) {}

bool BaselineLearner::wanted(std::string_view ssid) const noexcept {
  if (included_ssids_.empty()) {
    return !ssid.empty();
  }
  return contains_string(included_ssids_, ssid);
}

void BaselineLearner::observe(const Frame& frame) {
  if ((frame.kind != FrameKind::Beacon && frame.kind != FrameKind::ProbeResponse) ||
      frame.ssid().empty() || !wanted(frame.ssid())) {
    return;
  }
  Observation& observation = observations_[frame.dot11.address2];
  ApBaseline& ap = observation.ap;
  ap.bssid = frame.dot11.address2;
  ap.ssid = frame.ssid();
  ap.security = std::string(to_string(frame.ies.security.mode));
  ap.fingerprint = frame.ies.fingerprint;
  ap.features = frame.ies.features;
  ap.hidden = frame.ies.ssid_hidden;
  ap.mobility_domain = frame.ies.features.mobility_domain;
  ap.pmf_capable = frame.ies.security.pmf_capable;
  ap.pmf_required = frame.ies.security.pmf_required;
  const ChannelInfo channel = frame.channel();
  add_frequency(ap.frequencies_mhz, channel.frequency_mhz);
  add_channel(ap.channels, channel.number);
  if (frame.rssi_dbm > -127) {
    ap.rssi_min = ap.beacons == 0U ? frame.rssi_dbm
                                   : static_cast<std::int8_t>(std::min<int>(
                                         static_cast<int>(ap.rssi_min),
                                         static_cast<int>(frame.rssi_dbm)));
    ap.rssi_max = ap.beacons == 0U ? frame.rssi_dbm
                                   : static_cast<std::int8_t>(std::max<int>(
                                         static_cast<int>(ap.rssi_max),
                                         static_cast<int>(frame.rssi_dbm)));
  }
  ++ap.beacons;
  for (const Oui& oui : frame.ies.features.vendor_ouis) {
    const std::string text = oui_to_string(oui);
    if (std::find(ap.vendor_ouis.begin(), ap.vendor_ouis.end(), text) ==
        ap.vendor_ouis.end()) {
      ap.vendor_ouis.push_back(text);
    }
  }
  if (frame.radio.has_tsft) {
    observation.tsf_samples.emplace_back(frame.meta.timestamp_us, frame.radio.tsft);
    if (observation.tsf_samples.size() > 512U) {
      observation.tsf_samples.erase(observation.tsf_samples.begin(),
                                    observation.tsf_samples.begin() + 256U);
    }
  } else {
    ++malformed_samples_;
  }
}

Baseline BaselineLearner::finish() const {
  Baseline baseline;
  baseline.generated_at = iso8601(now_ms());
  for (const auto& [bssid, observation] : observations_) {
    (void)bssid;
    ApBaseline ap = observation.ap;
    ap.clock = estimate_clock_profile(observation.tsf_samples);
    std::sort(ap.frequencies_mhz.begin(), ap.frequencies_mhz.end());
    std::sort(ap.channels.begin(), ap.channels.end());
    baseline.access_points.push_back(std::move(ap));
  }
  return baseline;
}

std::string BaselineLearner::summary() const {
  std::ostringstream out;
  out << "Learned " << observations_.size() << " access point(s)";
  if (malformed_samples_ > 0U) {
    out << " (" << malformed_samples_ << " beacon(s) without TSFT)";
  }
  out << ":\n";
  for (const auto& [bssid, observation] : observations_) {
    const ApBaseline& ap = observation.ap;
    out << "  " << to_string(bssid) << "  " << ap.ssid << '\n';
    out << "    channels: ";
    for (const std::uint16_t frequency : ap.frequencies_mhz) {
      out << frequency << " MHz ";
    }
    out << "  security: " << ap.security << "  RSSI: " << static_cast<int>(ap.rssi_min)
        << ".." << static_cast<int>(ap.rssi_max) << " dBm\n";
    out << "    beacons: " << ap.beacons << "  fingerprint: " << std::hex << ap.fingerprint
        << std::dec << "  TSF slope: " << std::fixed << std::setprecision(6)
        << ap.clock.slope_us_per_second << " us/s\n";
  }
  return out.str();
}

}  // namespace newa
