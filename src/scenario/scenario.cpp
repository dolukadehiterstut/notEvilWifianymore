#include "newa/scenario/scenario.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "newa/baseline/baseline.hpp"
#include "newa/core/time.hpp"
#include "newa/core/types.hpp"
#include "newa/parse/frame.hpp"

namespace newa {
namespace scenario {
namespace {

using Bytes = std::vector<std::uint8_t>;
using json = nlohmann::json;

constexpr std::uint64_t kMaxStartUs = 0xFFFFFFFFULL * 1000000ULL - 1ULL;
constexpr std::uint16_t kRadiotapLinkType = 127U;

constexpr std::string_view kLegitBssid = "aa:bb:cc:dd:ee:ff";
constexpr std::string_view kLegitSsid = "Home";
constexpr std::string_view kClient = "66:77:88:99:aa:bb";
constexpr std::string_view kEvilBssid = "11:22:33:44:55:66";
constexpr std::string_view kDowngradeBssid = "22:33:44:55:66:77";
constexpr std::string_view kKarmaBssid = "33:44:55:66:77:88";
constexpr std::string_view kSequenceBssid = "44:55:66:77:88:99";
constexpr std::string_view kDeauthBssid = "77:66:55:44:33:22";
constexpr std::string_view kRogueBssid = "99:88:77:66:55:44";

struct Packet {
  std::uint64_t timestamp_us = 0U;
  Bytes bytes;
  bool baseline_source = false;
};

void append_u8(Bytes& out, std::uint8_t value) { out.push_back(value); }

void append_u16(Bytes& out, std::uint16_t value) {
  append_u8(out, static_cast<std::uint8_t>(value & 0xffU));
  append_u8(out, static_cast<std::uint8_t>((value >> 8U) & 0xffU));
}

void append_u32(Bytes& out, std::uint32_t value) {
  append_u16(out, static_cast<std::uint16_t>(value & 0xffffU));
  append_u16(out, static_cast<std::uint16_t>((value >> 16U) & 0xffffU));
}

void append_u64(Bytes& out, std::uint64_t value) {
  append_u32(out, static_cast<std::uint32_t>(value & 0xffffffffULL));
  append_u32(out, static_cast<std::uint32_t>((value >> 32U) & 0xffffffffULL));
}

void append_bytes(Bytes& out, const Bytes& other) {
  out.insert(out.end(), other.begin(), other.end());
}

MacAddress mac_or_zero(std::string_view text) noexcept {
  MacAddress mac{};
  (void)parse_mac(text, mac);
  return mac;
}

void append_mac(Bytes& out, std::string_view text) {
  const MacAddress mac = mac_or_zero(text);
  for (const std::uint8_t byte : mac.bytes) {
    append_u8(out, byte);
  }
}

Bytes make_ie(std::uint8_t id, const Bytes& payload) {
  Bytes out;
  append_u8(out, id);
  append_u8(out, static_cast<std::uint8_t>(payload.size()));
  append_bytes(out, payload);
  return out;
}

Bytes make_rsn(std::uint8_t akm) {
  Bytes out;
  append_u16(out, 1U);
  append_u8(out, 0x00U);
  append_u8(out, 0x0fU);
  append_u8(out, 0xacU);
  append_u8(out, 0x04U);
  append_u16(out, 1U);
  append_u8(out, 0x00U);
  append_u8(out, 0x0fU);
  append_u8(out, 0xacU);
  append_u8(out, 0x04U);
  append_u16(out, 1U);
  append_u8(out, 0x00U);
  append_u8(out, 0x0fU);
  append_u8(out, 0xacU);
  append_u8(out, akm);
  append_u16(out, 0U);
  return out;
}

Bytes make_radiotap(std::uint16_t frequency_mhz, std::int8_t rssi_dbm, std::uint64_t tsft) {
  constexpr std::uint32_t kPresent =
      (1U << 0U) | (1U << 1U) | (1U << 2U) | (1U << 3U) | (1U << 5U) | (1U << 11U) |
      (1U << 14U);

  Bytes fields;
  append_u64(fields, tsft);
  append_u8(fields, 0x00U);  // flags: no appended FCS
  append_u8(fields, 0x82U);  // 1 Mbps
  append_u16(fields, frequency_mhz);
  append_u16(fields, 0x00c0U);
  append_u8(fields, static_cast<std::uint8_t>(rssi_dbm));
  append_u8(fields, 0x00U);  // antenna
  append_u16(fields, 0U);    // RX flags

  Bytes out;
  append_u8(out, 0U);  // radiotap version
  append_u8(out, 0U);  // padding
  append_u16(out, static_cast<std::uint16_t>(8U + fields.size()));
  append_u32(out, kPresent);
  append_bytes(out, fields);
  return out;
}

std::uint8_t channel_for_frequency(std::uint16_t frequency_mhz) noexcept {
  if (frequency_mhz == 2412U) {
    return 1U;
  }
  if (frequency_mhz == 5180U) {
    return 36U;
  }
  return 149U;
}

Bytes management_ies(std::string_view ssid, std::uint16_t frequency_mhz,
                     bool with_wpa2, const Bytes& extra_ies) {
  Bytes out;
  const Bytes ssid_payload(ssid.begin(), ssid.end());
  append_bytes(out, make_ie(0U, ssid_payload));
  append_bytes(out, make_ie(1U, Bytes{0x82U, 0x84U, 0x8bU}));
  append_bytes(out, make_ie(3U, Bytes{channel_for_frequency(frequency_mhz)}));
  if (with_wpa2) {
    append_bytes(out, make_ie(48U, make_rsn(2U)));
  }
  append_bytes(out, extra_ies);
  return out;
}

Bytes make_beacon(std::string_view bssid, std::string_view ssid, std::uint16_t sequence,
                  std::uint16_t frequency_mhz, std::int8_t rssi_dbm, std::uint64_t tsft,
                  bool with_wpa2 = false, const Bytes& extra_ies = Bytes{}) {
  Bytes out = make_radiotap(frequency_mhz, rssi_dbm, tsft);
  append_u8(out, 0x80U);  // management / beacon
  append_u8(out, 0x00U);
  append_u16(out, 0U);
  append_mac(out, "ff:ff:ff:ff:ff:ff");
  append_mac(out, bssid);
  append_mac(out, bssid);
  append_u16(out, static_cast<std::uint16_t>((sequence & 0x0fffU) << 4U));
  append_u64(out, tsft);
  append_u16(out, 100U);    // beacon interval
  append_u16(out, 0x0411U);  // capabilities
  append_bytes(out, management_ies(ssid, frequency_mhz, with_wpa2, extra_ies));
  return out;
}

Bytes make_probe_response(std::string_view bssid, std::string_view ssid,
                          std::uint16_t sequence, std::uint16_t frequency_mhz,
                          std::int8_t rssi_dbm, std::uint64_t tsft) {
  Bytes out = make_radiotap(frequency_mhz, rssi_dbm, tsft);
  append_u8(out, 0x50U);  // management / probe response
  append_u8(out, 0x00U);
  append_u16(out, 0U);
  append_mac(out, "ff:ff:ff:ff:ff:ff");
  append_mac(out, bssid);
  append_mac(out, bssid);
  append_u16(out, static_cast<std::uint16_t>((sequence & 0x0fffU) << 4U));
  append_u64(out, tsft);
  append_u16(out, 100U);
  append_u16(out, 0x0411U);
  append_bytes(out, management_ies(ssid, frequency_mhz, false, Bytes{}));
  return out;
}

Bytes make_deauth(std::string_view source, std::string_view destination,
                  std::string_view bssid, std::uint16_t reason, std::uint16_t sequence,
                  std::uint16_t frequency_mhz, std::int8_t rssi_dbm,
                  std::uint64_t tsft) {
  Bytes out = make_radiotap(frequency_mhz, rssi_dbm, tsft);
  append_u8(out, 0xc0U);  // management / deauthentication
  append_u8(out, 0x00U);
  append_u16(out, 0U);
  append_mac(out, destination);
  append_mac(out, source);
  append_mac(out, bssid);
  append_u16(out, static_cast<std::uint16_t>((sequence & 0x0fffU) << 4U));
  append_u16(out, reason);
  return out;
}

void add_packet(std::vector<Packet>& packets, std::uint64_t start_us,
                std::uint64_t offset_us, Bytes bytes, bool baseline_source) {
  Packet packet;
  packet.timestamp_us = start_us + offset_us;
  packet.bytes = std::move(bytes);
  packet.baseline_source = baseline_source;
  packets.push_back(std::move(packet));
}

void add_benign_prefix(std::vector<Packet>& packets, std::uint64_t start_us) {
  for (std::uint16_t i = 0U; i < 2U; ++i) {
    const std::uint64_t offset = static_cast<std::uint64_t>(i) * 100000ULL;
    add_packet(packets, start_us, offset,
               make_beacon(kLegitBssid, kLegitSsid, static_cast<std::uint16_t>(100U + i),
                           2412U, std::int8_t{-60}, start_us + offset, true),
               true);
  }
}

void add_evil_twin(std::vector<Packet>& packets, std::uint64_t start_us,
                   std::uint64_t base_us) {
  const std::uint64_t tsft = start_us + base_us;
  add_packet(packets, start_us, base_us,
             make_beacon(kEvilBssid, kLegitSsid, 10U, 2412U, std::int8_t{-30}, tsft, true),
             false);
}

void add_security_downgrade(std::vector<Packet>& packets, std::uint64_t start_us,
                            std::uint64_t base_us) {
  const std::uint64_t tsft = start_us + base_us;
  add_packet(packets, start_us, base_us,
             make_beacon(kDowngradeBssid, kLegitSsid, 11U, 2412U, std::int8_t{-40}, tsft),
             false);
}

void add_unexpected_channel(std::vector<Packet>& packets, std::uint64_t start_us,
                            std::uint64_t base_us) {
  const std::uint64_t tsft = start_us + base_us;
  add_packet(packets, start_us, base_us,
             make_beacon(kLegitBssid, kLegitSsid, 102U, 5180U, std::int8_t{-65}, tsft, true),
             false);
}

void add_fingerprint_mismatch(std::vector<Packet>& packets, std::uint64_t start_us,
                              std::uint64_t base_us) {
  const std::uint64_t tsft = start_us + base_us;
  // Valid Microsoft WPS vendor IE: OUI, type 4, version, then WPS State=2.
  const Bytes wps = {0x00U, 0x50U, 0xf2U, 0x04U, 0x10U,
                     0x10U, 0x04U, 0x00U, 0x01U, 0x02U};
  add_packet(packets, start_us, base_us,
             make_beacon(kLegitBssid, kLegitSsid, 103U, 2412U, std::int8_t{-60}, tsft,
                         true, make_ie(221U, wps)),
             false);
}

void add_sequence_anomaly(std::vector<Packet>& packets, std::uint64_t start_us,
                          std::uint64_t base_us) {
  constexpr std::array<std::uint16_t, 5U> kSequences = {4000U, 3000U, 2000U, 1000U, 0U};
  for (std::size_t i = 0U; i < kSequences.size(); ++i) {
    const std::uint64_t offset = base_us + static_cast<std::uint64_t>(i) * 100000ULL;
    add_packet(packets, start_us, offset,
               make_beacon(kSequenceBssid, "Lab", kSequences[i], 2412U, std::int8_t{-55},
                           start_us + offset, true),
               false);
  }
}

void add_karma(std::vector<Packet>& packets, std::uint64_t start_us,
               std::uint64_t base_us) {
  for (std::uint16_t i = 0U; i < 6U; ++i) {
    const std::uint64_t offset = base_us + static_cast<std::uint64_t>(i) * 100000ULL;
    std::string ssid = "Karma-";
    ssid.push_back(static_cast<char>('1' + i));
    add_packet(packets, start_us, offset,
               make_probe_response(kKarmaBssid, ssid, static_cast<std::uint16_t>(i + 1U),
                                   2412U, std::int8_t{-50}, start_us + offset),
               false);
  }
}

std::string flood_bssid(std::uint16_t index) {
  std::ostringstream out;
  out << "02:00:00:00:01:" << std::hex << std::setw(2) << std::setfill('0')
      << static_cast<unsigned int>(index);
  return out.str();
}

void add_beacon_flood(std::vector<Packet>& packets, std::uint64_t start_us,
                      std::uint64_t base_us) {
  for (std::uint16_t i = 0U; i < 40U; ++i) {
    std::ostringstream ssid;
    ssid << "Flood-" << std::setw(2) << std::setfill('0') << static_cast<unsigned int>(i);
    add_packet(packets, start_us, base_us,
               make_beacon(flood_bssid(i), ssid.str(),
                           static_cast<std::uint16_t>(i + 1U), 2412U, std::int8_t{-70},
                           start_us + base_us + i),
               false);
  }
}

void add_deauth(std::vector<Packet>& packets, std::uint64_t start_us,
                std::uint64_t base_us) {
  add_packet(packets, start_us, base_us,
             make_deauth(kDeauthBssid, "ff:ff:ff:ff:ff:ff", kDeauthBssid, 1U, 600U, 2412U,
                         std::int8_t{-55}, start_us + base_us),
             false);

  for (std::uint16_t i = 0U; i < 8U; ++i) {
    const std::uint64_t offset = base_us + 200000ULL + static_cast<std::uint64_t>(i) * 100000ULL;
    add_packet(packets, start_us, offset,
               make_deauth(kLegitBssid, kClient, kLegitBssid, 7U,
                           static_cast<std::uint16_t>(500U + i), 2412U, std::int8_t{-60},
                           start_us + offset),
               false);
  }

  const std::uint64_t rogue_offset = base_us + 1000000ULL;
  add_packet(packets, start_us, rogue_offset,
             make_beacon(kRogueBssid, kLegitSsid, 20U, 2412U, std::int8_t{-50},
                         start_us + rogue_offset, true),
             false);
}

std::vector<Packet> build_packets(Kind kind, std::uint64_t start_us) {
  std::vector<Packet> packets;
  add_benign_prefix(packets, start_us);

  switch (kind) {
    case Kind::Benign:
      break;
    case Kind::EvilTwin:
      add_evil_twin(packets, start_us, 200000ULL);
      break;
    case Kind::SecurityDowngrade:
      add_security_downgrade(packets, start_us, 200000ULL);
      break;
    case Kind::UnexpectedChannel:
      add_unexpected_channel(packets, start_us, 200000ULL);
      break;
    case Kind::FingerprintMismatch:
      add_fingerprint_mismatch(packets, start_us, 200000ULL);
      break;
    case Kind::SequenceAnomaly:
      add_sequence_anomaly(packets, start_us, 200000ULL);
      break;
    case Kind::Karma:
      add_karma(packets, start_us, 200000ULL);
      break;
    case Kind::BeaconFlood:
      add_beacon_flood(packets, start_us, 200000ULL);
      break;
    case Kind::Deauth:
      add_deauth(packets, start_us, 200000ULL);
      break;
    case Kind::Mixed:
      add_evil_twin(packets, start_us, 200000ULL);
      add_security_downgrade(packets, start_us, 300000ULL);
      add_unexpected_channel(packets, start_us, 400000ULL);
      add_fingerprint_mismatch(packets, start_us, 500000ULL);
      add_karma(packets, start_us, 600000ULL);
      add_beacon_flood(packets, start_us, 1200000ULL);
      add_sequence_anomaly(packets, start_us, 1300000ULL);
      add_deauth(packets, start_us, 1800000ULL);
      break;
  }
  return packets;
}

bool build_baseline(const std::vector<Packet>& packets, std::uint64_t start_us,
                    Baseline& out, std::string* error) {
  BaselineLearner learner;
  for (const Packet& packet : packets) {
    if (!packet.baseline_source) {
      continue;
    }
    CaptureMeta meta;
    meta.timestamp_us = packet.timestamp_us;
    meta.interface_name = "scenario-generator";
    meta.link_type = kRadiotapLinkType;
    Frame frame;
    std::string parse_error;
    if (!parse_frame(ByteView(packet.bytes), meta, frame, &parse_error)) {
      if (error != nullptr) {
        *error = "generated baseline frame failed to parse: " + parse_error;
      }
      return false;
    }
    learner.observe(frame);
  }
  out = learner.finish();
  out.generated_at = iso8601(start_us / 1000ULL);
  return true;
}

Bytes build_pcap(const std::vector<Packet>& packets) {
  Bytes out;
  append_u32(out, 0xa1b2c3d4U);  // little-endian classic pcap
  append_u16(out, 2U);
  append_u16(out, 4U);
  append_u32(out, 0U);
  append_u32(out, 0U);
  append_u32(out, 65535U);
  append_u32(out, static_cast<std::uint32_t>(kRadiotapLinkType));

  for (const Packet& packet : packets) {
    const std::uint32_t seconds = static_cast<std::uint32_t>(packet.timestamp_us / 1000000ULL);
    const std::uint32_t micros =
        static_cast<std::uint32_t>(packet.timestamp_us % 1000000ULL);
    const std::uint32_t length = static_cast<std::uint32_t>(packet.bytes.size());
    append_u32(out, seconds);
    append_u32(out, micros);
    append_u32(out, length);
    append_u32(out, length);
    append_bytes(out, packet.bytes);
  }
  return out;
}

bool write_binary(const std::string& path, const Bytes& bytes, std::string* error) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  if (!output) {
    if (error != nullptr) {
      *error = "cannot open " + path + " for writing";
    }
    return false;
  }
  output.write(reinterpret_cast<const char*>(bytes.data()),
               static_cast<std::streamsize>(bytes.size()));
  output.close();
  if (!output) {
    if (error != nullptr) {
      *error = "failed while writing " + path;
    }
    return false;
  }
  return true;
}

bool write_text(const std::string& path, const std::string& text, std::string* error) {
  return write_binary(path, Bytes(text.begin(), text.end()), error);
}

std::vector<std::string> target_rules_for(Kind kind) {
  switch (kind) {
    case Kind::Benign:
      return {};
    case Kind::EvilTwin:
      return {"ET-001", "ET-007"};
    case Kind::SecurityDowngrade:
      return {"ET-002"};
    case Kind::UnexpectedChannel:
      return {"ET-003", "ET-004"};
    case Kind::FingerprintMismatch:
      return {"ET-004"};
    case Kind::SequenceAnomaly:
      return {"ET-005"};
    case Kind::Karma:
      return {"ET-006"};
    case Kind::BeaconFlood:
      return {"ET-008"};
    case Kind::Deauth:
      return {"DA-001", "DA-002", "DA-003", "DA-004", "DA-005"};
    case Kind::Mixed:
      return {"ET-001", "ET-002", "ET-003", "ET-004", "ET-005", "ET-006",
              "ET-007", "ET-008", "DA-001", "DA-002", "DA-003", "DA-004",
              "DA-005"};
  }
  return {};
}

}  // namespace

std::string_view to_string(Kind kind) noexcept {
  switch (kind) {
    case Kind::Benign:
      return "benign";
    case Kind::EvilTwin:
      return "evil-twin";
    case Kind::SecurityDowngrade:
      return "security-downgrade";
    case Kind::UnexpectedChannel:
      return "unexpected-channel";
    case Kind::FingerprintMismatch:
      return "fingerprint-mismatch";
    case Kind::SequenceAnomaly:
      return "sequence-anomaly";
    case Kind::Karma:
      return "karma";
    case Kind::BeaconFlood:
      return "beacon-flood";
    case Kind::Deauth:
      return "deauth";
    case Kind::Mixed:
      return "mixed";
  }
  return "unknown";
}

std::string_view description(Kind kind) noexcept {
  switch (kind) {
    case Kind::Benign:
      return "Only known, healthy AP traffic; intended to produce no alerts.";
    case Kind::EvilTwin:
      return "A stronger unknown AP claims the learned protected SSID.";
    case Kind::SecurityDowngrade:
      return "An unknown AP offers the learned SSID with weaker security.";
    case Kind::UnexpectedChannel:
      return "A learned BSSID appears on a frequency outside its baseline.";
    case Kind::FingerprintMismatch:
      return "A learned BSSID changes its information-element fingerprint.";
    case Kind::SequenceAnomaly:
      return "One BSSID emits interleaved, backward-stepping sequence numbers.";
    case Kind::Karma:
      return "One BSSID answers probes for many distinct SSIDs.";
    case Kind::BeaconFlood:
      return "Forty unique BSSIDs and SSIDs beacon at one instant.";
    case Kind::Deauth:
      return "Broadcast deauth, a targeted burst, then a rogue AP on the learned SSID.";
    case Kind::Mixed:
      return "Every attack scenario in one deterministic capture.";
  }
  return "Unknown scenario.";
}

bool parse_name(std::string_view name, Kind& kind, std::string* error) {
  for (std::uint8_t value = 0U; value <= static_cast<std::uint8_t>(Kind::Mixed); ++value) {
    const Kind candidate = static_cast<Kind>(value);
    if (name == to_string(candidate)) {
      kind = candidate;
      return true;
    }
  }
  if (error != nullptr) {
    *error = "unknown scenario '" + std::string(name) + "'; use --list for valid names";
  }
  return false;
}

std::vector<std::string> available_names() {
  std::vector<std::string> names;
  for (std::uint8_t value = 0U; value <= static_cast<std::uint8_t>(Kind::Mixed); ++value) {
    names.emplace_back(to_string(static_cast<Kind>(value)));
  }
  return names;
}

bool generate(const Options& options, const std::string& output_dir, Result& result,
              std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  if (options.start_us > kMaxStartUs) {
    if (error != nullptr) {
      *error = "--start-us is too large for a classic pcap timestamp";
    }
    return false;
  }

  const std::string name(to_string(options.kind));
  const std::vector<Packet> packets = build_packets(options.kind, options.start_us);

  Baseline baseline;
  if (!build_baseline(packets, options.start_us, baseline, error)) {
    return false;
  }

  std::error_code ec;
  const std::filesystem::path directory(output_dir);
  if (!std::filesystem::create_directories(directory, ec) && ec) {
    if (error != nullptr) {
      *error = "cannot create scenario output directory: " + output_dir;
    }
    return false;
  }

  const std::string pcap_path = (directory / (name + ".pcap")).string();
  const std::string baseline_path = (directory / (name + ".baseline.json")).string();
  const std::string manifest_path = (directory / (name + ".manifest.json")).string();

  if (!write_binary(pcap_path, build_pcap(packets), error)) {
    return false;
  }
  if (!baseline.save(baseline_path, error)) {
    return false;
  }

  const std::vector<std::string> target_rules = target_rules_for(options.kind);
  json manifest;
  manifest["manifest_schema"] = "1";
  manifest["generator"] = "notEvilWifianymore";
  manifest["scenario"] = name;
  manifest["description"] = std::string(description(options.kind));
  manifest["link_type"] = static_cast<int>(kRadiotapLinkType);
  manifest["start_timestamp_us"] = options.start_us;
  manifest["frame_count"] = static_cast<std::uint64_t>(packets.size());
  manifest["baseline_ap_count"] = static_cast<std::uint64_t>(baseline.access_points.size());
  manifest["target_rules"] = target_rules;
  manifest["files"]["pcap"] = name + ".pcap";
  manifest["files"]["baseline"] = name + ".baseline.json";
  manifest["files"]["manifest"] = name + ".manifest.json";
  if (!write_text(manifest_path, manifest.dump(2) + '\n', error)) {
    return false;
  }

  result = Result{};
  result.kind = options.kind;
  result.name = name;
  result.description = description(options.kind);
  result.pcap_path = pcap_path;
  result.baseline_path = baseline_path;
  result.manifest_path = manifest_path;
  result.target_rules = target_rules;
  result.frame_count = packets.size();
  result.baseline_ap_count = baseline.access_points.size();
  return true;
}

}  // namespace scenario
}  // namespace newa
