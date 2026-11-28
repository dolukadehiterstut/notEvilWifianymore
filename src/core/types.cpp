#include "newa/core/types.hpp"

#include <array>
#include <cctype>
#include <cstddef>
#include <iomanip>
#include <initializer_list>
#include <sstream>
#include <string>
#include <string_view>

namespace newa {
namespace {

constexpr std::uint8_t hex_value(char character) noexcept {
  if (character >= '0' && character <= '9') {
    return static_cast<std::uint8_t>(character - '0');
  }
  if (character >= 'a' && character <= 'f') {
    return static_cast<std::uint8_t>(character - 'a' + 10);
  }
  if (character >= 'A' && character <= 'F') {
    return static_cast<std::uint8_t>(character - 'A' + 10);
  }
  return 0xffU;
}

bool valid_separator(char character) noexcept {
  return character == ':' || character == '-';
}

}  // namespace

bool parse_mac(std::string_view text, MacAddress& out) noexcept {
  if (text.size() != 17U) {
    return false;
  }
  MacAddress parsed{};
  for (std::size_t i = 0; i < 6U; ++i) {
    const std::size_t base = i * 3U;
    if (i != 0U && !valid_separator(text[base - 1])) {
      return false;
    }
    if (valid_separator(text[base]) || valid_separator(text[base + 1])) {
      return false;
    }
    const std::uint8_t high = hex_value(text[base]);
    const std::uint8_t low = hex_value(text[base + 1]);
    if (high == 0xffU || low == 0xffU) {
      return false;
    }
    parsed.bytes[i] = static_cast<std::uint8_t>((high << 4U) | low);
  }
  out = parsed;
  return true;
}

std::string to_string(const MacAddress& mac) {
  std::ostringstream out;
  out << std::hex << std::nouppercase << std::setfill('0');
  for (std::size_t i = 0; i < mac.bytes.size(); ++i) {
    if (i != 0U) {
      out << ':';
    }
    out << std::setw(2) << static_cast<unsigned int>(mac.bytes[i]);
  }
  return out.str();
}

bool is_broadcast(const MacAddress& mac) noexcept {
  for (const std::uint8_t byte : mac.bytes) {
    if (byte != 0xffU) {
      return false;
    }
  }
  return true;
}

bool is_multicast(const MacAddress& mac) noexcept {
  return (mac.bytes[0] & 0x01U) != 0U;
}

bool is_locally_administered(const MacAddress& mac) noexcept {
  return (mac.bytes[0] & 0x02U) != 0U;
}

bool is_group_addressed(const MacAddress& mac) noexcept {
  return is_multicast(mac);
}

std::string_view to_string(Severity severity) noexcept {
  switch (severity) {
    case Severity::Info:
      return "INFO";
    case Severity::Low:
      return "LOW";
    case Severity::Medium:
      return "MEDIUM";
    case Severity::High:
      return "HIGH";
    case Severity::Critical:
      return "CRITICAL";
  }
  return "INFO";
}

bool severity_from_string(std::string_view text, Severity& out) noexcept {
  std::string upper;
  upper.reserve(text.size());
  for (const char character : text) {
    upper.push_back(static_cast<char>(
        std::toupper(static_cast<unsigned char>(character))));
  }
  const std::string_view normalized(upper);
  if (normalized == "INFO") { out = Severity::Info; return true; }
  if (normalized == "LOW") { out = Severity::Low; return true; }
  if (normalized == "MEDIUM") { out = Severity::Medium; return true; }
  if (normalized == "HIGH") { out = Severity::High; return true; }
  if (normalized == "CRITICAL") { out = Severity::Critical; return true; }
  return false;
}

std::string_view to_string(Band band) noexcept {
  switch (band) {
    case Band::Band2_4:
      return "2.4";
    case Band::Band5:
      return "5";
    case Band::Band6:
      return "6";
    case Band::Unknown:
      break;
  }
  return "unknown";
}

std::string_view to_string(FrameKind kind) noexcept {
  switch (kind) {
    case FrameKind::Other: return "other";
    case FrameKind::Beacon: return "beacon";
    case FrameKind::ProbeRequest: return "probe-request";
    case FrameKind::ProbeResponse: return "probe-response";
    case FrameKind::AssociationRequest: return "assoc-request";
    case FrameKind::AssociationResponse: return "assoc-response";
    case FrameKind::ReassociationRequest: return "reassoc-request";
    case FrameKind::ReassociationResponse: return "reassoc-response";
    case FrameKind::Authentication: return "auth";
    case FrameKind::Deauthentication: return "deauth";
    case FrameKind::Disassociation: return "disassoc";
    case FrameKind::Action: return "action";
    case FrameKind::Data: return "data";
    case FrameKind::Control: return "control";
  }
  return "other";
}

std::string_view to_string(SecurityMode mode) noexcept {
  switch (mode) {
    case SecurityMode::Open: return "open";
    case SecurityMode::Wpa: return "WPA";
    case SecurityMode::Wpa2: return "WPA2";
    case SecurityMode::Wpa3: return "WPA3";
    case SecurityMode::Transition: return "WPA2/WPA3";
    case SecurityMode::Owe: return "OWE";
    case SecurityMode::Unknown: break;
  }
  return "unknown";
}

ChannelInfo channel_from_frequency(std::uint16_t frequency_mhz) noexcept {
  ChannelInfo info;
  info.frequency_mhz = frequency_mhz;
  if (frequency_mhz >= 2412U && frequency_mhz <= 2472U) {
    info.band = Band::Band2_4;
    info.number = static_cast<std::uint8_t>((frequency_mhz - 2407U) / 5U);
  } else if (frequency_mhz == 2484U) {
    info.band = Band::Band2_4;
    info.number = 14U;
  } else if (frequency_mhz >= 5000U && frequency_mhz <= 5895U) {
    info.band = Band::Band5;
    info.number = static_cast<std::uint8_t>((frequency_mhz - 5000U) / 5U);
  } else if (frequency_mhz >= 5955U && frequency_mhz <= 7115U) {
    info.band = Band::Band6;
    info.number = static_cast<std::uint8_t>((frequency_mhz - 5950U) / 5U);
  }
  return info;
}

std::uint16_t frequency_from_channel(std::uint8_t number, Band band) noexcept {
  switch (band) {
    case Band::Band2_4:
      if (number == 14U) {
        return 2484U;
      }
      if (number >= 1U && number <= 13U) {
        return static_cast<std::uint16_t>(2407U + 5U * number);
      }
      return 0U;
    case Band::Band5:
      if (number <= 196U) {
        return static_cast<std::uint16_t>(5000U + 5U * number);
      }
      return 0U;
    case Band::Band6:
      if (number >= 1U && number <= 233U) {
        return static_cast<std::uint16_t>(5950U + 5U * number);
      }
      return 0U;
    case Band::Unknown:
      return 0U;
  }
  return 0U;
}

bool band_from_string(std::string_view text, Band& out) noexcept {
  if (text == "2.4" || text == "2.4ghz" || text == "24") {
    out = Band::Band2_4;
    return true;
  }
  if (text == "5" || text == "5ghz") {
    out = Band::Band5;
    return true;
  }
  if (text == "6" || text == "6ghz") {
    out = Band::Band6;
    return true;
  }
  if (text == "all" || text.empty()) {
    out = Band::Unknown;
    return true;
  }
  return false;
}

std::vector<std::uint16_t> channel_frequencies(Band band) {
  std::vector<std::uint16_t> result;
  switch (band) {
    case Band::Band2_4:
      for (std::uint16_t frequency = 2412U; frequency <= 2472U; frequency += 5U) {
        result.push_back(frequency);
      }
      result.push_back(2484U);
      break;
    case Band::Band5:
      for (const std::uint16_t frequency :
           std::initializer_list<std::uint16_t>{5180U, 5200U, 5220U, 5240U, 5260U, 5280U, 5300U, 5320U, 5500U, 5520U,
            5540U, 5560U, 5580U, 5600U, 5620U, 5640U, 5660U, 5680U, 5700U, 5720U,
            5745U, 5765U, 5785U, 5805U, 5825U, 5845U, 5865U, 5885U}) {
        result.push_back(frequency);
      }
      break;
    case Band::Band6:
      for (std::uint16_t frequency = 5955U; frequency <= 7115U; frequency += 20U) {
        result.push_back(frequency);
      }
      break;
    case Band::Unknown:
      break;
  }
  return result;
}

}  // namespace newa
