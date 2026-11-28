#include "newa/parse/ies.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#include "newa/core/hash.hpp"

namespace newa {
namespace {

constexpr Oui kMicrosoftOui{0x00U, 0x50U, 0xf2U};

void set_error(std::string* error, const char* message) noexcept {
  if (error != nullptr) {
    *error = message;
  }
}

bool same_oui(const Oui& left, const Oui& right) noexcept {
  return left == right;
}

void add_oui(std::vector<Oui>& list, const Oui& oui) {
  if (std::find_if(list.begin(), list.end(), [&](const Oui& item) {
        return same_oui(item, oui);
      }) == list.end()) {
    list.push_back(oui);
  }
}

bool contains_id(const std::vector<std::uint8_t>& ids, std::uint8_t id) noexcept {
  return std::find(ids.begin(), ids.end(), id) != ids.end();
}

bool parse_suite_list(ByteView data, std::size_t offset, std::vector<std::uint32_t>& out) noexcept {
  if (!data.has(offset, 2U)) {
    return false;
  }
  const std::uint16_t count = data.u16le(offset);
  if (count > 64U || !data.has(offset + 2U, static_cast<std::size_t>(count) * 4U)) {
    return false;
  }
  for (std::uint16_t i = 0; i < count; ++i) {
    out.push_back(data.u32be(offset + 2U + static_cast<std::size_t>(i) * 4U));
  }
  return true;
}

bool parse_rsn(ByteView data, SecurityInfo& security) noexcept {
  if (!data.has(0U, 6U)) {
    return false;
  }
  if (data.u16le(0U) != 1U) {
    return false;
  }
  security.rsn_present = true;
  std::vector<std::uint32_t> ignored_group;
  ignored_group.push_back(data.u32be(2U));
  std::size_t cursor = 6U;
  if (!parse_suite_list(data, cursor, security.pairwise_suites)) {
    return false;
  }
  cursor += 2U + security.pairwise_suites.size() * 4U;
  if (!parse_suite_list(data, cursor, security.akm_suites)) {
    return false;
  }
  cursor += 2U + security.akm_suites.size() * 4U;
  if (data.has(cursor, 2U)) {
    security.rsn_capabilities = data.u16le(cursor);
    security.pmf_capable = (security.rsn_capabilities & 0x0004U) != 0U;
    security.pmf_required = (security.rsn_capabilities & 0x0008U) != 0U;
  }
  return true;
}

bool parse_wpa_vendor(ByteView data, SecurityInfo& security) noexcept {
  if (!data.has(0U, 10U)) {
    return false;
  }
  std::size_t cursor = 8U;  // OUI + type + version
  if (!parse_suite_list(data, cursor, security.pairwise_suites)) {
    return false;
  }
  cursor += 2U + security.pairwise_suites.size() * 4U;
  if (!parse_suite_list(data, cursor, security.akm_suites)) {
    return false;
  }
  security.wpa_present = true;
  return true;
}

bool parse_wps_attributes(ByteView data, ApIes& out) noexcept {
  // Byte 4 is the WPS version; attributes begin immediately after it.
  std::size_t cursor = 5U;
  if (data.has(4U, 1U)) {
    out.wps_version = data.u8(4U);
  }
  std::size_t consumed = 0U;
  while (data.has(cursor, 4U) && consumed < 64U) {
    const std::uint16_t id = data.u16be(cursor);
    const std::size_t length = static_cast<std::size_t>(data.u16be(cursor + 2U));
    if (!data.has(cursor + 4U, length)) {
      return false;
    }
    const ByteView value = data.subview(cursor + 4U, length);
    switch (id) {
      case 0x1004U:  // WPS State
        if (length >= 1U) {
          out.wps_state = value.u8(0U);
        }
        break;
      case 0x1009U:  // Config Methods
        if (length >= 2U) {
          out.wps_config_methods.push_back(value.u16be(0U));
        }
        break;
      case 0x1042U:  // AP Setup Locked
        if (length >= 1U) {
          out.wps_setup_locked = value.u8(0U) != 0U;
        }
        break;
      default:
        break;
    }
    cursor += 4U + length;
    ++consumed;
  }
  return true;
}

std::string hex_bytes(ByteView bytes, std::size_t count) noexcept {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (std::size_t i = 0; i < count; ++i) {
    out << std::setw(2) << static_cast<unsigned int>(bytes.u8(i));
  }
  return out.str();
}

std::string_view ie_name(std::uint8_t id) noexcept {
  switch (id) {
    case ie_id::kSsid: return "SSID";
    case ie_id::kSupportedRates: return "SupportedRates";
    case ie_id::kDsParameter: return "DSParam";
    case ie_id::kCountry: return "Country";
    case ie_id::kBssLoad: return "BSSLoad";
    case ie_id::kChannelSwitch: return "CSA";
    case ie_id::kHtCapabilities: return "HTCapabilities";
    case ie_id::kRsn: return "RSN";
    case ie_id::kExtendedRates: return "ExtendedRates";
    case ie_id::kMobilityDomain: return "MobilityDomain";
    case ie_id::kExtendedCapabilities: return "ExtendedCapabilities";
    case ie_id::kHtOperation: return "HTOperation";
    case ie_id::kRmEnabledCapabilities: return "RMEnabledCapabilities";
    case ie_id::kExtendedChannelSwitch: return "ExtendedCSA";
    case ie_id::kVhtCapabilities: return "VHTCapabilities";
    case ie_id::kVhtOperation: return "VHTOperation";
    case ie_id::kVendorSpecific: return "VendorSpecific";
    case ie_id::kHeExtension: return "HE";
    default: return "IE";
  }
}

void finalize_security(SecurityInfo& security) noexcept {
  const bool has_sae = std::find(security.akm_suites.begin(), security.akm_suites.end(),
                                 akm::kSae) != security.akm_suites.end();
  const bool has_owe = std::find(security.akm_suites.begin(), security.akm_suites.end(),
                                 akm::kOwe) != security.akm_suites.end();
  const bool has_psk = std::find(security.akm_suites.begin(), security.akm_suites.end(),
                                 akm::kPsk) != security.akm_suites.end();
  const bool has_eap = std::find(security.akm_suites.begin(), security.akm_suites.end(),
                                 akm::kEap) != security.akm_suites.end();
  security.sae = has_sae;
  security.owe = has_owe;
  security.transition_mode = has_sae && (has_psk || security.wpa_present);
  if (has_owe) {
    security.mode = SecurityMode::Owe;
  } else if (security.transition_mode) {
    security.mode = SecurityMode::Transition;
  } else if (has_sae) {
    security.mode = SecurityMode::Wpa3;
  } else if (security.rsn_present && (has_psk || has_eap)) {
    security.mode = SecurityMode::Wpa2;
  } else if (security.wpa_present) {
    security.mode = SecurityMode::Wpa;
  } else {
    security.mode = SecurityMode::Open;
  }
}

}  // namespace

bool parse_information_elements(ByteView body, const IeParseOptions& options,
                                ApIes& out, std::string* error) noexcept {
  out = ApIes{};
  out.features.beacon_interval = options.beacon_interval;
  out.features.capabilities = options.capabilities;
  IeIterator iterator(body);
  Ie element;
  bool saw_error = false;
  while (iterator.next(element)) {
    out.features.ie_ids.push_back(element.id);
    switch (element.id) {
      case ie_id::kSsid: {
        out.has_ssid = true;
        std::size_t length = element.payload.size();
        while (length > 0U && element.payload.u8(length - 1U) == 0U) {
          --length;
        }
        if (length == 0U) {
          out.ssid_hidden = true;
        } else if (element.payload.data() != nullptr) {
          out.ssid.assign(reinterpret_cast<const char*>(element.payload.data()), length);
        }
        break;
      }
      case ie_id::kSupportedRates:
      case ie_id::kExtendedRates:
        for (std::size_t i = 0; i < element.payload.size() && i < 16U; ++i) {
          out.features.rates.push_back(element.payload.u8(i));
        }
        break;
      case ie_id::kDsParameter:
        if (element.payload.size() >= 1U) {
          out.ds_channel = element.payload.u8(0U);
          out.features.ds_channel = element.payload.u8(0U);
        }
        break;
      case ie_id::kCountry:
        break;
      case ie_id::kBssLoad:
        out.features.bss_load_present = true;
        break;
      case ie_id::kChannelSwitch:
        if (element.payload.size() >= 3U) {
          out.features.channel_switch_present = true;
          out.channel_switch_mode = element.payload.u8(0U);
          out.channel_switch_target = element.payload.u8(1U);
          out.channel_switch_count = element.payload.u8(2U);
        }
        break;
      case ie_id::kExtendedChannelSwitch:
        if (element.payload.size() >= 4U) {
          out.features.channel_switch_present = true;
          out.channel_switch_mode = element.payload.u8(0U);
          out.channel_switch_target = element.payload.u8(3U);
          out.channel_switch_count = element.payload.u8(2U);
        }
        break;
      case ie_id::kHtCapabilities:
        for (std::size_t i = 0; i < 2U; ++i) {
          out.features.ht_capabilities[i] = element.payload.u8(i);
        }
        break;
      case ie_id::kVhtCapabilities:
        for (std::size_t i = 0; i < 4U; ++i) {
          out.features.vht_capabilities[i] = element.payload.u8(i);
        }
        break;
      case ie_id::kRsn:
        if (!parse_rsn(element.payload, out.security)) {
          saw_error = true;
        }
        break;
      case ie_id::kMobilityDomain:
        if (element.payload.size() >= 2U) {
          out.features.mobility_domain = hex_bytes(element.payload, 2U);
        }
        break;
      case ie_id::kExtendedCapabilities:
        break;
      case ie_id::kHtOperation:
      case ie_id::kVhtOperation:
        break;
      case ie_id::kRmEnabledCapabilities:
        if (!element.payload.empty()) {
          out.features.rm_enabled = true;
        }
        break;
      case ie_id::kVendorSpecific: {
        if (element.payload.size() < 4U) {
          saw_error = true;
          break;
        }
        const Oui oui{element.payload.u8(0U), element.payload.u8(1U),
                      element.payload.u8(2U)};
        add_oui(out.features.vendor_ouis, oui);
        if (same_oui(oui, kMicrosoftOui)) {
          const std::uint8_t type = element.payload.u8(3U);
          if (type == 1U) {
            if (!parse_wpa_vendor(element.payload, out.security)) {
              saw_error = true;
            }
          } else if (type == 4U) {
            out.security.wps_present = true;
            out.wps_version = element.payload.u8(4U);
            if (!parse_wps_attributes(element.payload, out)) {
              saw_error = true;
            }
          }
        }
        break;
      }
      case ie_id::kHeExtension:
        if (!element.payload.empty()) {
          const std::uint8_t extension = element.payload.u8(0U);
          if (extension == ie_id::kHeCapabilitiesExtension) {
            for (std::size_t i = 0; i < 6U; ++i) {
              out.features.he_capabilities[i] = element.payload.u8(1U + i);
            }
          }
        }
        break;
      default:
        break;
    }
  }
  if (!iterator.valid()) {
    saw_error = true;
  }
  finalize_security(out.security);
  out.fingerprint = compute_fingerprint(out.features);
  if (saw_error) {
    set_error(error, "malformed information element");
    return false;
  }
  return true;
}

std::uint64_t compute_fingerprint(const FeatureSet& features) noexcept {
  std::uint64_t hash = kFnvOffset;
  hash_append(hash, static_cast<std::uint8_t>(features.ie_ids.size()));
  for (const std::uint8_t id : features.ie_ids) {
    hash_append(hash, id);
  }
  hash_append(hash, static_cast<std::uint8_t>(features.rates.size()));
  for (const std::uint8_t rate : features.rates) {
    hash_append(hash, rate);
  }
  for (const std::uint8_t byte : features.ht_capabilities) {
    hash_append(hash, byte);
  }
  for (const std::uint8_t byte : features.vht_capabilities) {
    hash_append(hash, byte);
  }
  for (const std::uint8_t byte : features.he_capabilities) {
    hash_append(hash, byte);
  }
  hash_append(hash, static_cast<std::uint8_t>(features.vendor_ouis.size()));
  for (const Oui& oui : features.vendor_ouis) {
    for (const std::uint8_t byte : oui) {
      hash_append(hash, byte);
    }
  }
  hash_append(hash, features.beacon_interval);
  hash_append(hash, features.capabilities);
  hash_append(hash, features.ds_channel);
  hash_append(hash, features.mobility_domain);
  std::uint8_t flags = 0U;
  flags |= features.rm_enabled ? 0x01U : 0U;
  flags |= features.bss_load_present ? 0x02U : 0U;
  flags |= features.channel_switch_present ? 0x04U : 0U;
  hash_append(hash, flags);
  return hash;
}

std::vector<std::string> fingerprint_diff(const FeatureSet& learned,
                                          const FeatureSet& observed) {
  std::vector<std::string> differences;
  for (const std::uint8_t id : learned.ie_ids) {
    if (!contains_id(observed.ie_ids, id)) {
      differences.push_back("missing IE " + std::string(ie_name(id)) + " (" +
                            std::to_string(static_cast<unsigned int>(id)) + ")");
    }
  }
  for (const std::uint8_t id : observed.ie_ids) {
    if (!contains_id(learned.ie_ids, id)) {
      differences.push_back("new IE " + std::string(ie_name(id)) + " (" +
                            std::to_string(static_cast<unsigned int>(id)) + ")");
    }
  }
  if (learned.rates != observed.rates) {
    differences.push_back("supported rates changed");
  }
  if (learned.ht_capabilities != observed.ht_capabilities) {
    differences.push_back("HT capabilities changed");
  }
  if (learned.vht_capabilities != observed.vht_capabilities) {
    differences.push_back("VHT capabilities changed");
  }
  if (learned.he_capabilities != observed.he_capabilities) {
    differences.push_back("HE capabilities changed");
  }
  if (learned.vendor_ouis != observed.vendor_ouis) {
    differences.push_back("vendor OUIs changed");
  }
  if (learned.beacon_interval != observed.beacon_interval) {
    differences.push_back("beacon interval changed");
  }
  if (learned.capabilities != observed.capabilities) {
    differences.push_back("capability bits changed");
  }
  if (learned.ds_channel != observed.ds_channel) {
    differences.push_back("DS channel changed");
  }
  if (learned.mobility_domain != observed.mobility_domain) {
    differences.push_back("mobility domain changed");
  }
  if (learned.rm_enabled != observed.rm_enabled) {
    differences.push_back("RM capabilities changed");
  }
  if (learned.bss_load_present != observed.bss_load_present) {
    differences.push_back("BSS Load presence changed");
  }
  return differences;
}

std::string oui_to_string(const Oui& oui) {
  return hex_bytes(ByteView(oui.data(), oui.size()), 3U);
}

std::string mode_from_pmf(std::uint16_t capabilities) noexcept {
  if ((capabilities & 0x0008U) != 0U) {
    return "required";
  }
  if ((capabilities & 0x0004U) != 0U) {
    return "capable";
  }
  return "absent";
}

}  // namespace newa
