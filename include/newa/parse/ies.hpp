#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "newa/core/bytes.hpp"
#include "newa/core/types.hpp"

namespace newa {

namespace ie_id {
constexpr std::uint8_t kSsid = 0U;
constexpr std::uint8_t kSupportedRates = 1U;
constexpr std::uint8_t kDsParameter = 3U;
constexpr std::uint8_t kCountry = 7U;
constexpr std::uint8_t kBssLoad = 11U;
constexpr std::uint8_t kChannelSwitch = 37U;
constexpr std::uint8_t kHtCapabilities = 45U;
constexpr std::uint8_t kRsn = 48U;
constexpr std::uint8_t kExtendedRates = 50U;
constexpr std::uint8_t kMobilityDomain = 55U;
constexpr std::uint8_t kExtendedCapabilities = 60U;
constexpr std::uint8_t kHtOperation = 61U;
constexpr std::uint8_t kRmEnabledCapabilities = 70U;
constexpr std::uint8_t kExtendedChannelSwitch = 92U;
constexpr std::uint8_t kVhtCapabilities = 192U;
constexpr std::uint8_t kVhtOperation = 193U;
constexpr std::uint8_t kVendorSpecific = 221U;
constexpr std::uint8_t kHeExtension = 255U;
constexpr std::uint8_t kHeCapabilitiesExtension = 35U;
constexpr std::uint8_t kHeOperationExtension = 36U;
}  // namespace ie_id

namespace akm {
// AKM suites are 00:0f:ac:<type> on the wire, represented as a big-endian u32
// (OUI in the high 24 bits, suite type in the low byte).
constexpr std::uint32_t kPsk = 0x000fac02U;
constexpr std::uint32_t kEap = 0x000fac01U;
constexpr std::uint32_t kSae = 0x000fac08U;
constexpr std::uint32_t kOwe = 0x000fac18U;
}  // namespace akm

struct Ie {
  std::uint8_t id = 0;
  ByteView payload;
};

class IeIterator {
 public:
  explicit IeIterator(ByteView bytes) noexcept : remaining_(bytes) {}

  bool next(Ie& out) noexcept {
    if (count_ >= 512U || !remaining_.has(0U, 2U)) {
      return false;
    }
    const std::uint8_t id = remaining_.u8(0U);
    const std::size_t length = static_cast<std::size_t>(remaining_.u8(1U));
    if (!remaining_.has(2U, length)) {
      valid_ = false;
      return false;
    }
    out.id = id;
    out.payload = remaining_.subview(2U, length);
    remaining_ = remaining_.subview(2U + length, remaining_.size() - 2U - length);
    ++count_;
    return true;
  }

  bool valid() const noexcept { return valid_; }
  std::size_t count() const noexcept { return count_; }

 private:
  ByteView remaining_;
  std::size_t count_ = 0U;
  bool valid_ = true;
};

using Oui = std::array<std::uint8_t, 3>;

struct SecurityInfo {
  SecurityMode mode = SecurityMode::Open;
  bool rsn_present = false;
  bool wpa_present = false;
  bool wps_present = false;
  bool sae = false;
  bool owe = false;
  bool pmf_capable = false;
  bool pmf_required = false;
  bool transition_mode = false;
  std::uint16_t rsn_capabilities = 0;
  std::vector<std::uint32_t> akm_suites;
  std::vector<std::uint32_t> pairwise_suites;
};

struct FeatureSet {
  std::vector<std::uint8_t> ie_ids;
  std::vector<std::uint8_t> rates;
  std::array<std::uint8_t, 2> ht_capabilities{};
  std::array<std::uint8_t, 4> vht_capabilities{};
  std::array<std::uint8_t, 6> he_capabilities{};
  std::vector<Oui> vendor_ouis;
  std::uint16_t beacon_interval = 0;
  std::uint16_t capabilities = 0;
  std::uint8_t ds_channel = 0;
  std::string mobility_domain;
  bool rm_enabled = false;
  bool bss_load_present = false;
  bool channel_switch_present = false;
};

struct ApIes {
  std::string ssid;
  bool has_ssid = false;
  bool ssid_hidden = false;
  std::optional<std::uint8_t> ds_channel;
  std::uint8_t wps_version = 0;
  std::uint8_t wps_state = 0;
  bool wps_setup_locked = false;
  std::vector<std::uint16_t> wps_config_methods;
  std::uint8_t channel_switch_mode = 0;
  std::uint8_t channel_switch_count = 0;
  std::uint16_t channel_switch_target = 0;
  FeatureSet features;
  SecurityInfo security;
  std::uint64_t fingerprint = 0;
};

struct IeParseOptions {
  std::uint16_t beacon_interval = 0;
  std::uint16_t capabilities = 0;
};

bool parse_information_elements(ByteView body, const IeParseOptions& options,
                                ApIes& out, std::string* error = nullptr) noexcept;
std::uint64_t compute_fingerprint(const FeatureSet& features) noexcept;
std::vector<std::string> fingerprint_diff(const FeatureSet& learned,
                                          const FeatureSet& observed);
std::string oui_to_string(const Oui& oui);
std::string mode_from_pmf(std::uint16_t capabilities) noexcept;

}  // namespace newa
