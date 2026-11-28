#include "newa/alert/alert.hpp"

#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>

#include "newa/core/hash.hpp"

namespace newa {

std::string make_alert_id(std::string_view rule, std::string_view bssid,
                          std::string_view ssid, std::uint64_t timestamp_ms,
                          std::uint64_t nonce) noexcept {
  std::uint64_t hash = kFnvOffset;
  hash_append(hash, rule);
  hash_append(hash, bssid);
  hash_append(hash, ssid);
  hash_append(hash, static_cast<std::uint8_t>(timestamp_ms & 0xffU));
  hash_append(hash, static_cast<std::uint8_t>((timestamp_ms >> 8U) & 0xffU));
  hash_append(hash, static_cast<std::uint8_t>((timestamp_ms >> 16U) & 0xffU));
  hash_append(hash, static_cast<std::uint8_t>((timestamp_ms >> 24U) & 0xffU));
  hash_append(hash, static_cast<std::uint8_t>(nonce & 0xffU));
  hash_append(hash, static_cast<std::uint8_t>((nonce >> 8U) & 0xffU));
  std::ostringstream out;
  out << std::hex << std::setfill('0') << std::setw(16) << hash;
  return std::string(kAlertIdPrefix) + out.str();
}

nlohmann::json Alert::to_json() const {
  return nlohmann::json{{"schema_version", kAlertSchemaVersion},
                        {"id", id},
                        {"rule", rule},
                        {"severity", to_string(severity)},
                        {"confidence", confidence},
                        {"timestamp", timestamp_ms},
                        {"channel", channel},
                        {"band", band},
                        {"bssid", bssid},
                        {"ssid", ssid},
                        {"src", src},
                        {"dst", dst},
                        {"rssi_dbm", rssi_dbm},
                        {"trust_score", trust_score},
                        {"explanation", explanation},
                        {"evidence_ref", evidence_ref},
                        {"recommended_action", recommended_action}};
}

std::string Alert::to_json_line() const {
  return to_json().dump() + '\n';
}

}  // namespace newa
