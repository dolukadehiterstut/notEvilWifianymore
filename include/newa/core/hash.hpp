#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "newa/core/bytes.hpp"
#include "newa/core/types.hpp"

namespace newa {

constexpr std::uint64_t kFnvOffset = 14695981039346656037ULL;
constexpr std::uint64_t kFnvPrime = 1099511628211ULL;

inline std::uint64_t fnv1a64(std::string_view data) noexcept {
  std::uint64_t hash = kFnvOffset;
  for (const char character : data) {
    hash ^= static_cast<std::uint64_t>(static_cast<unsigned char>(character));
    hash *= kFnvPrime;
  }
  return hash;
}

inline std::uint64_t fnv1a64(ByteView data) noexcept {
  std::uint64_t hash = kFnvOffset;
  for (const std::uint8_t byte : data) {
    hash ^= static_cast<std::uint64_t>(byte);
    hash *= kFnvPrime;
  }
  return hash;
}

inline void hash_append(std::uint64_t& hash, std::uint8_t byte) noexcept {
  hash ^= static_cast<std::uint64_t>(byte);
  hash *= kFnvPrime;
}

inline void hash_append(std::uint64_t& hash, std::uint16_t value) noexcept {
  hash_append(hash, static_cast<std::uint8_t>(value & 0xffU));
  hash_append(hash, static_cast<std::uint8_t>((value >> 8U) & 0xffU));
}

inline void hash_append(std::uint64_t& hash, std::string_view text) noexcept {
  for (const char character : text) {
    hash_append(hash, static_cast<std::uint8_t>(static_cast<unsigned char>(character)));
  }
  hash_append(hash, std::uint8_t{0xffU});  // length delimiter for feature lists
}

inline std::uint64_t hash_mac(const MacAddress& mac) noexcept {
  std::uint64_t hash = kFnvOffset;
  for (const std::uint8_t byte : mac.bytes) {
    hash_append(hash, byte);
  }
  return hash;
}

// Privacy-preserving client identifier. The salt is per-run unless configured
// otherwise; raw client MACs are never written to logs or alerts by default.
inline std::string pseudonymize_mac(const MacAddress& mac, std::string_view salt) noexcept {
  std::uint64_t hash = kFnvOffset;
  hash_append(hash, salt);
  for (const std::uint8_t byte : mac.bytes) {
    hash_append(hash, byte);
  }
  std::string result = "client-";
  static constexpr char kDigits[] = "0123456789abcdef";
  for (int shift = 60; shift >= 0; shift -= 4) {
    result.push_back(kDigits[(hash >> shift) & 0xfULL]);
  }
  return result;
}

}  // namespace newa
