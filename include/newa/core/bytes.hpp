#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace newa {

// Non-owning, bounds-checked view over a byte range. All accessors are total:
// out-of-range reads return the supplied fallback instead of reading memory.
class ByteView {
 public:
  using value_type = std::uint8_t;
  using const_iterator = const std::uint8_t*;

  constexpr ByteView() noexcept = default;
  constexpr ByteView(const std::uint8_t* data, std::size_t size) noexcept
      : data_(data), size_(size) {}
  ByteView(const std::vector<std::uint8_t>& bytes) noexcept
      : data_(bytes.data()), size_(bytes.size()) {}
  explicit ByteView(std::string_view text) noexcept
      : data_(reinterpret_cast<const std::uint8_t*>(text.data())), size_(text.size()) {}

  constexpr const std::uint8_t* data() const noexcept { return data_; }
  constexpr std::size_t size() const noexcept { return size_; }
  constexpr bool empty() const noexcept { return size_ == 0; }

  constexpr const_iterator begin() const noexcept { return data_; }
  constexpr const_iterator end() const noexcept {
    return data_ == nullptr ? nullptr : data_ + size_;
  }

  constexpr bool has(std::size_t offset, std::size_t length) const noexcept {
    return offset <= size_ && length <= size_ - offset;
  }

  std::uint8_t at(std::size_t offset) const {
    if (offset >= size_) {
      throw std::out_of_range("newa::ByteView::at");
    }
    return data_[offset];
  }

  std::uint8_t u8(std::size_t offset, std::uint8_t fallback = 0) const noexcept {
    return has(offset, 1) ? data_[offset] : fallback;
  }

  std::int8_t i8(std::size_t offset, std::int8_t fallback = 0) const noexcept {
    if (!has(offset, 1)) {
      return fallback;
    }
    return from_u8(data_[offset]);
  }

  std::uint16_t u16le(std::size_t offset, std::uint16_t fallback = 0) const noexcept {
    if (!has(offset, 2)) {
      return fallback;
    }
    const std::uint32_t value = static_cast<std::uint32_t>(data_[offset]) |
                                (static_cast<std::uint32_t>(data_[offset + 1]) << 8U);
    return static_cast<std::uint16_t>(value);
  }

  std::uint16_t u16be(std::size_t offset, std::uint16_t fallback = 0) const noexcept {
    if (!has(offset, 2)) {
      return fallback;
    }
    const std::uint32_t value = (static_cast<std::uint32_t>(data_[offset]) << 8U) |
                                static_cast<std::uint32_t>(data_[offset + 1]);
    return static_cast<std::uint16_t>(value);
  }

  std::uint32_t u32le(std::size_t offset, std::uint32_t fallback = 0) const noexcept {
    if (!has(offset, 4)) {
      return fallback;
    }
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      value |= static_cast<std::uint32_t>(data_[offset + i]) << (8U * i);
    }
    return value;
  }

  std::uint32_t u32be(std::size_t offset, std::uint32_t fallback = 0) const noexcept {
    if (!has(offset, 4)) {
      return fallback;
    }
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      value = (value << 8U) | static_cast<std::uint32_t>(data_[offset + i]);
    }
    return value;
  }

  std::uint64_t u64le(std::size_t offset, std::uint64_t fallback = 0) const noexcept {
    if (!has(offset, 8)) {
      return fallback;
    }
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      value |= static_cast<std::uint64_t>(data_[offset + i]) << (8U * i);
    }
    return value;
  }

  ByteView subview(std::size_t offset, std::size_t length) const noexcept {
    if (!has(offset, length) || data_ == nullptr) {
      return ByteView{};
    }
    return ByteView(data_ + offset, length);
  }

  std::string hex() const {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < size_; ++i) {
      out << std::setw(2) << static_cast<unsigned int>(data_[i]);
    }
    return out.str();
  }

 private:
  static std::int8_t from_u8(std::uint8_t value) noexcept {
    if (value <= 127U) {
      return static_cast<std::int8_t>(value);
    }
    return static_cast<std::int8_t>(static_cast<int>(value) - 256);
  }

  const std::uint8_t* data_ = nullptr;
  std::size_t size_ = 0;
};

// Small builder for synthetic frames and test vectors. No safety trade-offs:
// all appends are plain vector insertions with checked allocator behaviour.
class ByteBuilder {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }
  void i8(std::int8_t value) { bytes_.push_back(static_cast<std::uint8_t>(value)); }
  void u16le(std::uint16_t value) {
    u8(static_cast<std::uint8_t>(value & 0xffU));
    u8(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
  }
  void u16be(std::uint16_t value) {
    u8(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    u8(static_cast<std::uint8_t>(value & 0xffU));
  }
  void u32le(std::uint32_t value) {
    for (unsigned int shift = 0U; shift < 32U; shift += 8U) {
      u8(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
  }
  void u32be(std::uint32_t value) {
    for (unsigned int shift = 32U; shift > 0U; shift -= 8U) {
      u8(static_cast<std::uint8_t>((value >> (shift - 8U)) & 0xffU));
    }
  }
  void u64le(std::uint64_t value) {
    for (unsigned int shift = 0U; shift < 64U; shift += 8U) {
      u8(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
  }
  void bytes(ByteView view) {
    if (view.data() != nullptr) {
      bytes_.insert(bytes_.end(), view.begin(), view.end());
    }
  }
  void zeros(std::size_t count) { bytes_.insert(bytes_.end(), count, std::uint8_t{0}); }

  const std::vector<std::uint8_t>& data() const noexcept { return bytes_; }
  std::vector<std::uint8_t>& data() noexcept { return bytes_; }
  void clear() noexcept { bytes_.clear(); }

 private:
  std::vector<std::uint8_t> bytes_;
};

}  // namespace newa
