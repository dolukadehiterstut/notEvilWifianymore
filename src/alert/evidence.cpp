#include "newa/alert/evidence.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace newa {
namespace {

constexpr std::uint32_t kPcapSnapLength = 4096U;

void write_u16_le(std::ofstream& output, std::uint16_t value) {
  const std::uint8_t bytes[2U] = {
      static_cast<std::uint8_t>(value & 0xffU),
      static_cast<std::uint8_t>((value >> 8U) & 0xffU)};
  output.write(reinterpret_cast<const char*>(bytes), 2);
}

void write_u32_le(std::ofstream& output, std::uint32_t value) {
  const std::uint8_t bytes[4U] = {
      static_cast<std::uint8_t>(value & 0xffU),
      static_cast<std::uint8_t>((value >> 8U) & 0xffU),
      static_cast<std::uint8_t>((value >> 16U) & 0xffU),
      static_cast<std::uint8_t>((value >> 24U) & 0xffU)};
  output.write(reinterpret_cast<const char*>(bytes), 4);
}

void write_global_header(std::ofstream& output, std::uint16_t link_type) {
  write_u32_le(output, 0xa1b2c3d4U);  // little-endian pcap magic
  write_u16_le(output, 2U);
  write_u16_le(output, 4U);
  write_u32_le(output, 0U);
  write_u32_le(output, 0U);
  write_u32_le(output, kPcapSnapLength);
  write_u32_le(output, static_cast<std::uint32_t>(link_type));
}

void write_packet(std::ofstream& output, const EvidenceFrame& frame) {
  const auto seconds = static_cast<std::uint32_t>(frame.timestamp_us / 1000000ULL);
  const auto microseconds = static_cast<std::uint32_t>(frame.timestamp_us % 1000000ULL);
  const auto length = static_cast<std::uint32_t>(frame.bytes.size());
  write_u32_le(output, seconds);
  write_u32_le(output, microseconds);
  write_u32_le(output, length);
  write_u32_le(output, length);
  output.write(reinterpret_cast<const char*>(frame.bytes.data()),
               static_cast<std::streamsize>(frame.bytes.size()));
}

std::string sanitized_name(std::string_view alert_id, std::uint64_t sequence) {
  std::string result = "newa-";
  for (const char character : alert_id) {
    const auto byte = static_cast<unsigned char>(character);
    if ((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
        (byte >= '0' && byte <= '9') || byte == '-' || byte == '_') {
      result.push_back(character);
    }
  }
  if (result.size() <= 5U) {
    result += "evidence";
  }
  result += '-';
  result += std::to_string(sequence);
  result += ".pcap";
  return result;
}

}  // namespace

EvidenceRing::EvidenceRing(EvidenceConfig config) : config_(std::move(config)) {
  config_.max_bytes = std::max<std::size_t>(1U, config_.max_bytes);
}

void EvidenceRing::record(EvidenceFrame frame) {
  if (!config_.enabled || config_.frame_capacity == 0U || frame.bytes.empty()) {
    return;
  }
  std::lock_guard<std::mutex> guard(mutex_);
  last_interface_ = frame.interface_name;
  auto& ring = rings_[frame.interface_name];
  ring.push_back(std::move(frame));
  ++tracked_frames_;
  while (ring.size() > config_.frame_capacity) {
    ring.pop_front();
    --tracked_frames_;
  }
}

std::size_t EvidenceRing::tracked_frames() const noexcept {
  std::lock_guard<std::mutex> guard(mutex_);
  return tracked_frames_;
}

std::string EvidenceRing::write_for_alert(std::string_view alert_id,
                                          std::uint16_t link_type,
                                          std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  if (!config_.enabled || config_.directory.empty()) {
    return {};
  }
  std::lock_guard<std::mutex> guard(mutex_);
  auto selected = rings_.find(last_interface_);
  if (selected == rings_.end()) {
    selected = rings_.begin();
  }
  if (selected == rings_.end()) {
    return {};
  }
  std::vector<const EvidenceFrame*> frames;
  for (const EvidenceFrame& frame : selected->second) {
    if (frame.link_type == link_type) {
      frames.push_back(&frame);
    }
  }
  if (frames.empty()) {
    return {};
  }

  std::error_code ec;
  const std::filesystem::path directory(config_.directory);
  std::filesystem::create_directories(directory, ec);
  if (ec) {
    if (error != nullptr) {
      *error = "cannot create evidence directory: " + ec.message();
    }
    return {};
  }

  ++sequence_;
  const std::string name = sanitized_name(alert_id, sequence_);
  const std::filesystem::path final_path = directory / name;
  const std::filesystem::path temporary_path = final_path.string() + ".tmp";
  std::ofstream output(temporary_path, std::ios::binary | std::ios::trunc);
  if (!output) {
    if (error != nullptr) {
      *error = "cannot open evidence file: " + temporary_path.string();
    }
    return {};
  }
  write_global_header(output, link_type);
  for (const EvidenceFrame* frame : frames) {
    write_packet(output, *frame);
  }
  output.flush();
  if (!output) {
    output.close();
    std::filesystem::remove(temporary_path, ec);
    if (error != nullptr) {
      *error = "failed to write evidence file";
    }
    return {};
  }
  output.close();
  std::filesystem::rename(temporary_path, final_path, ec);
  if (ec) {
    std::filesystem::remove(temporary_path, ec);
    if (error != nullptr) {
      *error = "cannot commit evidence file: " + ec.message();
    }
    return {};
  }

  const auto size = static_cast<std::size_t>(std::filesystem::file_size(final_path, ec));
  written_.push_back({final_path.string(), ec ? 0U : size});
  const std::size_t maximum_alerts = std::max<std::size_t>(1U, config_.max_alerts);
  std::size_t total = 0U;
  for (const WrittenFile& written : written_) {
    total += written.bytes;
  }
  while (!written_.empty() &&
         (written_.size() > maximum_alerts || total > config_.max_bytes)) {
    total -= written_.front().bytes;
    std::filesystem::remove(written_.front().path, ec);
    written_.pop_front();
  }
  return name;
}

}  // namespace newa
