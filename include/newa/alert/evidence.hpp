#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace newa {

struct EvidenceConfig {
  bool enabled = false;
  std::string directory = "/var/lib/notevilwifianymore/evidence";
  std::size_t frame_capacity = 64U;
  std::size_t max_alerts = 200U;
  std::size_t max_bytes = 64U * 1024U * 1024U;
};

struct EvidenceFrame {
  std::uint16_t link_type = 127U;
  std::uint64_t timestamp_us = 0U;
  std::string interface_name;
  std::vector<std::uint8_t> bytes;
};

// Per-interface ring buffer of already-captured frame bytes. Alert artefacts
// contain only these bytes; no decoding, payload inspection or synthesis is
// performed. Writes are bounded by file count and total size.
class EvidenceRing {
 public:
  explicit EvidenceRing(EvidenceConfig config);

  void record(EvidenceFrame frame);
  std::string write_for_alert(std::string_view alert_id, std::uint16_t link_type,
                              std::string* error);

  std::size_t tracked_frames() const noexcept;

 private:
  struct WrittenFile {
    std::string path;
    std::size_t bytes = 0U;
  };

  EvidenceConfig config_;
  mutable std::mutex mutex_;
  std::map<std::string, std::deque<EvidenceFrame>> rings_;
  std::deque<WrittenFile> written_;
  std::string last_interface_;
  std::size_t tracked_frames_ = 0U;
  std::uint64_t sequence_ = 0U;
};

}  // namespace newa
