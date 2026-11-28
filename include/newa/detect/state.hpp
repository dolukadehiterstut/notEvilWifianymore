#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace newa {

class SlidingWindow {
 public:
  explicit SlidingWindow(std::uint64_t window_ms) noexcept : window_ms_(window_ms) {}

  void add(std::uint64_t now_ms) {
    prune(now_ms);
    events_.push_back(now_ms);
  }

  std::uint32_t count(std::uint64_t now_ms) {
    prune(now_ms);
    return static_cast<std::uint32_t>(events_.size());
  }

  void clear() noexcept { events_.clear(); }
  bool empty() const noexcept { return events_.empty(); }
  std::uint64_t oldest(std::uint64_t now_ms) noexcept {
    prune(now_ms);
    return events_.empty() ? 0U : events_.front();
  }

 private:
  void prune(std::uint64_t now_ms) noexcept {
    while (!events_.empty() && now_ms >= events_.front() &&
           now_ms - events_.front() >= window_ms_) {
      events_.pop_front();
    }
  }

  std::deque<std::uint64_t> events_;
  std::uint64_t window_ms_;
};

template <typename Value>
class TimedState {
 public:
  struct Entry {
    Value value{};
    std::uint64_t last_seen = 0;
  };

  explicit TimedState(std::size_t maximum_entries) noexcept
      : maximum_entries_(maximum_entries) {}

  Entry& touch(const std::string& key, std::uint64_t now_ms) {
    Entry& entry = entries_[key];
    entry.last_seen = now_ms;
    return entry;
  }

  Entry* find(const std::string& key) noexcept {
    const auto found = entries_.find(key);
    return found == entries_.end() ? nullptr : &found->second;
  }

  const Entry* find(const std::string& key) const noexcept {
    const auto found = entries_.find(key);
    return found == entries_.end() ? nullptr : &found->second;
  }

  void erase(const std::string& key) noexcept { entries_.erase(key); }
  void clear() noexcept { entries_.clear(); }
  std::size_t size() const noexcept { return entries_.size(); }
  const std::map<std::string, Entry>& entries() const noexcept { return entries_; }

  void prune(std::uint64_t now_ms, std::uint64_t ttl_ms, std::size_t batch) {
    if (ttl_ms > 0U) {
      for (auto it = entries_.begin(); it != entries_.end();) {
        if (now_ms >= it->second.last_seen && now_ms - it->second.last_seen >= ttl_ms) {
          it = entries_.erase(it);
        } else {
          ++it;
        }
      }
    }
    if (entries_.size() <= maximum_entries_) {
      return;
    }
    std::vector<std::pair<std::uint64_t, std::string>> oldest;
    oldest.reserve(entries_.size());
    for (const auto& [key, entry] : entries_) {
      oldest.emplace_back(entry.last_seen, key);
    }
    std::sort(oldest.begin(), oldest.end());
    const std::size_t remove = std::min(batch, entries_.size() - maximum_entries_);
    for (std::size_t i = 0; i < remove; ++i) {
      entries_.erase(oldest[i].second);
    }
  }

 private:
  std::map<std::string, Entry> entries_;
  std::size_t maximum_entries_;
};

}  // namespace newa
