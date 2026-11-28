#pragma once

#include <atomic>
#include <cstddef>
#include <utility>
#include <vector>

namespace newa {

// Single-producer / single-consumer bounded queue. Preallocated: no allocation
// in the capture or analysis hot path. One instance per capture thread.
template <typename T>
class SpscRing {
 public:
  explicit SpscRing(std::size_t capacity) : slots_(capacity), capacity_(capacity) {}

  SpscRing(const SpscRing&) = delete;
  SpscRing& operator=(const SpscRing&) = delete;

  bool try_push(T&& item) noexcept {
    const std::size_t tail = tail_.load(std::memory_order_relaxed);
    const std::size_t next = (tail + 1U) % capacity_;
    if (next == head_.load(std::memory_order_acquire)) {
      return false;
    }
    slots_[tail] = std::move(item);
    tail_.store(next, std::memory_order_release);
    return true;
  }

  bool try_pop(T& out) noexcept {
    const std::size_t head = head_.load(std::memory_order_relaxed);
    if (head == tail_.load(std::memory_order_acquire)) {
      return false;
    }
    out = std::move(slots_[head]);
    head_.store((head + 1U) % capacity_, std::memory_order_release);
    return true;
  }

  std::size_t size() const noexcept {
    const std::size_t tail = tail_.load(std::memory_order_acquire);
    const std::size_t head = head_.load(std::memory_order_acquire);
    return tail >= head ? tail - head : capacity_ - head + tail;
  }

  std::size_t capacity() const noexcept { return capacity_; }

 private:
  std::vector<T> slots_;
  const std::size_t capacity_;
  alignas(64) std::atomic<std::size_t> head_{0};
  alignas(64) std::atomic<std::size_t> tail_{0};
};

}  // namespace newa
