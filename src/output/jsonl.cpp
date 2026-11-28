#include "newa/output/jsonl.hpp"

#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>

namespace newa {

JsonlOutput::JsonlOutput(std::string path) : path_(std::move(path)) {
  if (path_.empty() || path_ == "-") {
    return;
  }
  stream_.open(path_, std::ios::binary | std::ios::app);
  if (!stream_) {
    throw std::runtime_error("cannot open JSONL log: " + path_);
  }
}

void JsonlOutput::on_alert(const Alert& alert) {
  const std::string line = alert.to_json_line();
  std::lock_guard<std::mutex> guard(mutex_);
  if (stream_) {
    stream_.write(line.data(), static_cast<std::streamsize>(line.size()));
  } else {
    std::cout << line;
  }
}

void JsonlOutput::flush() {
  std::lock_guard<std::mutex> guard(mutex_);
  if (stream_) {
    stream_.flush();
  } else {
    std::cout.flush();
  }
}

std::shared_ptr<JsonlOutput> make_jsonl_output(std::string path) {
  return std::make_shared<JsonlOutput>(std::move(path));
}

}  // namespace newa
