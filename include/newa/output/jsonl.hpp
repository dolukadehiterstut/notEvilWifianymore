#pragma once

#include <fstream>
#include <memory>
#include <mutex>
#include <string>

#include "newa/output/output.hpp"

namespace newa {

// Versioned JSON Lines output. One object per line; the 'id' field always
// carries the newa- prefix defined by the alert schema.
class JsonlOutput final : public IOutput {
 public:
  explicit JsonlOutput(std::string path);

  void on_alert(const Alert& alert) override;
  void flush() override;

 private:
  std::string path_;
  std::ofstream stream_;
  mutable std::mutex mutex_;
};

std::shared_ptr<JsonlOutput> make_jsonl_output(std::string path);

}  // namespace newa
