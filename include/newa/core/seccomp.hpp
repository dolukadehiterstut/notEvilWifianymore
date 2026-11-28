#pragma once

#include <string>

namespace newa {

struct SandboxConfig {
  bool enabled = false;
};

// Call once before any worker threads are created. This makes PR_SET_NO_NEW_PRIVS
// inherited by every thread so the seccomp filter can later be synchronised
// across the thread group with TSYNC.
bool prepare_sandbox(const SandboxConfig& config, std::string* error) noexcept;

// Installs the fixed, restrictive syscall policy. The filter returns EPERM for
// anything not explicitly allowed and is applied to all existing threads.
bool install_sandbox(const SandboxConfig& config, std::string* error) noexcept;

}  // namespace newa
