#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace newa {

struct PrivilegeTarget {
  bool enabled = false;
  std::uint32_t uid = 0;
  std::uint32_t gid = 0;
};

// Optional, opt-in privilege drop. Capture handles must already be open.
// PR_SET_KEEPCAPS preserves permitted capabilities for the service manager to
// place in the effective set; see docs/HARDENING.md.
bool drop_privileges(const PrivilegeTarget& target, std::string* error) noexcept;
PrivilegeTarget privilege_target_from_environment() noexcept;

}  // namespace newa
