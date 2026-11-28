#include "newa/core/privileges.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

#include <grp.h>
#include <sys/prctl.h>
#include <unistd.h>

namespace newa {
namespace {

PrivilegeTarget from_env_name(std::string_view name, bool& enabled,
                              std::uint32_t& value) noexcept {
  const char* text = std::getenv(std::string(name).c_str());
  if (text == nullptr || *text == '\0') {
    return PrivilegeTarget{};
  }
  char* end = nullptr;
  const unsigned long long parsed = std::strtoull(text, &end, 10);
  if (end == text || *end != '\0' || parsed > 4294967295ULL) {
    return PrivilegeTarget{};
  }
  enabled = true;
  value = static_cast<std::uint32_t>(parsed);
  return PrivilegeTarget{};
}

}  // namespace

bool drop_privileges(const PrivilegeTarget& target, std::string* error) noexcept {
  if (!target.enabled) {
    return true;
  }
  if (geteuid() != 0) {
    if (error != nullptr) {
      *error = "privilege drop requested but process is not root";
    }
    return false;
  }
  if (prctl(PR_SET_KEEPCAPS, 1L, 0L, 0L, 0L) != 0) {
    if (error != nullptr) {
      *error = std::string("PR_SET_KEEPCAPS failed: ") + std::strerror(errno);
    }
    return false;
  }
  if (setgroups(0, nullptr) != 0) {
    if (error != nullptr) {
      *error = std::string("setgroups failed: ") + std::strerror(errno);
    }
    return false;
  }
  if (setgid(static_cast<gid_t>(target.gid)) != 0) {
    if (error != nullptr) {
      *error = std::string("setgid failed: ") + std::strerror(errno);
    }
    return false;
  }
  if (setuid(static_cast<uid_t>(target.uid)) != 0) {
    if (error != nullptr) {
      *error = std::string("setuid failed: ") + std::strerror(errno);
    }
    return false;
  }
  return true;
}

PrivilegeTarget privilege_target_from_environment() noexcept {
  PrivilegeTarget result;
  bool uid_set = false;
  bool gid_set = false;
  (void)from_env_name("NEWA_DROP_UID", uid_set, result.uid);
  (void)from_env_name("NEWA_DROP_GID", gid_set, result.gid);
  result.enabled = uid_set && gid_set;
  return result;
}

}  // namespace newa
