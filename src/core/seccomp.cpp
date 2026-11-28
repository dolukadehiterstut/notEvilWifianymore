#include "newa/core/seccomp.hpp"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <string>
#include <utility>

#include <linux/netlink.h>
#include <linux/sched.h>
#include <seccomp.h>
#include <sys/prctl.h>
#include <sys/socket.h>

namespace newa {
namespace {

constexpr int kSockCloexec =
#ifdef SOCK_CLOEXEC
    SOCK_CLOEXEC;
#else
    02000000;
#endif

void set_error(std::string* error, std::string message) noexcept {
  if (error != nullptr) {
    *error = std::move(message);
  }
}

void set_errno_error(std::string* error, const char* action, int code) noexcept {
  const int positive = code < 0 ? -code : code;
  set_error(error, std::string(action) + ": " + std::strerror(positive));
}

struct FilterGuard {
  scmp_filter_ctx ctx = nullptr;

  FilterGuard() = default;
  FilterGuard(const FilterGuard&) = delete;
  FilterGuard& operator=(const FilterGuard&) = delete;
  ~FilterGuard() {
    if (ctx != nullptr) {
      seccomp_release(ctx);
    }
  }
};

bool add_syscall(scmp_filter_ctx ctx, const char* name, std::string* error) {
  const int number = seccomp_syscall_resolve_name(name);
  if (number == __NR_SCMP_ERROR) {
    // A name unknown to this libseccomp/architecture cannot be called here;
    // leaving it denied by default is both safe and portable.
    return true;
  }
  const int result = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, number, 0);
  if (result < 0 && result != -EDOM) {
    set_errno_error(error, std::string("cannot allow syscall ").append(name).c_str(), result);
    return false;
  }
  return true;
}

bool add_syscalls(scmp_filter_ctx ctx, std::initializer_list<const char*> names,
                  std::string* error) {
  for (const char* name : names) {
    if (!add_syscall(ctx, name, error)) {
      return false;
    }
  }
  return true;
}

bool allow_socket(scmp_filter_ctx ctx, int domain, int type, int protocol, std::string* error) {
  const int result = seccomp_rule_add(
      ctx, SCMP_ACT_ALLOW, SCMP_SYS(socket), 3,
      SCMP_A0(SCMP_CMP_EQ, static_cast<std::uint64_t>(domain)),
      SCMP_A1(SCMP_CMP_EQ, static_cast<std::uint64_t>(type)),
      SCMP_A2(SCMP_CMP_EQ, static_cast<std::uint64_t>(protocol)));
  if (result < 0 && result != -EDOM) {
    set_errno_error(error, "cannot allow required socket() call", result);
    return false;
  }
  return true;
}

bool build_policy(scmp_filter_ctx ctx, std::string* error) {
  // These are the syscalls observed across learn/monitor/replay/query plus the
  // runtime paths needed after startup: file output, SQLite WAL/SHM I/O,
  // syslog, signal handling, thread scheduling, and already-open pcap/netlink
  // descriptors. Process creation, execution, ptrace/BPF, and new AF_INET*
  // sockets stay denied.
  const bool common = add_syscalls(
      ctx,
      {
          "arch_prctl",    "brk",           "clock_getres",  "clock_gettime",
          "clock_nanosleep", "close",       "connect",       "dup",
          "dup2",          "dup3",          "epoll_create1", "epoll_ctl",
          "epoll_pwait",   "epoll_wait",    "exit",          "exit_group",
          "faccessat",     "faccessat2",    "fcntl",         "fdatasync",
          "flock",         "fstat",         "fsync",         "futex",
          "getdents64",    "getegid",       "geteuid",       "getgid",
          "getgroups",     "getpeername",   "getpid",        "getppid",
          "getrandom",     "getsockname",   "getsockopt",    "gettid",
          "gettimeofday",  "getuid",        "ioctl",         "lseek",
          "madvise",       "membarrier",    "mmap",          "mprotect",
          "mremap",        "munmap",        "nanosleep",     "newfstatat",
          "open",          "openat",        "openat2",       "poll",
          "ppoll",         "prlimit64",     "pread64",       "pselect6",
          "pwrite64",      "read",          "readlink",      "readlinkat",
          "readv",         "recv",          "recvfrom",      "recvmsg",
          "rename",        "renameat",      "renameat2",     "rmdir",
          "rt_sigaction",  "rt_sigprocmask", "rt_sigreturn",  "rt_sigtimedwait",
          "sched_getaffinity", "sched_getparam", "sched_get_priority_max",
          "sched_get_priority_min", "sched_yield", "select",  "send",
          "sendmsg",       "sendto",        "set_robust_list", "setsockopt",
          "set_tid_address", "shutdown",    "sigaltstack",   "sigpending",
          "sigsuspend",    "stat",          "statx",         "sync_file_range",
          "tgkill",        "tkill",         "truncate",      "umask",
          "uname",         "unlink",        "unlinkat",      "write",
          "writev",        "mkdir",         "mkdirat",       "chmod",
          "fchmod",        "fchmodat",      "ftruncate",     "lstat",
      },
      error);
  if (!common) {
    return false;
  }

  if (!allow_socket(ctx, AF_NETLINK, SOCK_RAW, NETLINK_GENERIC, error) ||
      !allow_socket(ctx, AF_NETLINK, SOCK_RAW | kSockCloexec, NETLINK_GENERIC, error) ||
      !allow_socket(ctx, AF_UNIX, SOCK_DGRAM, 0, error) ||
      !allow_socket(ctx, AF_UNIX, SOCK_DGRAM | kSockCloexec, 0, error)) {
    return false;
  }

  // Thread creation is needed before the filter is installed, but no code
  // path forks or executes another program. Requiring CLONE_THREAD keeps
  // clone() from becoming a back door to fork(). clone3() is intentionally
  // omitted because its flags live behind a pointer seccomp cannot inspect.
  int result = seccomp_rule_add(
      ctx, SCMP_ACT_ALLOW, SCMP_SYS(clone), 1,
      SCMP_A0(SCMP_CMP_MASKED_EQ, static_cast<std::uint64_t>(CLONE_THREAD),
              static_cast<std::uint64_t>(CLONE_THREAD)));
  if (result < 0 && result != -EDOM) {
    set_errno_error(error, "cannot allow thread clone()", result);
    return false;
  }

  result = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(prctl), 1,
                            SCMP_A0(SCMP_CMP_EQ, static_cast<std::uint64_t>(PR_SET_NAME)));
  if (result < 0 && result != -EDOM) {
    set_errno_error(error, "cannot allow PR_SET_NAME", result);
    return false;
  }
  result = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(prctl), 1,
                            SCMP_A0(SCMP_CMP_EQ, static_cast<std::uint64_t>(PR_GET_NAME)));
  if (result < 0 && result != -EDOM) {
    set_errno_error(error, "cannot allow PR_GET_NAME", result);
    return false;
  }
  return true;
}

}  // namespace

bool prepare_sandbox(const SandboxConfig& config, std::string* error) noexcept {
  if (error != nullptr) {
    error->clear();
  }
  if (!config.enabled) {
    return true;
  }
  if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    set_errno_error(error, "cannot set PR_SET_NO_NEW_PRIVS", errno);
    return false;
  }
  return true;
}

bool install_sandbox(const SandboxConfig& config, std::string* error) noexcept {
  if (error != nullptr) {
    error->clear();
  }
  if (!config.enabled) {
    return true;
  }
  if (!prepare_sandbox(config, error)) {
    return false;
  }

  FilterGuard filter;
  filter.ctx = seccomp_init(SCMP_ACT_ERRNO(EPERM));
  if (filter.ctx == nullptr) {
    set_error(error, "cannot initialise seccomp filter");
    return false;
  }
  if (seccomp_attr_set(filter.ctx, SCMP_FLTATR_CTL_TSYNC, 1) != 0) {
    set_error(error, "cannot enable seccomp thread synchronisation (TSYNC)");
    return false;
  }
  if (seccomp_attr_set(filter.ctx, SCMP_FLTATR_CTL_NNP, 1) != 0) {
    set_error(error, "cannot enable seccomp NO_NEW_PRIVS handling");
    return false;
  }
  if (!build_policy(filter.ctx, error)) {
    return false;
  }
  if (seccomp_load(filter.ctx) != 0) {
    set_errno_error(error, "cannot load seccomp filter", errno);
    return false;
  }
  return true;
}

}  // namespace newa
