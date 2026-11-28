#include <gtest/gtest.h>

#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <string>
#include <vector>

#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "newa/app/cli.hpp"
#include "newa/app/config.hpp"
#include "newa/core/seccomp.hpp"

namespace newa {
namespace {

bool parse_args(std::vector<std::string>& args, CliOptions& options, std::string& error) {
  std::vector<char*> argv;
  argv.reserve(args.size());
  for (std::string& argument : args) {
    argv.push_back(argument.data());
  }
  return parse_cli(static_cast<int>(argv.size()), argv.data(), options, error);
}

TEST(SandboxConfigTest, LoadsYamlEnvironmentAndCli) {
  const std::string path = "/tmp/opencode/newa-phase2c-config-test.yaml";
  {
    std::ofstream output(path, std::ios::trunc);
    ASSERT_TRUE(output);
    output << "interfaces: [wlan0]\n"
           << "baseline: /tmp/opencode/newa-phase2c-baseline.json\n"
           << "sandbox:\n"
           << "  enabled: true\n";
  }

  std::string error;
  Config from_yaml = Config::load(path, &error);
  ASSERT_TRUE(error.empty()) << error;
  EXPECT_TRUE(from_yaml.sandbox.enabled);

  ::setenv("NEWA_SANDBOX", "0", 1);
  from_yaml.apply_environment();
  EXPECT_FALSE(from_yaml.sandbox.enabled);
  ::unsetenv("NEWA_SANDBOX");

  CliOptions options;
  std::vector<std::string> args = {"newa", "monitor", "-c", path, "--sandbox"};
  ASSERT_TRUE(parse_args(args, options, error)) << error;
  EXPECT_TRUE(options.config.sandbox.enabled);
  std::remove(path.c_str());
}

TEST(SandboxTest, IsOptIn) {
  const SandboxConfig disabled;
  std::string error;
  EXPECT_TRUE(prepare_sandbox(disabled, &error));
  EXPECT_TRUE(error.empty());
  EXPECT_TRUE(install_sandbox(disabled, &error));
  EXPECT_TRUE(error.empty());
}

TEST(SandboxTest, EnforcesPolicyInChild) {
  const pid_t child = ::fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    const SandboxConfig enabled{true};
    std::string error;
    if (!prepare_sandbox(enabled, &error) || !install_sandbox(enabled, &error)) {
      _exit(77);
    }

    const int allowed_file = ::open("/dev/null", O_RDONLY);
    if (allowed_file < 0) {
      _exit(1);
    }
    ::close(allowed_file);

    errno = 0;
    const int blocked_socket = ::socket(AF_INET, SOCK_STREAM, 0);
    if (blocked_socket >= 0 || errno != EPERM) {
      _exit(2);
    }

    const int netlink_socket = ::socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    if (netlink_socket < 0) {
      _exit(3);
    }
    ::close(netlink_socket);

    char* argv[] = {const_cast<char*>("/no/such/newa-executable"), nullptr};
    char* envp[] = {nullptr};
    errno = 0;
    ::execve(argv[0], argv, envp);
    if (errno != EPERM) {
      _exit(4);
    }
    _exit(0);
  }

  int status = 0;
  ASSERT_EQ(::waitpid(child, &status, 0), child);
  if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
    GTEST_SKIP() << "libseccomp policy could not be installed on this host";
  }
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0)
      << "child exit code " << WEXITSTATUS(status)
      << " (1=allowed file, 2=AF_INET socket, 3=netlink socket, 4=execve)";
}

}  // namespace
}  // namespace newa
