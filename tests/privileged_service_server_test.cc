#include <linux/bpf.h>
#include <sys/socket.h>
#include <sys/syscall.h> // NOLINT
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>

#include "source/common/common/logger.h"

#include "absl/base/attributes.h"
#include "gtest/gtest.h"
#include "starter/privileged_service_protocol.h"
#include "starter/privileged_service_server.h"

namespace {

constexpr char ValueByte = 0x5a;
constexpr uint32_t FakePossibleCpus = 64;

struct FakeMap {
  uint32_t type;
  uint32_t key_size;
  uint32_t value_size;
};

// Set when the test may not create real BPF maps.
std::optional<FakeMap> fake_map;

long fakeBpf(long cmd, bpf_attr* attr) {
  switch (cmd) {
  case BPF_OBJ_GET_INFO_BY_FD: {
    auto* info = reinterpret_cast<bpf_map_info*>(attr->info.info);
    info->type = fake_map->type;
    info->key_size = fake_map->key_size;
    info->value_size = fake_map->value_size;
    return 0;
  }
  case BPF_MAP_LOOKUP_ELEM: {
    size_t size = fake_map->value_size;
    if (fake_map->type == BPF_MAP_TYPE_PERCPU_ARRAY) {
      size *= FakePossibleCpus;
    }
    memset(reinterpret_cast<void*>(attr->value), ValueByte, size);
    return 0;
  }
  default:
    errno = EINVAL;
    return -1;
  }
}

} // namespace

// The linker sends every call of syscall() here (--wrap=syscall).
extern "C" {
// NOLINTBEGIN(bugprone-reserved-identifier,readability-identifier-naming)
long __real_syscall(long number, ...);

ABSL_ATTRIBUTE_NO_SANITIZE_MEMORY long __wrap_syscall(long number, ...) {
  long args[6];
  va_list ap;
  va_start(ap, number);
  for (long& arg : args) {
    arg = va_arg(ap, long);
  }
  va_end(ap);
  if (number == __NR_bpf && fake_map.has_value()) {
    return fakeBpf(args[0], reinterpret_cast<bpf_attr*>(args[1]));
  }
  return __real_syscall(number, args[0], args[1], args[2], args[3], args[4], args[5]);
}
// NOLINTEND(bugprone-reserved-identifier,readability-identifier-naming)
}

namespace Envoy {
namespace Cilium {
namespace PrivilegedService {
namespace {

class PrivilegedServiceServerTest : public testing::Test {
protected:
  void TearDown() override {
    fake_map.reset();
    if (map_fd_ != -1) {
      ::close(map_fd_);
    }
  }

  void createMap(bpf_map_type type, uint32_t key_size, uint32_t value_size) {
    bpf_attr attr = {};
    attr.map_type = type;
    attr.key_size = key_size;
    attr.value_size = value_size;
    attr.max_entries = 1;
    map_fd_ = ::syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
    if (map_fd_ == -1) {
      ASSERT_EQ(errno, EPERM);
      ENVOY_LOG_MISC(info, "not allowed to create BPF maps, using a fake one");
      fake_map = FakeMap{type, key_size, value_size};
      map_fd_ = ::dup(STDERR_FILENO);
      ASSERT_NE(map_fd_, -1);
      return;
    }
    ENVOY_LOG_MISC(info, "using a real BPF map");
    if (type == BPF_MAP_TYPE_PERCPU_ARRAY) {
      return;
    }
    const std::string key(key_size, '\0');
    const std::string value(value_size, ValueByte);
    attr = {};
    attr.map_fd = map_fd_;
    attr.key = reinterpret_cast<uintptr_t>(key.data());
    attr.value = reinterpret_cast<uintptr_t>(value.data());
    ASSERT_EQ(::syscall(__NR_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)), 0);
  }

  // Runs the server in a child process, as an overflow there may take the process down.
  void lookup(uint32_t key_size, uint32_t value_size) {
    int fds[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds), 0);
    const pid_t pid = ::fork();
    ASSERT_NE(pid, -1);
    if (pid == 0) {
      ::close(fds[0]);
      ProtocolServer(0, fds[1]).serve();
      ::_exit(0);
    }
    ::close(fds[1]);

    Protocol client(fds[0]);
    BpfLookupRequest request(value_size);
    const std::string key(key_size, '\0');
    ASSERT_EQ(client.sendFdMsg(&request, sizeof(request), key.data(), key.size(), map_fd_),
              sizeof(request) + key.size());
    char value[8192];
    const ssize_t size = client.recvFdMsg(&response_, sizeof(response_), value, sizeof(value));
    client.close();

    int status;
    ASSERT_EQ(::waitpid(pid, &status, 0), pid);
    EXPECT_EQ(status, 0) << "the server crashed";
    ASSERT_GE(size, ssize_t(sizeof(response_)));
    value_.assign(value, size - sizeof(response_));
  }

  void expectInvalid() {
    EXPECT_EQ(response_.return_value_, -1);
    EXPECT_EQ(response_.errno_, EINVAL);
    EXPECT_TRUE(value_.empty());
  }

  int map_fd_ = -1;
  Response response_;
  std::string value_;
};

TEST_F(PrivilegedServiceServerTest, BpfLookup) {
  ASSERT_NO_FATAL_FAILURE(createMap(BPF_MAP_TYPE_ARRAY, 4, 64));
  ASSERT_NO_FATAL_FAILURE(lookup(4, 64));
  EXPECT_EQ(response_.return_value_, 0);
  EXPECT_EQ(response_.errno_, 0);
  EXPECT_EQ(value_, std::string(64, ValueByte));
}

TEST_F(PrivilegedServiceServerTest, BpfLookupValueLargerThanClaimed) {
  ASSERT_NO_FATAL_FAILURE(createMap(BPF_MAP_TYPE_ARRAY, 4, 8192));
  ASSERT_NO_FATAL_FAILURE(lookup(4, 8));
  expectInvalid();
}

TEST_F(PrivilegedServiceServerTest, BpfLookupPerCpuMap) {
  ASSERT_NO_FATAL_FAILURE(createMap(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 1024));
  ASSERT_NO_FATAL_FAILURE(lookup(4, 1024));
  expectInvalid();
}

TEST_F(PrivilegedServiceServerTest, BpfLookupShortKey) {
  ASSERT_NO_FATAL_FAILURE(createMap(BPF_MAP_TYPE_ARRAY, 4, 64));
  ASSERT_NO_FATAL_FAILURE(lookup(2, 64));
  expectInvalid();
}

} // namespace
} // namespace PrivilegedService
} // namespace Cilium
} // namespace Envoy
