#include "tests/accesslog_server.h"

#include <chrono>
#include <functional>
#include <optional>
#include <string>

#include "source/common/common/logger.h"

#include "absl/base/thread_annotations.h"
#include "absl/synchronization/mutex.h"
#include "absl/time/time.h"
#include "cilium/api/accesslog.pb.h"
#include "tests/uds_server.h"

namespace Envoy {

AccessLogServer::AccessLogServer(const std::string path)
    : UDSServer(path, std::bind(&AccessLogServer::msgCallback, this, std::placeholders::_1)) {
  startServerThread();
}

AccessLogServer::~AccessLogServer() { shutdownServerThread(); }

void AccessLogServer::clear() {
  absl::MutexLock lock(&mutex_);
  messages_.clear();
}

std::optional<::cilium::LogEntry>
AccessLogServer::waitForMessage(::cilium::EntryType entry_type, std::chrono::milliseconds timeout) {
  return waitForMessage(
      [entry_type](const ::cilium::LogEntry& entry) { return entry.entry_type() == entry_type; },
      timeout);
}

std::optional<::cilium::LogEntry>
AccessLogServer::waitForMessage(const std::function<bool(const ::cilium::LogEntry&)>& match,
                                std::chrono::milliseconds timeout) {
  absl::MutexLock lock(&mutex_);
  std::optional<::cilium::LogEntry> entry;
  auto predicate = [this, &entry, &match]() ABSL_SHARED_LOCKS_REQUIRED(mutex_) {
    mutex_.AssertHeld();
    for (auto& msg : messages_) {
      if (match(msg)) {
        entry = msg;
        return true;
      }
    }
    return false;
  };
  mutex_.AwaitWithTimeout(absl::Condition(&predicate), absl::Milliseconds(timeout.count()));
  return entry;
}

void AccessLogServer::msgCallback(const std::string& data) {
  ::cilium::LogEntry entry;
  if (!entry.ParseFromString(data)) {
    ENVOY_LOG(warn, "Access log parse failed!");
  } else {
    ENVOY_LOG(info, "Access log entry: {}", entry.DebugString());
    absl::MutexLock lock(&mutex_);
    messages_.emplace_back(entry);
  }
}

} // namespace Envoy
