#pragma once

#include <chrono>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "test/test_common/utility.h"

#include "absl/base/thread_annotations.h"
#include "absl/synchronization/mutex.h"
#include "cilium/api/accesslog.pb.h"
#include "tests/uds_server.h"

namespace Envoy {

class AccessLogServer : public UDSServer {
public:
  AccessLogServer(const std::string path);
  ~AccessLogServer() override;

  void clear();
  std::optional<::cilium::LogEntry>
  waitForMessage(::cilium::EntryType entry_type,
                 std::chrono::milliseconds timeout = TestUtility::DefaultTimeout);
  std::optional<::cilium::LogEntry>
  waitForMessage(const std::function<bool(const ::cilium::LogEntry&)>& match,
                 std::chrono::milliseconds timeout = TestUtility::DefaultTimeout);

  template <typename P>
  bool expectRequestTo(P&& pred, std::chrono::milliseconds timeout = TestUtility::DefaultTimeout) {
    auto maybe_entry = waitForMessage(::cilium::EntryType::Request, timeout);
    if (maybe_entry.has_value()) {
      return pred(maybe_entry.value());
    }
    return false;
  }

  template <typename P>
  bool expectResponseTo(P&& pred, std::chrono::milliseconds timeout = TestUtility::DefaultTimeout) {
    auto maybe_entry = waitForMessage(::cilium::EntryType::Response, timeout);
    if (maybe_entry.has_value()) {
      return pred(maybe_entry.value());
    }
    return false;
  }

  template <typename P>
  bool expectDeniedTo(P&& pred, std::chrono::milliseconds timeout = TestUtility::DefaultTimeout) {
    auto maybe_entry = waitForMessage(::cilium::EntryType::Denied, timeout);
    if (maybe_entry.has_value()) {
      return pred(maybe_entry.value());
    }
    return false;
  }

private:
  void msgCallback(const std::string& data);

  absl::Mutex mutex_;
  std::vector<::cilium::LogEntry> messages_ ABSL_GUARDED_BY(mutex_);
};

} // namespace Envoy
