#pragma once

#include <gtest/gtest.h>

#include <chrono>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "envoy/common/pure.h"
#include "envoy/http/header_map.h"
#include "envoy/network/address.h"

#include "source/common/protobuf/protobuf.h" // IWYU pragma: keep

#include "test/integration/http_integration.h"
#include "test/test_common/utility.h"

#include "cilium/api/accesslog.pb.h"
#include "tests/accesslog_server.h"

namespace Envoy {

inline const std::string EGRESS_HOST_MAP_CONFIG = R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 173
  host_addresses: [ "192.168.0.1", "f00d::1" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 1
  host_addresses: [ "127.0.0.0/8", "::/104" ]
)EOF";

class CiliumHttpIntegrationTest : public HttpIntegrationTest,
                                  public testing::TestWithParam<Network::Address::IpVersion> {
public:
  CiliumHttpIntegrationTest(const std::string& config);
  ~CiliumHttpIntegrationTest() override;

  void createEnvoy() override;

  void initialize() override {
    accessLogServer_.clear();
    HttpIntegrationTest::initialize();
  }

  virtual std::string testPolicyFmt() PURE;

  virtual std::vector<std::pair<std::string, std::string>> testSecrets() {
    return std::vector<std::pair<std::string, std::string>>{};
  }

  std::optional<::cilium::LogEntry>
  waitForAccessLogMessage(::cilium::EntryType entry_type,
                          std::chrono::milliseconds timeout = TestUtility::DefaultTimeout) {
    return accessLogServer_.waitForMessage(entry_type, timeout);
  }

  template <typename P> bool expectAccessLogRequestTo(P&& pred) {
    return accessLogServer_.expectRequestTo(pred);
  }

  template <typename P> bool expectAccessLogResponseTo(P&& pred) {
    return accessLogServer_.expectResponseTo(pred);
  }

  template <typename P> bool expectAccessLogDeniedTo(P&& pred) {
    return accessLogServer_.expectDeniedTo(pred);
  }

  static std::optional<std::string>
  getHeader(const Protobuf::RepeatedPtrField<::cilium::KeyValue>& headers,
            const std::string& name) {
    for (const auto& entry : headers) {
      if (Http::LowerCaseString(entry.key()) == Http::LowerCaseString(name)) {
        return entry.value();
      }
    }
    return std::nullopt;
  }

  static bool hasHeader(const Protobuf::RepeatedPtrField<::cilium::KeyValue>& headers,
                        const std::string& name, const std::string& value = "") {
    for (const auto& entry : headers) {
      if (Http::LowerCaseString(entry.key()) == Http::LowerCaseString(name) &&
          (value.empty() || entry.value() == value)) {
        return true;
      }
    }
    return false;
  }

  // Returns the headers that the upstream received.
  const Http::RequestHeaderMap& forward(const Http::RequestHeaderMap& headers) {
    initialize();
    codec_client_ = makeHttpConnection(lookupPort("http"));
    auto response = sendRequestAndWaitForResponse(Http::TestRequestHeaderMapImpl(headers), 0,
                                                  default_response_headers_, 0);
    EXPECT_EQ("200", response->headers().getStatusValue());
    return upstream_request_->headers();
  }

  AccessLogServer accessLogServer_;
};

} // namespace Envoy
