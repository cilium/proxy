// <gtest.h> TEST
#include <fmt/base.h>
#include <fmt/format.h>
#include <gmock/gmock.h>
#include <gtest/gtest-param-test.h>
#include <gtest/gtest.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "envoy/common/exception.h"
#include "envoy/config/bootstrap/v3/bootstrap.pb.h"
#include "envoy/config/core/v3/config_source.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"
#include "envoy/http/header_map.h"
#include "envoy/network/address.h"
#include "envoy/network/socket.h"
#include "envoy/service/discovery/v3/discovery.pb.h"

#include "source/common/common/logger.h"
#include "source/common/config/decoded_resource_impl.h"
#include "source/common/network/address_impl.h"
#include "source/common/network/utility.h"
#include "source/common/protobuf/message_validator_impl.h"
#include "source/common/protobuf/utility.h"

#include "test/config/utility.h"
#include "test/integration/http_integration.h"
#include "test/test_common/environment.h"
#include "test/test_common/network_utility.h"
#include "test/test_common/utility.h"

#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "cilium/api/accesslog.pb.h"
#include "cilium/host_map.h"
#include "cilium/secret_watcher.h"
#include "tests/bpf_metadata.h" // host_map_config
#include "tests/bpf_metadata.pb.h"
#include "tests/cilium_http_integration.h"
#include "tests/http_transparency_util.h"

namespace Envoy {

// params: destination port number
const std::string BASIC_POLICY_fmt = R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '{{ ntop_ip_loopback_address }}'
  endpoint_id: 3
  ingress_per_port_policies:
  - port: {0}
    rules:
    - remote_policies: [ 1 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/allowed'
        - headers:
          - name: ':path'
            safe_regex_match:
              google_re2: {{}}
              regex: '.*public$'
        - headers:
          - name: ':authority'
            exact_match: 'allowedHOST'
        - headers:
          - name: ':authority'
            safe_regex_match:
              google_re2: {{}}
              regex: '.*REGEX.*'
        - headers:
          - name: ':method'
            exact_match: 'PUT'
          - name: ':path'
            exact_match: '/public/opinions'
    - remote_policies: [ 2 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/only-2-allowed'
  egress_per_port_policies:
  - port: {0}
    rules:
    - remote_policies: [ 1 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/allowed'
        - headers:
          - name: ':path'
            safe_regex_match:
              google_re2: {{}}
              regex: '.*public$'
        - headers:
          - name: ':authority'
            exact_match: 'allowedHOST'
        - headers:
          - name: ':authority'
            safe_regex_match:
              google_re2: {{}}
              regex: '.*REGEX.*'
        - headers:
          - name: ':method'
            exact_match: 'PUT'
          - name: ':path'
            exact_match: '/public/opinions'
    - remote_policies: [ 2 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/only-2-allowed'
)EOF";

const std::string SECRET_TOKEN_CONFIG = R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
  name: bearer-token
  generic_secret:
    secret:
      inline_string: "d4ef0f5011f163ac"
)EOF";

const std::string HEADER_ACTION_POLICY_fmt = R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '{{ ntop_ip_loopback_address }}'
  endpoint_id: 3
  ingress_per_port_policies:
  - port: {0}
    rules:
    - remote_policies: [ 1 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/allowed'
          header_matches:
          - name: 'header42'
            match_action: FAIL_ON_MATCH
            mismatch_action: CONTINUE_ON_MISMATCH
          - name: 'bearer-token'
            value_sds_secret: 'bearer-token'
            mismatch_action: REPLACE_ON_MISMATCH
        - headers:
          - name: ':path'
            safe_regex_match:
              google_re2: {{}}
              regex: '.*public$'
          header_matches:
          - name: 'user-agent'
            value: 'CuRL'
            mismatch_action: DELETE_ON_MISMATCH
        - headers:
          - name: ':authority'
            exact_match: 'allowedHOST'
          header_matches:
          - name: 'header2'
            value: 'value2'
            mismatch_action: ADD_ON_MISMATCH
          - name: 'header42'
            match_action: DELETE_ON_MATCH
            mismatch_action: CONTINUE_ON_MISMATCH
        - headers:
          - name: ':authority'
            safe_regex_match:
              google_re2: {{}}
              regex: '.*REGEX.*'
          header_matches:
          - name: 'header42'
            value: '42'
            mismatch_action: DELETE_ON_MISMATCH
        - headers:
          - name: ':method'
            exact_match: 'PUT'
          - name: ':path'
            exact_match: '/public/opinions'
    - remote_policies: [ 2 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/only-2-allowed'
  egress_per_port_policies:
  - port: {0}
    rules:
    - remote_policies: [ 1 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/allowed'
        - headers:
          - name: ':path'
            safe_regex_match:
              google_re2: {{}}
              regex: '.*public$'
        - headers:
          - name: ':authority'
            exact_match: 'allowedHOST'
        - headers:
          - name: ':authority'
            safe_regex_match:
              google_re2: {{}}
              regex: '.*REGEX.*'
        - headers:
          - name: ':method'
            exact_match: 'PUT'
          - name: ':path'
            exact_match: '/public/opinions'
    - remote_policies: [ 2 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/only-2-allowed'
)EOF";

// params: is_ingress ("true", "false")
const std::string cilium_proxy_config_fmt = R"EOF(
admin:
  address:
    socket_address:
      address: 127.0.0.1
      port_value: 0
static_resources:
  clusters:
  - name: cluster1
    type: ORIGINAL_DST
    lb_policy: CLUSTER_PROVIDED
    connect_timeout:
      seconds: 1
  - name: xds-grpc-cilium
    connect_timeout:
      seconds: 5
    type: STATIC
    lb_policy: ROUND_ROBIN
    http2_protocol_options:
    load_assignment:
      cluster_name: xds-grpc-cilium
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              pipe:
                path: /var/run/cilium/xds.sock
  listeners:
    name: http
    address:
      socket_address:
        address: 127.0.0.1
        port_value: 0
    listener_filters:
      name: test_bpf_metadata
      typed_config:
        "@type": type.googleapis.com/cilium.TestBpfMetadata
        is_ingress: {0}
    filter_chains:
      filters:
      - name: cilium.network
        typed_config:
          "@type": type.googleapis.com/cilium.NetworkFilter
          access_log_path: "{{ test_udsdir }}/access_log.sock"
      - name: envoy.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: config_test
          codec_type: auto
          use_remote_address: true
          skip_xff_append: true
          early_header_mutation_extensions:
          - name: cilium.http_transparency
            typed_config:
              "@type": type.googleapis.com/cilium.HttpTransparencyCapture
          http_filters:
          - name: test_l7policy
            typed_config:
              "@type": type.googleapis.com/cilium.L7Policy
              access_log_path: "{{ test_udsdir }}/access_log.sock"
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
          route_config:
            name: policy_enabled
            virtual_hosts:
              name: integration
              domains: "*"
              routes:
              - route:
                  cluster: cluster1
                  max_grpc_timeout:
                    seconds: 0
                    nanos: 0
                match:
                  prefix: "/"
)EOF";

class CiliumIntegrationTest : public CiliumHttpIntegrationTest {
public:
  CiliumIntegrationTest()
      : CiliumHttpIntegrationTest(fmt::format(
            fmt::runtime(TestEnvironment::substitute(cilium_proxy_config_fmt, GetParam())),
            "true")) {}
  CiliumIntegrationTest(const std::string& config) : CiliumHttpIntegrationTest(config) {}

  std::string testPolicyFmt() override {
    return TestEnvironment::substitute(HEADER_ACTION_POLICY_fmt, GetParam());
  }

  std::vector<std::pair<std::string, std::string>> testSecrets() override {
    return std::vector<std::pair<std::string, std::string>>{
        {"bearer-token", SECRET_TOKEN_CONFIG},
    };
  }

  void initialize() override {
    accessLogServer_.clear();
    if (!initialized_) {
      HttpIntegrationTest::initialize();
      initialized_ = true;
    }
  }

  void denied(Http::TestRequestHeaderMapImpl&& headers) {
    initialize();
    codec_client_ = makeHttpConnection(lookupPort("http"));
    auto response = codec_client_->makeHeaderOnlyRequest(headers);
    ASSERT_TRUE(response->waitForEndStream());

    // Validate that request access log message with x-request-id is logged
    std::optional<std::string> maybe_x_request_id;
    EXPECT_TRUE(expectAccessLogDeniedTo([&maybe_x_request_id](const ::cilium::LogEntry& entry) {
      maybe_x_request_id = getHeader(entry.http().headers(), "x-request-id");
      return entry.http().status() == 0;
    }));
    ASSERT_TRUE(maybe_x_request_id.has_value());

    // Validate that response x-request-id is the same as in request
    std::optional<std::string> maybe_x_request_id_resp;
    EXPECT_TRUE(
        expectAccessLogResponseTo([&maybe_x_request_id_resp](const ::cilium::LogEntry& entry) {
          maybe_x_request_id_resp = getHeader(entry.http().headers(), "x-request-id");
          return entry.http().status() == 403;
        }));
    ASSERT_TRUE(maybe_x_request_id_resp.has_value());
    EXPECT_EQ(maybe_x_request_id.value(), maybe_x_request_id_resp.value());

    EXPECT_TRUE(response->complete());
    EXPECT_EQ("403", response->headers().getStatusValue());
    cleanupUpstreamAndDownstream();
  }

  void deniedL3(Http::TestRequestHeaderMapImpl&&) {
    initialize();
    codec_client_ = makeL3DeniedHttpConnection();
    ASSERT_TRUE(codec_client_->waitForDisconnect());

    // Validate that the deny access log message is logged.
    EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry&) { return true; }));
    cleanupUpstreamAndDownstream();
  }

  IntegrationCodecClientPtr makeL3DeniedHttpConnection() {
    // L3/L4 policy denial happens in the network filter during connection setup, so the reset may
    // reach the client before Envoy's HTTP test helper observes the connection as established.
    return makeRawHttpConnection(makeClientConnection(lookupPort("http")), std::nullopt,
                                 std::nullopt, /*wait_till_connected=*/false);
  }

  void accepted(Http::TestRequestHeaderMapImpl&& headers) {
    initialize();
    codec_client_ = makeHttpConnection(lookupPort("http"));
    auto response = sendRequestAndWaitForResponse(headers, 0, default_response_headers_, 0);

    // Validate that request access log message with x-request-id is logged
    std::optional<std::string> maybe_x_request_id;
    EXPECT_TRUE(expectAccessLogRequestTo([&maybe_x_request_id](const ::cilium::LogEntry& entry) {
      maybe_x_request_id = getHeader(entry.http().headers(), "x-request-id");
      return entry.http().status() == 0;
    }));
    ASSERT_TRUE(maybe_x_request_id.has_value());

    // Validate that response x-request-id is the same as in request
    std::optional<std::string> maybe_x_request_id_resp;
    EXPECT_TRUE(
        expectAccessLogResponseTo([&maybe_x_request_id_resp](const ::cilium::LogEntry& entry) {
          maybe_x_request_id_resp = getHeader(entry.http().headers(), "x-request-id");
          return entry.http().status() == 200;
        }));
    ASSERT_TRUE(maybe_x_request_id_resp.has_value());
    EXPECT_EQ(maybe_x_request_id.value(), maybe_x_request_id_resp.value());

    EXPECT_TRUE(response->complete());
    EXPECT_EQ("200", response->headers().getStatusValue());
    EXPECT_TRUE(upstream_request_->complete());
    EXPECT_EQ(0, upstream_request_->bodyLength());
    cleanupUpstreamAndDownstream();
  }

  bool initialized_ = false;
};

INSTANTIATE_TEST_SUITE_P(IpVersions, CiliumIntegrationTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()));

class HostMapTest : public CiliumHttpIntegrationTest {
public:
  HostMapTest()
      : CiliumHttpIntegrationTest(fmt::format(
            fmt::runtime(TestEnvironment::substitute(cilium_proxy_config_fmt, GetParam())),
            "true")) {}

  std::string testPolicyFmt() override { return "version_info: \"0\""; }

  void invalidHostMap(const std::string& config, const char* exmsg) {
    std::string path = TestEnvironment::writeStringToFileForTest("host_map_fail.yaml", config);
    envoy::service::discovery::v3::DiscoveryResponse message;
    Cilium::PolicyHostDecoder host_decoder;
    envoy::config::core::v3::ConfigSource config_source;
    config_source.mutable_path_config_source()->set_path(path);

    THROW_IF_NOT_OK(MessageUtil::loadFromFile(
        path, message, ProtobufMessage::getNullValidationVisitor(), *api_.get()));
    Envoy::Cilium::PolicyHostMap hmap(factory_context_.serverFactoryContext(), config_source,
                                      false);
    const auto decoded_resources =
        THROW_OR_RETURN_VALUE(Config::DecodedResourcesWrapper::create(
                                  host_decoder, message.resources(), message.version_info()),
                              std::unique_ptr<Config::DecodedResourcesWrapper>);

    EXPECT_THROW_WITH_MESSAGE(
        EXPECT_TRUE(hmap.onConfigUpdate(decoded_resources->refvec_, message.version_info()).ok()),
        EnvoyException, exmsg);
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, HostMapTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()));

TEST_P(HostMapTest, HostMapValid) {
  std::string config = R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 173
  host_addresses: [ "192.168.0.1", "f00d::1" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 1
  host_addresses: [ "127.0.0.1/32", "::1/128" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "127.0.0.0/8", "beef::/63" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 12
  host_addresses: [ "0.0.0.0/0", "::/0" ]
)EOF";

  std::string path = TestEnvironment::writeStringToFileForTest("host_map_success.yaml", config);
  envoy::service::discovery::v3::DiscoveryResponse message;
  Cilium::PolicyHostDecoder host_decoder;
  envoy::config::core::v3::ConfigSource config_source;
  config_source.mutable_path_config_source()->set_path(path);

  THROW_IF_NOT_OK(MessageUtil::loadFromFile(
      path, message, ProtobufMessage::getNullValidationVisitor(), *api_.get()));
  auto hmap = std::make_shared<Envoy::Cilium::PolicyHostMap>(
      factory_context_.serverFactoryContext(), config_source, false);
  const auto decoded_resources =
      THROW_OR_RETURN_VALUE(Config::DecodedResourcesWrapper::create(
                                host_decoder, message.resources(), message.version_info()),
                            std::unique_ptr<Config::DecodedResourcesWrapper>);

  EXPECT_TRUE(hmap->onConfigUpdate(decoded_resources->refvec_, message.version_info()).ok());

  EXPECT_EQ(hmap->resolve(Network::Address::Ipv4Instance("192.168.0.1").ip()), 173);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv4Instance("192.168.0.0").ip()), 12);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv4Instance("192.168.0.2").ip()), 12);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv4Instance("127.0.0.1").ip()), 1);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv4Instance("127.0.0.2").ip()), 11);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv4Instance("126.0.0.2").ip()), 12);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv4Instance("128.0.0.0").ip()), 12);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv6Instance("::1").ip()), 1);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv6Instance("::").ip()), 12);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv6Instance("f00d::1").ip()), 173);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv6Instance("f00d::").ip()), 12);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv6Instance("beef::1.2.3.4").ip()), 11);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv6Instance("beef:0:0:1::").ip()), 11);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv6Instance("beef:0:0:1::42").ip()), 11);
  EXPECT_EQ(hmap->resolve(Network::Address::Ipv6Instance("beef:0:0:2::").ip()), 12);
}

TEST_P(HostMapTest, HostMapInvalidNonCIDRBits) {
  if (GetParam() == Network::Address::IpVersion::v4) {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "127.0.0.1/32", "127.0.0.1/31" ]
)EOF",
                   "NetworkPolicyHosts: Non-prefix bits set in '127.0.0.1/31'");
  } else {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "::1/128", "::1/63" ]
)EOF",
                   "NetworkPolicyHosts: Non-prefix bits set in '::1/63'");
  }
}

TEST_P(HostMapTest, HostMapInvalidPrefixLengths) {
  if (GetParam() == Network::Address::IpVersion::v4) {
    invalidHostMap(
        R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "127.0.0.1", "127.0.0.0/8", "127.0.0.1/33" ]
)EOF",
        "NetworkPolicyHosts: Invalid prefix length in '127.0.0.1/33'");
  } else {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "::1/128", "f00f::/65", "::3/129" ]
)EOF",
                   "NetworkPolicyHosts: Invalid prefix length in '::3/129'");
  }
}

TEST_P(HostMapTest, HostMapInvalidPrefixLengths2) {
  if (GetParam() == Network::Address::IpVersion::v4) {
    invalidHostMap(
        R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "127.0.0.1", "127.0.0.0/8", "127.0.0.1/32a" ]
)EOF",
        "NetworkPolicyHosts: Invalid prefix length in '127.0.0.1/32a'");
  } else {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "::1/128", "f00f::/65", "::3/" ]
)EOF",
                   "NetworkPolicyHosts: Invalid prefix length in '::3/'");
  }
}

TEST_P(HostMapTest, HostMapInvalidPrefixLengths3) {
  if (GetParam() == Network::Address::IpVersion::v4) {
    invalidHostMap(
        R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "127.0.0.1", "127.0.0.0/8", "127.0.0.1/ 32" ]
)EOF",
        "NetworkPolicyHosts: Invalid prefix length in '127.0.0.1/ 32'");
  } else {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "::1/128", "f00f::/65", "::3/128 " ]
)EOF",
                   "NetworkPolicyHosts: Invalid prefix length in '::3/128 '");
  }
}

TEST_P(HostMapTest, HostMapDuplicateEntry) {
  if (GetParam() == Network::Address::IpVersion::v4) {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "127.0.0.0/16", "127.0.0.1/32", "127.0.0.1" ]
)EOF",
                   "NetworkPolicyHosts: Duplicate host entry '127.0.0.1' for "
                   "policy 11, already mapped to 11");
  } else {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "::1/128", "f00f::/65", "::1" ]
)EOF",
                   "NetworkPolicyHosts: Duplicate host entry '::1' for policy "
                   "11, already mapped to 11");
  }
}

TEST_P(HostMapTest, HostMapDuplicateEntry2) {
  if (GetParam() == Network::Address::IpVersion::v4) {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "127.0.0.0/16", "127.0.0.1/32" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 12
  host_addresses: [ "127.0.0.0/8", "127.0.0.1" ]
)EOF",
                   "NetworkPolicyHosts: Duplicate host entry '127.0.0.1' for "
                   "policy 12, already mapped to 11");
  } else {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "::1/128", "f00f::/65" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 12
  host_addresses: [ "f00f::/16", "::1" ]
)EOF",
                   "NetworkPolicyHosts: Duplicate host entry '::1' for policy "
                   "12, already mapped to 11");
  }
}

TEST_P(HostMapTest, HostMapInvalidAddress) {
  if (GetParam() == Network::Address::IpVersion::v4) {
    invalidHostMap(
        R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "127.0.0.0/16", "127.0.0.1/32", "255.256.0.0" ]
)EOF",
        "NetworkPolicyHosts: Invalid host entry '255.256.0.0' for policy 11");
  } else {
    invalidHostMap(
        R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "::1/128", "f00f::/65", "fOOd::1" ]
)EOF",
        "NetworkPolicyHosts: Invalid host entry 'fOOd::1' for policy 11");
  }
}

TEST_P(HostMapTest, HostMapInvalidAddress2) {
  if (GetParam() == Network::Address::IpVersion::v4) {
    invalidHostMap(
        R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "127.0.0.0/16", "127.0.0.1/32", "255.255.0.0 " ]
)EOF",
        "NetworkPolicyHosts: Invalid host entry '255.255.0.0 ' for policy 11");
  } else {
    invalidHostMap(
        R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "::1/128", "f00f::/65", "f00d:: 1" ]
)EOF",
        "NetworkPolicyHosts: Invalid host entry 'f00d:: 1' for policy 11");
  }
}

TEST_P(HostMapTest, HostMapInvalidDefaults) {
  if (GetParam() == Network::Address::IpVersion::v4) {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "0.0.0.0/0", "128.0.0.0/0" ]
)EOF",
                   "NetworkPolicyHosts: Non-prefix bits set in '128.0.0.0/0'");
  } else {
    invalidHostMap(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 11
  host_addresses: [ "::/0", "8000::/0" ]
)EOF",
                   "NetworkPolicyHosts: Non-prefix bits set in '8000::/0'");
  }
}

TEST_P(CiliumIntegrationTest, DeniedPathPrefix) {
  denied({{":method", "GET"}, {":path", "/prefix"}, {":authority", "host"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    return http.missing_headers_size() == 0 && http.rejected_headers_size() == 0;
  }));
}

TEST_P(CiliumIntegrationTest, AllowedPathPrefix) {
  accepted({{":method", "GET"},
            {":path", "/allowed"},
            {":authority", "host"},
            {"bearer-token", "d4ef0f5011f163ac"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& missing = http.missing_headers();
    return http.missing_headers_size() == 1 && hasHeader(missing, "header42") &&
           http.rejected_headers_size() == 0 && !hasHeader(http.headers(), "header42");
  }));
}

TEST_P(CiliumIntegrationTest, AllowedPathPrefixWrongHeader) {
  accepted({{":method", "GET"},
            {":path", "/allowed"},
            {":authority", "host"},
            {"bearer-token", "wrong-value"},
            {"x-envoy-original-dst-host", "1.1.1.1:9999"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& rejected = http.rejected_headers();
    const auto& missing = http.missing_headers();
    return http.rejected_headers_size() == 1 && hasHeader(rejected, "bearer-token", "[redacted]") &&
           http.missing_headers_size() == 2 && hasHeader(missing, "header42") &&
           hasHeader(missing, "bearer-token", "[redacted]") &&
           // Check that logged headers have the replaced value
           hasHeader(http.headers(), "bearer-token", "d4ef0f5011f163ac") &&
           !hasHeader(http.headers(), "header42");
  }));
}

TEST_P(CiliumIntegrationTest, MultipleRequests) {
  // 1st request
  accepted({{":method", "GET"},
            {":path", "/allowed"},
            {":authority", "host"},
            {"bearer-token", "d4ef0f5011f163ac"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& missing = http.missing_headers();
    return http.missing_headers_size() == 1 && hasHeader(missing, "header42") &&
           http.rejected_headers_size() == 0 && !hasHeader(http.headers(), "header42");
  }));

  // 2nd request
  accepted({{":method", "GET"},
            {":path", "/allowed"},
            {":authority", "host"},
            {"bearer-token", "wrong-value"},
            {"x-envoy-original-dst-host", "1.1.1.1:9999"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& rejected = http.rejected_headers();
    const auto& missing = http.missing_headers();
    return http.rejected_headers_size() == 1 && hasHeader(rejected, "bearer-token", "[redacted]") &&
           http.missing_headers_size() == 2 && hasHeader(missing, "header42") &&
           hasHeader(missing, "bearer-token", "[redacted]") &&
           // Check that logged headers have the replaced value
           hasHeader(http.headers(), "bearer-token", "d4ef0f5011f163ac") &&
           !hasHeader(http.headers(), "header42");
  }));
}

TEST_P(CiliumIntegrationTest, AllowedPathRegex) {
  accepted({{":method", "GET"}, {":path", "/maybe/public"}, {":authority", "host"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    return http.rejected_headers_size() == 0 && http.missing_headers_size() == 0;
  }));
}

TEST_P(CiliumIntegrationTest, AllowedPathRegexDeleteHeader) {
  accepted({{":method", "GET"},
            {":path", "/maybe/public"},
            {":authority", "host"},
            {"User-Agent", "test"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& rejected = http.rejected_headers();
    return http.missing_headers_size() == 0 && http.rejected_headers_size() == 1 &&
           hasHeader(rejected, "user-agent", "test") && !hasHeader(http.headers(), "User-Agent");
  }));
}

TEST_P(CiliumIntegrationTest, AllowedHostRegexDeleteHeader) {
  accepted({{":method", "GET"},
            {":path", "/maybe/private"},
            {":authority", "hostREGEXname"},
            {"header42", "test"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& rejected = http.rejected_headers();
    return http.missing_headers_size() == 0 && http.rejected_headers_size() == 1 &&
           hasHeader(rejected, "header42", "test") &&
           !hasHeader(http.headers(), "header42", "test");
  }));
}

TEST_P(CiliumIntegrationTest, DeniedPath) {
  denied({{":method", "GET"}, {":path", "/maybe/private"}, {":authority", "host"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    return http.missing_headers_size() == 0 && http.rejected_headers_size() == 0;
  }));
}

TEST_P(CiliumIntegrationTest, AllowedHostString) {
  accepted({{":method", "GET"}, {":path", "/maybe/private"}, {":authority", "allowedHOST"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& missing = http.missing_headers();
    return http.missing_headers_size() == 2 && hasHeader(missing, "header2", "value2") &&
           hasHeader(missing, "header42") && http.rejected_headers_size() == 0 &&
           !hasHeader(http.headers(), "header42") && hasHeader(http.headers(), "header2", "value2");
  }));
}

TEST_P(CiliumIntegrationTest, AllowedReplaced) {
  accepted({{":method", "GET"}, {":path", "/allowed"}, {":authority", "allowedHOST"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& missing = http.missing_headers();
    return http.missing_headers_size() == 3 && hasHeader(missing, "bearer-token", "[redacted]") &&
           hasHeader(missing, "header2", "value2") && hasHeader(missing, "header42") &&
           http.rejected_headers_size() == 0 && !hasHeader(http.headers(), "header42") &&
           hasHeader(http.headers(), "header2", "value2") &&
           hasHeader(http.headers(), "bearer-token", "d4ef0f5011f163ac");
  }));
}

TEST_P(CiliumIntegrationTest, Denied42) {
  denied({{":method", "GET"},
          {":path", "/allowed"},
          {":authority", "host"},
          {"header42", "anything"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& missing = http.missing_headers();
    const auto& rejected = http.rejected_headers();
    return http.rejected_headers_size() == 1 && hasHeader(rejected, "header42") &&
           http.missing_headers_size() == 1 && hasHeader(missing, "bearer-token", "[redacted]") &&
           hasHeader(http.headers(), "header42") &&
           hasHeader(http.headers(), "bearer-token", "d4ef0f5011f163ac");
  }));
}

TEST_P(CiliumIntegrationTest, AllowedReplacedAndDeleted) {
  accepted({{":method", "GET"},
            {":path", "/allowed"},
            {":authority", "allowedHOST"},
            {"header42", "anything"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& missing = http.missing_headers();
    const auto& rejected = http.rejected_headers();
    return http.rejected_headers_size() == 1 && hasHeader(rejected, "header42") &&
           http.missing_headers_size() == 2 && hasHeader(missing, "bearer-token", "[redacted]") &&
           hasHeader(missing, "header2", "value2") && !hasHeader(http.headers(), "header42") &&
           hasHeader(http.headers(), "header2", "value2") &&
           hasHeader(http.headers(), "bearer-token", "d4ef0f5011f163ac");
  }));
}

TEST_P(CiliumIntegrationTest, AllowedHostRegex) {
  accepted({{":method", "GET"}, {":path", "/maybe/private"}, {":authority", "hostREGEXname"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    return http.missing_headers_size() == 0 && http.rejected_headers_size() == 0;
  }));
}

TEST_P(CiliumIntegrationTest, DeniedMethod) {
  denied({{":method", "POST"}, {":path", "/maybe/private"}, {":authority", "host"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    return http.missing_headers_size() == 0 && http.rejected_headers_size() == 0;
  }));
}

TEST_P(CiliumIntegrationTest, AcceptedMethod) {
  accepted({{":method", "PUT"}, {":path", "/public/opinions"}, {":authority", "host"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    return http.missing_headers_size() == 0 && http.rejected_headers_size() == 0;
  }));
}

TEST_P(CiliumIntegrationTest, L3DeniedPath) {
  denied({{":method", "GET"}, {":path", "/only-2-allowed"}, {":authority", "host"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    return http.missing_headers_size() == 0 && http.rejected_headers_size() == 0;
  }));
}

class CiliumIntegrationPortTest : public CiliumIntegrationTest {
public:
  CiliumIntegrationPortTest() = default;

  std::string testPolicyFmt() override {
    return TestEnvironment::substitute(R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '{{ ntop_ip_loopback_address }}'
  endpoint_id: 3
  ingress_per_port_policies:
  - port: {0}
    rules:
    - remote_policies: [ 1 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/only-2-allowed'
  - port: {0}
    rules:
    - remote_policies: [ 1 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            safe_regex_match:
              google_re2: {{}}
              regex: '/also-2-allowed'
  egress_per_port_policies:
  - port: {0}
    rules:
    - remote_policies: [ 2 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/only-2-allowed'
)EOF",
                                       GetParam());
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, CiliumIntegrationPortTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()));

TEST_P(CiliumIntegrationPortTest, DuplicatePortAllowedPath) {
  accepted({{":method", "GET"}, {":path", "/only-2-allowed"}, {":authority", "host"}});
}

TEST_P(CiliumIntegrationPortTest, DuplicatePortAllowedPath2) {
  accepted({{":method", "GET"}, {":path", "/also-2-allowed"}, {":authority", "host"}});
}

class CiliumIntegrationPortRangeTest : public CiliumIntegrationTest {
public:
  CiliumIntegrationPortRangeTest() = default;

  std::string testPolicyFmt() override {
    return TestEnvironment::substitute(BASIC_POLICY_fmt + R"EOF(  - end_port: {0}
    rules:
    - remote_policies: [ 2 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            safe_regex_match:
              google_re2: {{}}
              regex: '/only-2-allowed'
)EOF",
                                       GetParam());
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, CiliumIntegrationPortRangeTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()));

TEST_P(CiliumIntegrationPortRangeTest, InvalidRange) {
  initialize();

  // This would normally be allowed, but since the policy fails, everything will
  // be rejected.
  codec_client_ = makeL3DeniedHttpConnection();
  ASSERT_TRUE(codec_client_->waitForDisconnect());
  cleanupUpstreamAndDownstream();
}

class CiliumIntegrationEgressTest : public CiliumIntegrationTest {
public:
  CiliumIntegrationEgressTest()
      : CiliumIntegrationTest(fmt::format(
            fmt::runtime(TestEnvironment::substitute(cilium_proxy_config_fmt, GetParam())),
            "false")) {
    host_map_config = EGRESS_HOST_MAP_CONFIG;
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, CiliumIntegrationEgressTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()));

TEST_P(CiliumIntegrationEgressTest, DeniedPathPrefix) {
  denied({{":method", "GET"}, {":path", "/prefix"}, {":authority", "host"}});
}

TEST_P(CiliumIntegrationEgressTest, AllowedPathPrefix) {
  accepted({{":method", "GET"}, {":path", "/allowed"}, {":authority", "host"}});
}

TEST_P(CiliumIntegrationEgressTest, AllowedPathRegex) {
  accepted({{":method", "GET"}, {":path", "/maybe/public"}, {":authority", "host"}});
}

TEST_P(CiliumIntegrationEgressTest, DeniedPath) {
  denied({{":method", "GET"}, {":path", "/maybe/private"}, {":authority", "host"}});
}

TEST_P(CiliumIntegrationEgressTest, AllowedHostString) {
  accepted({{":method", "GET"}, {":path", "/maybe/private"}, {":authority", "allowedHOST"}});
}

TEST_P(CiliumIntegrationEgressTest, AllowedHostRegex) {
  accepted({{":method", "GET"}, {":path", "/maybe/private"}, {":authority", "hostREGEXname"}});
}

TEST_P(CiliumIntegrationEgressTest, DeniedMethod) {
  denied({{":method", "POST"}, {":path", "/maybe/private"}, {":authority", "host"}});
}

TEST_P(CiliumIntegrationEgressTest, AcceptedMethod) {
  accepted({{":method", "PUT"}, {":path", "/public/opinions"}, {":authority", "host"}});
}

TEST_P(CiliumIntegrationEgressTest, L3DeniedPath) {
  denied({{":method", "GET"}, {":path", "/only-2-allowed"}, {":authority", "host"}});
}

// This policy has no HTTP rules, and allows all traffic to identity 42
const std::string L34_POLICY_fmt = R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '{{ ntop_ip_loopback_address }}'
  endpoint_id: 3
  egress_per_port_policies:
  - port: {0}
    end_port: {0}
    rules:
    - remote_policies: [ 42 ]
)EOF";

class CiliumIntegrationEgressL34Test : public CiliumIntegrationEgressTest {
public:
  CiliumIntegrationEgressL34Test() = default;

  std::string testPolicyFmt() override {
    return TestEnvironment::substitute(L34_POLICY_fmt, GetParam());
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, CiliumIntegrationEgressL34Test,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()));

TEST_P(CiliumIntegrationEgressL34Test, DeniedPathPrefix) {
  deniedL3({{":method", "GET"}, {":path", "/prefix"}, {":authority", "host"}});
}

TEST_P(CiliumIntegrationEgressL34Test, DeniedPathPrefix2) {
  deniedL3({{":method", "GET"}, {":path", "/allowed"}, {":authority", "host"}});
}

const std::string HEADER_ACTION_MISSING_SDS_POLICY_fmt = R"EOF(version_info: "1"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '{{ ntop_ip_loopback_address }}'
  endpoint_id: 3
  ingress_per_port_policies:
  - port: {0}
    rules:
    - remote_policies: [ 1 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/allowed2'
    - remote_policies: [ 42 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/only42'
)EOF";

const std::string HEADER_ACTION_MISSING_SDS_POLICY2_fmt = R"EOF(version_info: "2"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '{{ ntop_ip_loopback_address }}'
  endpoint_id: 3
  ingress_per_port_policies:
  - port: {0}
    rules:
    - remote_policies: [ 1 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/allowed'
          header_matches:
          - name: 'header42'
            match_action: FAIL_ON_MATCH
            mismatch_action: CONTINUE_ON_MISMATCH
          - name: 'bearer-token'
            value_sds_secret: 'nonexisting-sds-secret'
            mismatch_action: REPLACE_ON_MISMATCH
)EOF";

class SDSIntegrationTest : public CiliumIntegrationTest {
public:
  SDSIntegrationTest() {
    // switch back to SDS secrets so that we can test with a missing secret.
    // File based secret fails if the file does not exist, while SDS should allow for secret to be
    // created in future.
    Cilium::resetSDSConfigFunc();

    host_map_config = R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 42
  host_addresses: [ "192.168.1.1", "f00d::1:1" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 1
  host_addresses: [ "127.0.0.0/8", "::/104" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 2
  host_addresses: [ "0.0.0.0/0", "::/0" ]
)EOF";
  }

  std::string testPolicyFmt2() {
    return TestEnvironment::substitute(HEADER_ACTION_MISSING_SDS_POLICY2_fmt, GetParam());
  }

  std::string testPolicyFmt() override {
    return TestEnvironment::substitute(HEADER_ACTION_MISSING_SDS_POLICY_fmt, GetParam());
  }

  std::vector<std::pair<std::string, std::string>> testSecrets() override {
    return std::vector<std::pair<std::string, std::string>>{}; // No secrets
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, SDSIntegrationTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()));

TEST_P(SDSIntegrationTest, TestDeniedL3) {
  denied({{":method", "GET"}, {":path", "/only42"}, {":authority", "host"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry& entry) {
    auto source_ip = Network::Utility::parseInternetAddressAndPortNoThrow(entry.source_address())
                         ->ip()
                         ->addressAsString();
    const auto& http = entry.http();
    ENVOY_LOG_MISC(info, "Access Log entry: {}", entry.DebugString());

    return http.rejected_headers_size() == 0 && http.missing_headers_size() == 0 &&
           entry.source_security_id() == 1 &&
           source_ip == ((GetParam() == Network::Address::IpVersion::v4) ? "127.0.0.1" : "::1");
  }));
}

TEST_P(SDSIntegrationTest, TestDeniedL3SpoofedXFF) {
  denied({{":method", "GET"},
          {":path", "/only42"},
          {":authority", "host"},
          {"x-forwarded-for", "192.168.1.1"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry& entry) {
    auto source_ip = Network::Utility::parseInternetAddressAndPortNoThrow(entry.source_address())
                         ->ip()
                         ->addressAsString();
    const auto& http = entry.http();

    ENVOY_LOG_MISC(info, "Access Log entry: {}", entry.DebugString());

    return http.rejected_headers_size() == 0 && http.missing_headers_size() == 0 &&
           entry.source_security_id() == 1 &&
           source_ip == ((GetParam() == Network::Address::IpVersion::v4) ? "127.0.0.1" : "::1");
  }));
}

TEST_P(SDSIntegrationTest, TestMissingSDSSecretOnUpdate) {
  accepted({{":method", "GET"}, {":path", "/allowed2"}, {":authority", "host"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();

    ENVOY_LOG_MISC(info, "Access Log entry: {}", entry.DebugString());

    return http.rejected_headers_size() == 0 && http.missing_headers_size() == 0;
  }));

  // Update policy that still has the missing secret
  auto port = fake_upstreams_[0]->localAddress()->ip()->port();
  auto config = fmt::format(fmt::runtime(testPolicyFmt2()), port);
  std::string temp_path =
      TestEnvironment::writeStringToFileForTest("network_policy_tmp.yaml", config);
  std::string backup_path = policy_path + ".backup";
  TestEnvironment::renameFile(policy_path, backup_path);
  TestEnvironment::renameFile(temp_path, policy_path);
  ENVOY_LOG_MISC(debug,
                 "Updating Cilium Network Policy from file \'{}\'->\'{}\' instead "
                 "of using gRPC",
                 temp_path, policy_path);

  // Reduce flakiness by allowing some time for the policy to be updated before the following test
  absl::SleepFor(absl::Milliseconds(100));

  // 2nd round, on updated policy
  denied({{":method", "GET"}, {":path", "/allowed"}, {":authority", "host"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    const auto& missing = http.missing_headers();

    ENVOY_LOG_MISC(info, "Access Log entry: {}", entry.DebugString());

    return http.rejected_headers_size() == 0 && http.missing_headers_size() == 1 &&
           hasHeader(missing, "header42");
  }));

  // 3rd round back to the initial policy
  TestEnvironment::renameFile(backup_path, policy_path);
  ENVOY_LOG_MISC(debug,
                 "Updating Cilium Network Policy from file \'{}\'->\'{}\' instead "
                 "of using gRPC",
                 backup_path, policy_path);

  // Reduce flakiness by allowing some time for the policy to be updated before the following test
  absl::SleepFor(absl::Milliseconds(100));

  denied({{":method", "GET"}, {":path", "/allowed"}, {":authority", "host"}});

  // Validate that missing headers are access logged correctly
  EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();

    ENVOY_LOG_MISC(info, "Access Log entry: {}", entry.DebugString());

    return http.rejected_headers_size() == 0 && http.missing_headers_size() == 0;
  }));
}

// params: destination port number
const std::string HTTP_TRANSPARENCY_POLICY_fmt = R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '{{ ntop_ip_loopback_address }}'
  endpoint_id: 3
  ingress_per_port_policies: &policies
  - port: {0}
    rules:
    - remote_policies: [ 1 ]
      http_rules:
        http_rules:
        - headers:
          - name: ':path'
            exact_match: '/allowed'
        - headers:
          - name: ':path'
            exact_match: '/edited'
          header_matches:
          - name: 'x-forwarded-proto'
            value: 'https'
            mismatch_action: REPLACE_ON_MISMATCH
          - name: 'x-envoy-external-address'
            value: '192.0.2.1'
            mismatch_action: ADD_ON_MISMATCH
  egress_per_port_policies: *policies
)EOF";

const std::string UuidPattern =
    "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";

using ::cilium::TestBpfMetadata;

class HttpTransparencyIntegrationTest : public CiliumIntegrationTest {
public:
  HttpTransparencyIntegrationTest() { host_map_config = EGRESS_HOST_MAP_CONFIG; }

  std::string testPolicyFmt() override {
    return TestEnvironment::substitute(HTTP_TRANSPARENCY_POLICY_fmt, GetParam());
  }

  void configure(TestBpfMetadata::HttpTransparency mode, bool is_ingress = true, int listener = 0) {
    config_helper_.addConfigModifier([=](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      editBpfMetadata(bootstrap, listener, [=](TestBpfMetadata& config) {
        config.set_is_ingress(is_ingress);
        config.set_http_transparency(mode);
      });
    });
  }

  void configureHcm(const std::function<void(ConfigHelper::HttpConnectionManager&)>& edit) {
    config_helper_.addFilterConfigModifier<ConfigHelper::HttpConnectionManager>(
        "envoy.http_connection_manager", [edit](Protobuf::Message& hcm) {
          edit(dynamic_cast<ConfigHelper::HttpConnectionManager&>(hcm));
        });
  }

  void forwardPreserved(const Http::TestRequestHeaderMapImpl& request) {
    expectPreserved(request, forward(request));
  }

  const Http::RequestHeaderMap& forwardRewritten(const Http::TestRequestHeaderMapImpl& request) {
    const auto& upstream = forward(request);
    expectRewritten(request, upstream, Network::Test::getLoopbackAddressString(GetParam()));
    return upstream;
  }

  std::string forwardGeneratingRequestId(Http::TestRequestHeaderMapImpl request) {
    const auto& upstream = forward(request);
    const std::string request_id(upstream.getRequestIdValue());

    EXPECT_THAT(request_id, testing::MatchesRegex(UuidPattern));
    request.setRequestId(request_id);
    expectPreserved(request, upstream);
    return request_id;
  }

  void expectGeneratedRequestId(const Http::TestRequestHeaderMapImpl& request) {
    const auto request_id = forwardGeneratingRequestId(request);
    const auto has_request_id = [&request_id](const ::cilium::LogEntry& entry) {
      return getHeader(entry.http().headers(), "x-request-id") == request_id;
    };

    EXPECT_TRUE(expectAccessLogRequestTo(has_request_id));
    EXPECT_TRUE(expectAccessLogResponseTo(has_request_id));
  }

  void expectPolicyHeaderEditsWin() {
    auto request = bareRequest("/edited");
    request.setForwardedProto("http");
    const auto& upstream = forward(request);

    EXPECT_EQ("https", upstream.getForwardedProtoValue());
    EXPECT_EQ("192.0.2.1", upstream.getEnvoyExternalAddressValue());
  }

  static Http::TestRequestHeaderMapImpl requestWithoutId() {
    auto request = forwardedRequest("/allowed");
    request.removeRequestId();
    return request;
  }

  static Http::TestRequestHeaderMapImpl requestWithEmptyId() {
    auto request = forwardedRequest("/allowed");
    request.setRequestId("");
    return request;
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, HttpTransparencyIntegrationTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()));

TEST_P(HttpTransparencyIntegrationTest, FullIngressPreservesForwardingHeaders) {
  configure(TestBpfMetadata::FULL);
  forwardPreserved(forwardedRequest("/allowed"));
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    const auto& http = entry.http();
    return http.scheme() == "https" &&
           hasHeader(http.headers(), "x-envoy-external-address", "198.51.100.7") &&
           hasHeader(http.headers(), "x-envoy-internal", "true") &&
           hasHeader(http.headers(), "x-forwarded-for", "203.0.113.9, 198.51.100.7") &&
           hasHeader(http.headers(), "x-request-id", "client-request-id") &&
           !hasHeader(http.headers(), StashHeader.get());
  }));
}

TEST_P(HttpTransparencyIntegrationTest, FullIngressKeepsAbsentHeadersAbsent) {
  configure(TestBpfMetadata::FULL);
  forwardPreserved(bareRequest("/allowed"));
  EXPECT_TRUE(expectAccessLogRequestTo(
      [](const ::cilium::LogEntry& entry) { return entry.http().scheme().empty(); }));
}

TEST_P(HttpTransparencyIntegrationTest, FullIngressPassesEmptyRequestId) {
  configure(TestBpfMetadata::FULL);
  forwardPreserved(requestWithEmptyId());
}

TEST_P(HttpTransparencyIntegrationTest, FullIngressPolicyHeaderEditsWin) {
  configure(TestBpfMetadata::FULL);
  expectPolicyHeaderEditsWin();
}

TEST_P(HttpTransparencyIntegrationTest, FullIngressDropsClientStash) {
  configure(TestBpfMetadata::FULL);
  auto request = bareRequest("/allowed");
  request.addCopy(StashHeader, "-4:true---");
  forwardPreserved(request);
}

TEST_P(HttpTransparencyIntegrationTest, FullIngressDeniedRequest) {
  configure(TestBpfMetadata::FULL);
  initialize();
  codec_client_ = makeHttpConnection(lookupPort("http"));
  auto response = codec_client_->makeHeaderOnlyRequest(forwardedRequest("/denied"));
  ASSERT_TRUE(response->waitForEndStream());

  EXPECT_EQ("403", response->headers().getStatusValue());
  EXPECT_TRUE(expectAccessLogDeniedTo([](const ::cilium::LogEntry& entry) {
    const auto& headers = entry.http().headers();
    return hasHeader(headers, "x-envoy-internal", "true") &&
           hasHeader(headers, "x-request-id", "client-request-id") &&
           !hasHeader(headers, StashHeader.get());
  }));
  EXPECT_TRUE(expectAccessLogResponseTo([](const ::cilium::LogEntry& entry) {
    return entry.http().status() == 403 && !hasHeader(entry.http().headers(), StashHeader.get());
  }));
}

TEST_P(HttpTransparencyIntegrationTest, FullEgressPreservesForwardingHeaders) {
  configure(TestBpfMetadata::FULL, false);
  forwardPreserved(forwardedRequest("/allowed"));
}

TEST_P(HttpTransparencyIntegrationTest, FullEgressKeepsAbsentHeadersAbsent) {
  configure(TestBpfMetadata::FULL, false);
  forwardPreserved(bareRequest("/allowed"));
}

TEST_P(HttpTransparencyIntegrationTest, FullEgressPolicyHeaderEditsWin) {
  configure(TestBpfMetadata::FULL, false);
  expectPolicyHeaderEditsWin();
}

TEST_P(HttpTransparencyIntegrationTest, NoneRewritesForwardingHeaders) {
  auto request = forwardedRequest("/allowed");
  request.addCopy(StashHeader, "-4:true---");
  const auto& upstream = forwardRewritten(request);

  EXPECT_EQ("-4:true---", upstream.get(StashHeader)[0]->value().getStringView());
}

TEST_P(HttpTransparencyIntegrationTest, NoneAddsForwardingHeaders) {
  forwardRewritten(bareRequest("/allowed"));
}

TEST_P(HttpTransparencyIntegrationTest, FullWithoutCaptureRewritesForwardingHeaders) {
  configure(TestBpfMetadata::FULL);
  configureHcm([](auto& hcm) { hcm.clear_early_header_mutation_extensions(); });
  auto request = forwardedRequest("/allowed");
  request.addCopy(StashHeader, "-4:true---");
  const auto& upstream = forwardRewritten(request);

  EXPECT_TRUE(upstream.get(StashHeader).empty());
}

TEST_P(HttpTransparencyIntegrationTest, TraceIngressPreservesForwardingHeaders) {
  configure(TestBpfMetadata::TRACE);
  forwardPreserved(forwardedRequest("/allowed"));
  EXPECT_TRUE(expectAccessLogRequestTo([](const ::cilium::LogEntry& entry) {
    return getHeader(entry.http().headers(), "x-request-id") == "client-request-id";
  }));
}

TEST_P(HttpTransparencyIntegrationTest, TraceIngressGeneratesMissingRequestId) {
  configure(TestBpfMetadata::TRACE);
  expectGeneratedRequestId(requestWithoutId());
}

TEST_P(HttpTransparencyIntegrationTest, TraceIngressGeneratesEmptyRequestId) {
  configure(TestBpfMetadata::TRACE);
  expectGeneratedRequestId(requestWithEmptyId());
}

TEST_P(HttpTransparencyIntegrationTest, TraceEgressPreservesForwardingHeaders) {
  configure(TestBpfMetadata::TRACE, false);
  forwardPreserved(forwardedRequest("/allowed"));
}

TEST_P(HttpTransparencyIntegrationTest, TraceEgressGeneratesMissingRequestId) {
  configure(TestBpfMetadata::TRACE, false);
  expectGeneratedRequestId(requestWithoutId());
}

TEST_P(HttpTransparencyIntegrationTest, TraceGeneratesMissingRequestIdWhenHcmDoesNot) {
  configure(TestBpfMetadata::TRACE);
  configureHcm([](auto& hcm) { hcm.mutable_generate_request_id()->set_value(false); });
  expectGeneratedRequestId(requestWithoutId());
}

TEST_P(HttpTransparencyIntegrationTest, TraceGeneratesEmptyRequestIdWhenHcmDoesNot) {
  configure(TestBpfMetadata::TRACE);
  configureHcm([](auto& hcm) { hcm.mutable_generate_request_id()->set_value(false); });
  expectGeneratedRequestId(requestWithEmptyId());
}

//  Routes the "http" egress listener to a second, ingress policy listener.
class HttpTransparencyTwoHopTest : public HttpTransparencyIntegrationTest {
public:
  HttpTransparencyTwoHopTest() {
    auto [address, socket] =
        Network::Test::bindFreeLoopbackPort(GetParam(), Network::Socket::Type::Stream, true);
    ingress_listener_socket_ = std::move(socket);
    config_helper_.addConfigModifier([address = address](
                                         envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      const auto& ip = *address->ip();
      auto* resources = bootstrap.mutable_static_resources();
      auto* cluster = resources->add_clusters();
      *cluster = ConfigHelper::buildStaticCluster("ingress-hop", ip.port(), ip.addressAsString());
      cluster->clear_typed_extension_protocol_options(); // Use HTTP/1.
      auto* ingress = resources->add_listeners();
      *ingress = resources->listeners(0);
      ingress->set_name("ingress");
      ingress->mutable_address()->mutable_socket_address()->set_port_value(ip.port());
    });
    configureHcm([](auto& hcm) {
      hcm.mutable_route_config()
          ->mutable_virtual_hosts(0)
          ->mutable_routes(0)
          ->mutable_route()
          ->set_cluster("ingress-hop");
    });
  }

  void configureHops(TestBpfMetadata::HttpTransparency egress,
                     TestBpfMetadata::HttpTransparency ingress) {
    configure(egress, false, 0);
    configure(ingress, true, 1);
  }

  void initialize() override {
    HttpTransparencyIntegrationTest::initialize();
    ingress_listener_socket_.reset();
  }

  std::optional<std::string> egressRequestId() { return loggedRequestId(false); }
  std::optional<std::string> ingressRequestId() { return loggedRequestId(true); }

  void expectRequestIdAtBothHops(const std::string& request_id) {
    EXPECT_EQ(request_id, egressRequestId());
    EXPECT_EQ(request_id, ingressRequestId());
  }

private:
  std::optional<std::string> loggedRequestId(bool ingress) {
    const auto entry = accessLogServer_.waitForMessage([ingress](const ::cilium::LogEntry& entry) {
      return entry.entry_type() == ::cilium::EntryType::Request && entry.is_ingress() == ingress;
    });
    EXPECT_TRUE(entry.has_value()) << (ingress ? "ingress" : "egress") << " hop logged no request";
    return entry.has_value() ? getHeader(entry->http().headers(), "x-request-id") : std::nullopt;
  }

  Network::SocketPtr ingress_listener_socket_;
};

INSTANTIATE_TEST_SUITE_P(IpVersions, HttpTransparencyTwoHopTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()));

TEST_P(HttpTransparencyTwoHopTest, NoneRewritesForwardingHeaders) {
  configureHops(TestBpfMetadata::NONE, TestBpfMetadata::NONE);
  const auto& upstream = forwardRewritten(forwardedRequest("/allowed"));

  EXPECT_TRUE(upstream.get(StashHeader).empty());
  EXPECT_THAT(egressRequestId(), testing::Optional(testing::Ne(upstream.getRequestIdValue())));
  EXPECT_EQ(ingressRequestId(), upstream.getRequestIdValue());
}

TEST_P(HttpTransparencyTwoHopTest, NoneAddsForwardingHeaders) {
  configureHops(TestBpfMetadata::NONE, TestBpfMetadata::NONE);
  const auto& upstream = forwardRewritten(bareRequest("/allowed"));

  EXPECT_TRUE(upstream.get(StashHeader).empty());
  EXPECT_THAT(egressRequestId(), testing::Optional(testing::Ne(upstream.getRequestIdValue())));
  EXPECT_EQ(ingressRequestId(), upstream.getRequestIdValue());
}

TEST_P(HttpTransparencyTwoHopTest, TracePreservesForwardingHeaders) {
  configureHops(TestBpfMetadata::TRACE, TestBpfMetadata::TRACE);
  forwardPreserved(forwardedRequest("/allowed"));
  expectRequestIdAtBothHops("client-request-id");
}

TEST_P(HttpTransparencyTwoHopTest, TraceCarriesGeneratedMissingRequestId) {
  configureHops(TestBpfMetadata::TRACE, TestBpfMetadata::TRACE);
  expectRequestIdAtBothHops(forwardGeneratingRequestId(requestWithoutId()));
}

TEST_P(HttpTransparencyTwoHopTest, TraceCarriesGeneratedEmptyRequestId) {
  configureHops(TestBpfMetadata::TRACE, TestBpfMetadata::TRACE);
  expectRequestIdAtBothHops(forwardGeneratingRequestId(requestWithEmptyId()));
}

TEST_P(HttpTransparencyTwoHopTest, TraceKeepsAbsentHeadersAbsent) {
  configureHops(TestBpfMetadata::TRACE, TestBpfMetadata::TRACE);
  expectRequestIdAtBothHops(forwardGeneratingRequestId(bareRequest("/allowed")));
}

TEST_P(HttpTransparencyTwoHopTest, FullPreservesForwardingHeaders) {
  configureHops(TestBpfMetadata::FULL, TestBpfMetadata::FULL);
  forwardPreserved(forwardedRequest("/allowed"));
  expectRequestIdAtBothHops("client-request-id");
}

TEST_P(HttpTransparencyTwoHopTest, FullKeepsAbsentHeadersAbsent) {
  configureHops(TestBpfMetadata::FULL, TestBpfMetadata::FULL);
  forwardPreserved(bareRequest("/allowed"));
  EXPECT_EQ(std::nullopt, egressRequestId());
  EXPECT_EQ(std::nullopt, ingressRequestId());
}

TEST_P(HttpTransparencyTwoHopTest, FullPassesEmptyRequestId) {
  configureHops(TestBpfMetadata::FULL, TestBpfMetadata::FULL);
  forwardPreserved(requestWithEmptyId());
}

TEST_P(HttpTransparencyTwoHopTest, NoneThenTraceKeepsFirstHopRewrite) {
  configureHops(TestBpfMetadata::NONE, TestBpfMetadata::TRACE);
  const auto& upstream = forwardRewritten(forwardedRequest("/allowed"));

  EXPECT_TRUE(upstream.get(StashHeader).empty());
  expectRequestIdAtBothHops(std::string(upstream.getRequestIdValue()));
}

TEST_P(HttpTransparencyTwoHopTest, TraceThenNoneSecondHopRewrites) {
  configureHops(TestBpfMetadata::TRACE, TestBpfMetadata::NONE);
  const auto& upstream = forwardRewritten(forwardedRequest("/allowed"));

  EXPECT_TRUE(upstream.get(StashHeader).empty());
  EXPECT_EQ("client-request-id", egressRequestId());
  EXPECT_EQ(ingressRequestId(), upstream.getRequestIdValue());
}

TEST_P(HttpTransparencyTwoHopTest, TraceThenFullKeepsFirstHopRequestId) {
  configureHops(TestBpfMetadata::TRACE, TestBpfMetadata::FULL);
  expectRequestIdAtBothHops(forwardGeneratingRequestId(requestWithoutId()));
}

TEST_P(HttpTransparencyTwoHopTest, FullThenTraceGeneratesRequestIdAtSecondHop) {
  configureHops(TestBpfMetadata::FULL, TestBpfMetadata::TRACE);
  const auto request_id = forwardGeneratingRequestId(requestWithoutId());

  EXPECT_EQ(std::nullopt, egressRequestId());
  EXPECT_EQ(request_id, ingressRequestId());
}

} // namespace Envoy
