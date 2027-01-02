#include <gtest/gtest-param-test.h>
#include <gtest/gtest.h>

#include <string>

#include "test/integration/http_integration.h"
#include "test/test_common/environment.h"
#include "test/test_common/utility.h"

#include "absl/strings/str_cat.h"
#include "tests/bpf_metadata.h" // host_map_config
#include "tests/cilium_http_integration.h"

namespace Envoy {

// Regression coverage for Cilium issue #1735: LocalReplyConfig body rewrite
// (body_format / body_format_override with inline_string) generating null
// bytes (0x00) instead of the formatted text in the local reply body.
//
// The reported symptom could not be reproduced on this code base (see
// PR discussion), so these tests pin the expected behavior: local reply
// bodies configured via local_reply_config must contain the formatted text,
// and the content-length header must match the rewritten body.

// params: fake upstream port (used by the policy to allow egress traffic)
const std::string LOCAL_REPLY_POLICY_fmt = R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '{{ ntop_ip_loopback_address }}'
  endpoint_id: 3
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
            exact_match: '/missing'
)EOF";

// params: none
const std::string cilium_local_reply_config_fmt = R"EOF(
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
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        use_downstream_protocol_config: {{}}
        http_filters:
        - name: test_l7policy
          typed_config:
            "@type": type.googleapis.com/cilium.L7Policy
            access_log_path: "{{ test_udsdir }}/access_log.sock"
        - name: envoy.filters.http.upstream_codec
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.http.upstream_codec.v3.UpstreamCodec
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
        is_ingress: false
        is_l7lb: true
    filter_chains:
      filters:
      - name: cilium.network
        typed_config:
          "@type": type.googleapis.com/cilium.NetworkFilter
      - name: envoy.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: config_test
          codec_type: auto
          use_remote_address: true
          skip_xff_append: true
          upgrade_configs:
          - upgrade_type: websocket
          local_reply_config:
            mappers:
            - filter:
                status_code_filter:
                  comparison:
                    op: EQ
                    value:
                      default_value: 404
              body_format_override:
                text_format_source:
                  inline_string: 'Custom 404: %REQ(:path)% not found'
            body_format:
              text_format: 'Default error: %RESPONSE_CODE%'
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
                  prefix: "/allowed"
)EOF";

class CiliumLocalReplyIntegrationTest : public CiliumHttpIntegrationTest {
public:
  CiliumLocalReplyIntegrationTest()
      : CiliumHttpIntegrationTest(
            TestEnvironment::substitute(cilium_local_reply_config_fmt, GetParam())) {
    host_map_config = R"EOF(version_info: "0"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 173
  host_addresses: [ "192.168.0.1", "f00d::1" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 1
  host_addresses: [ "127.0.0.0/8", "::/104" ]
)EOF";
  }

  std::string testPolicyFmt() override {
    return TestEnvironment::substitute(LOCAL_REPLY_POLICY_fmt, GetParam());
  }

  void initialize() override {
    accessLogServer_.clear();
    HttpIntegrationTest::initialize();
  }

  // Validates that a locally generated response with status `status` carries a
  // body exactly equal to `expected_body`, with a content-length header that
  // matches the body length. This is the regression guard against the null
  // bytes reported in #1735 (a body of the right length but wrong content).
  void expectLocalReplyBody(const IntegrationStreamDecoderPtr& response,
                            const std::string& expected_status,
                            const std::string& expected_body) {
    ASSERT_TRUE(response->complete());
    EXPECT_EQ(expected_status, response->headers().getStatusValue());
    EXPECT_EQ(absl::StrCat(expected_body.size()),
              response->headers().getContentLengthValue());
    EXPECT_EQ(expected_body, response->body());
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, CiliumLocalReplyIntegrationTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()));

// A policy-allowed request for which no route matches results in a locally
// generated 404 ("no route"). The mapper's body_format_override
// (text_format_source.inline_string) must rewrite the body, and the
// content-length must reflect the rewritten body.
TEST_P(CiliumLocalReplyIntegrationTest, MapperRewritesLocal404Body) {
  initialize();

  codec_client_ = makeHttpConnection(lookupPort("http"));
  auto response = codec_client_->makeHeaderOnlyRequest(
      Http::TestRequestHeaderMapImpl{{":method", "GET"},
                                     {":path", "/missing"},
                                     {":authority", "host"}});
  ASSERT_TRUE(response->waitForEndStream());

  expectLocalReplyBody(response, "404", "Custom 404: /missing not found");
}

// cilium.l7policy denies a request that does not match any policy rule by
// calling sendLocalReply() with its own "denied_403_body". The mapper does not
// match 403, so the HCM-level body_format ("Default error: %RESPONSE_CODE%")
// must replace the body, with a matching content-length.
TEST_P(CiliumLocalReplyIntegrationTest, DefaultBodyFormatReplacesDenied403Body) {
  initialize();

  codec_client_ = makeHttpConnection(lookupPort("http"));
  auto response = codec_client_->makeHeaderOnlyRequest(
      Http::TestRequestHeaderMapImpl{{":method", "GET"},
                                     {":path", "/denied"},
                                     {":authority", "host"}});
  ASSERT_TRUE(response->waitForEndStream());

  expectLocalReplyBody(response, "403", "Default error: 403");
}

// A websocket upgrade request answered by the upstream with a non-101 status
// is turned into a local reply by the upstream codec filter (the upstream
// headers are copied into the local reply). The mapper must rewrite the body
// of that local reply as well, and the copied content-length must be
// corrected to the length of the rewritten body.
TEST_P(CiliumLocalReplyIntegrationTest, MapperRewritesFailedWebsocketHandshakeBody) {
  initialize();

  codec_client_ = makeHttpConnection(lookupPort("http"));
  auto response = codec_client_->makeHeaderOnlyRequest(
      Http::TestRequestHeaderMapImpl{{":method", "GET"},
                                     {":path", "/allowed"},
                                     {":authority", "host"},
                                     {"upgrade", "websocket"},
                                     {"connection", "Upgrade"},
                                     {"sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="},
                                     {"sec-websocket-version", "13"}});
  waitForNextUpstreamRequest();

  // The upstream answers the websocket upgrade with a regular 404 response
  // carrying its own body. The websocket handshake fails, and the failed
  // handshake path sends a local reply while copying the upstream response
  // headers (including content-length of the upstream body).
  upstream_request_->encodeHeaders(
      Http::TestResponseHeaderMapImpl{{":status", "404"},
                                      {"content-length", "22"},
                                      {"content-type", "text/plain"}},
      false);
  upstream_request_->encodeData("UPSTREAM-404-PAGE-BODY", true);
  ASSERT_TRUE(response->waitForEndStream());

  expectLocalReplyBody(response, "404", "Custom 404: /allowed not found");
}

} // namespace Envoy
