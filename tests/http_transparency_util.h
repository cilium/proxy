#pragma once

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <array>
#include <functional>
#include <map>
#include <string>
#include <tuple>

#include "envoy/config/bootstrap/v3/bootstrap.pb.h"
#include "envoy/http/header_map.h"

#include "source/common/protobuf/utility.h"

#include "test/test_common/utility.h"

#include "tests/bpf_metadata.pb.h"

namespace Envoy {

inline const Http::LowerCaseString StashHeader{"x-cilium-http-transparency"};

inline constexpr std::array<const char*, 5> ForwardingHeaderNames = {
    "x-envoy-external-address", "x-envoy-internal", "x-forwarded-for", "x-forwarded-proto",
    "x-request-id"};

inline Http::TestRequestHeaderMapImpl bareRequest(const std::string& path) {
  return {{":method", "GET"}, {":path", path}, {":authority", "host"}};
}

inline Http::TestRequestHeaderMapImpl forwardedRequest(const std::string& path) {
  return {{":method", "GET"},
          {":path", path},
          {":authority", "host"},
          {"x-envoy-external-address", "198.51.100.7"},
          {"x-envoy-internal", "true"},
          {"x-forwarded-for", "203.0.113.9, 198.51.100.7"},
          {"x-forwarded-proto", "https"},
          {"x-request-id", "client-request-id"}};
}

inline std::map<std::string, std::string> forwardingHeaders(const Http::HeaderMap& headers) {
  std::map<std::string, std::string> found;
  for (const char* name : ForwardingHeaderNames) {
    const auto entry = headers.get(Http::LowerCaseString(name));
    if (!entry.empty()) {
      found.emplace(name, entry[0]->value().getStringView());
    }
  }
  return found;
}

inline void expectPreserved(const Http::RequestHeaderMap& request,
                            const Http::RequestHeaderMap& upstream) {
  EXPECT_EQ(forwardingHeaders(request), forwardingHeaders(upstream));
  EXPECT_TRUE(upstream.get(StashHeader).empty());
}

inline void expectRewritten(const Http::RequestHeaderMap& request,
                            const Http::RequestHeaderMap& upstream,
                            const std::string& external_address) {
  EXPECT_EQ(external_address, upstream.getEnvoyExternalAddressValue());
  EXPECT_EQ(nullptr, upstream.EnvoyInternalRequest());
  EXPECT_EQ(request.ForwardedFor() == nullptr, upstream.ForwardedFor() == nullptr);
  EXPECT_EQ(request.getForwardedForValue(), upstream.getForwardedForValue());
  EXPECT_EQ("http", upstream.getForwardedProtoValue());
  EXPECT_THAT(upstream.getRequestIdValue(),
              testing::AllOf(testing::Ne(""), testing::Ne(request.getRequestIdValue())));
}

// For a config modifier: edits the TestBpfMetadata of the listener's first listener filter.
inline void editBpfMetadata(envoy::config::bootstrap::v3::Bootstrap& bootstrap, int listener,
                            const std::function<void(::cilium::TestBpfMetadata&)>& edit) {
  auto* typed_config = bootstrap.mutable_static_resources()
                           ->mutable_listeners(listener)
                           ->mutable_listener_filters(0)
                           ->mutable_typed_config();
  auto config = MessageUtil::anyConvert<::cilium::TestBpfMetadata>(*typed_config);
  edit(config);
  std::ignore = typed_config->PackFrom(config);
}

} // namespace Envoy
