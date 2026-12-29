#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "envoy/http/header_map.h"
#include "envoy/stream_info/filter_state.h"

#include "test/mocks/common.h"
#include "test/mocks/stream_info/mocks.h"
#include "test/test_common/utility.h"

#include "absl/strings/str_replace.h"
#include "cilium/api/bpf_metadata.pb.h"
#include "cilium/filter_state_cilium_policy.h"
#include "cilium/http_transparency.h"

namespace Envoy {
namespace Cilium {
namespace {

const Http::LowerCaseString StashHeader{"x-cilium-http-transparency"};

void rewriteForwardingHeaders(Http::RequestHeaderMap& headers, bool generate_request_id = true) {
  headers.removeEnvoyInternalRequest();
  headers.setEnvoyExternalAddress("10.1.1.1");
  headers.setForwardedFor("10.2.2.2");
  headers.setForwardedProto("http");
  if (generate_request_id) {
    headers.setRequestId("generated");
  }
}

std::vector<Http::TestRequestHeaderMapImpl> requestsWithoutId() {
  return {Http::TestRequestHeaderMapImpl{{":path", "/"}},
          Http::TestRequestHeaderMapImpl{{":path", "/"}, {"x-request-id", ""}}};
}

TEST(HttpTransparencyTest, RestoresValues) {
  for (const auto mode : {::cilium::TRACE, ::cilium::FULL}) {
    testing::StrictMock<Random::MockRandomGenerator> random;
    Http::TestRequestHeaderMapImpl headers{{":path", "/"},
                                           {"x-envoy-external-address", "198.51.100.7"},
                                           {"x-envoy-internal", "true"},
                                           {"x-forwarded-for", "203.0.113.9, 198.51.100.7"},
                                           {"x-forwarded-proto", "https"},
                                           {"x-request-id", "12:-3:x-"}};
    const Http::TestRequestHeaderMapImpl received = headers;

    captureForwardingHeaders(headers);
    rewriteForwardingHeaders(headers);
    EXPECT_TRUE(restoreForwardingHeaders(headers, mode, random));
    EXPECT_THAT(&headers, HeaderMapEqualIgnoreOrder(&received));
  }
}

TEST(HttpTransparencyTest, RestoresAbsentAndEmptyHeaders) {
  testing::StrictMock<Random::MockRandomGenerator> random;
  Http::TestRequestHeaderMapImpl headers{
      {":path", "/"}, {"x-forwarded-proto", ""}, {"x-request-id", ""}};
  const Http::TestRequestHeaderMapImpl received = headers;

  captureForwardingHeaders(headers);
  rewriteForwardingHeaders(headers);
  EXPECT_TRUE(restoreForwardingHeaders(headers, ::cilium::FULL, random));
  EXPECT_THAT(&headers, HeaderMapEqualIgnoreOrder(&received));
}

TEST(HttpTransparencyTest, FullGeneratesNoRequestId) {
  for (const auto& received : requestsWithoutId()) {
    testing::StrictMock<Random::MockRandomGenerator> random;
    Http::TestRequestHeaderMapImpl headers = received;

    captureForwardingHeaders(headers);
    rewriteForwardingHeaders(headers, false);
    EXPECT_TRUE(restoreForwardingHeaders(headers, ::cilium::FULL, random));
    EXPECT_THAT(&headers, HeaderMapEqualIgnoreOrder(&received));
  }
}

TEST(HttpTransparencyTest, TraceKeepsGeneratedRequestId) {
  for (const auto& received : requestsWithoutId()) {
    testing::StrictMock<Random::MockRandomGenerator> random;
    Http::TestRequestHeaderMapImpl headers = received;

    captureForwardingHeaders(headers);
    rewriteForwardingHeaders(headers);
    EXPECT_TRUE(restoreForwardingHeaders(headers, ::cilium::TRACE, random));
    Http::TestRequestHeaderMapImpl expected = received;
    expected.setRequestId("generated");
    EXPECT_THAT(&headers, HeaderMapEqualIgnoreOrder(&expected));
  }
}

TEST(HttpTransparencyTest, TraceGeneratesMissingRequestId) {
  for (const auto& received : requestsWithoutId()) {
    testing::StrictMock<Random::MockRandomGenerator> random;
    EXPECT_CALL(random, uuid());
    Http::TestRequestHeaderMapImpl headers = received;

    captureForwardingHeaders(headers);
    rewriteForwardingHeaders(headers, false);
    EXPECT_TRUE(restoreForwardingHeaders(headers, ::cilium::TRACE, random));
    Http::TestRequestHeaderMapImpl expected = received;
    expected.setRequestId(random.uuid_);
    EXPECT_THAT(&headers, HeaderMapEqualIgnoreOrder(&expected));
  }
}

TEST(HttpTransparencyTest, CaptureReplacesClientStash) {
  testing::StrictMock<Random::MockRandomGenerator> random;
  Http::TestRequestHeaderMapImpl headers{{":path", "/"},
                                         {"x-cilium-http-transparency", "-4:true---"},
                                         {"x-cilium-http-transparency", "-"}};

  captureForwardingHeaders(headers);
  EXPECT_EQ(1, headers.get(StashHeader).size());
  rewriteForwardingHeaders(headers);
  EXPECT_TRUE(restoreForwardingHeaders(headers, ::cilium::FULL, random));
  const Http::TestRequestHeaderMapImpl expected{{":path", "/"}};
  EXPECT_THAT(&headers, HeaderMapEqualIgnoreOrder(&expected));
}

TEST(HttpTransparencyTest, RestoreWithoutStashChangesNothing) {
  for (const auto mode : {::cilium::TRACE, ::cilium::FULL}) {
    testing::StrictMock<Random::MockRandomGenerator> random;
    Http::TestRequestHeaderMapImpl headers{{":path", "/"}, {"x-forwarded-proto", "http"}};
    const Http::TestRequestHeaderMapImpl received = headers;

    EXPECT_FALSE(restoreForwardingHeaders(headers, mode, random));
    EXPECT_EQ(received, headers);
  }
}

TEST(HttpTransparencyTest, RestoreIgnoresForgedStash) {
  for (const auto mode : {::cilium::TRACE, ::cilium::FULL}) {
    testing::StrictMock<Random::MockRandomGenerator> random;
    Http::TestRequestHeaderMapImpl headers{{":path", "/"},
                                           {"x-forwarded-proto", "http"},
                                           {"x-cilium-http-transparency", "-4:true---"}};

    EXPECT_FALSE(restoreForwardingHeaders(headers, mode, random));
    const Http::TestRequestHeaderMapImpl expected{{":path", "/"}, {"x-forwarded-proto", "http"}};
    EXPECT_EQ(expected, headers);
  }
}

TEST(HttpTransparencyTest, RestoreIgnoresMalformedStash) {
  const std::vector<std::function<void(std::string&)>> manglers = {
      [](std::string& stash) { stash.pop_back(); },
      [](std::string& stash) { stash.push_back('-'); },
      [](std::string& stash) { absl::StrReplaceAll({{"-4:true", "-5:true"}}, &stash); },
      [](std::string& stash) { absl::StrReplaceAll({{"-4:true", "-x:true"}}, &stash); },
      [](std::string& stash) { absl::StrReplaceAll({{"-4:true", "-4true"}}, &stash); },
  };
  for (const auto& mangle : manglers) {
    testing::StrictMock<Random::MockRandomGenerator> random;
    Http::TestRequestHeaderMapImpl headers{{":path", "/"}, {"x-envoy-internal", "true"}};
    captureForwardingHeaders(headers);
    std::string stash(headers.get(StashHeader)[0]->value().getStringView());
    mangle(stash);
    headers.setCopy(StashHeader, stash);
    headers.removeEnvoyInternalRequest();

    EXPECT_FALSE(restoreForwardingHeaders(headers, ::cilium::FULL, random)) << stash;
    const Http::TestRequestHeaderMapImpl expected{{":path", "/"}};
    EXPECT_EQ(expected, headers) << stash;
  }
}

TEST(HttpTransparencyTest, RestoreIgnoresRepeatedStash) {
  testing::StrictMock<Random::MockRandomGenerator> random;
  Http::TestRequestHeaderMapImpl headers{{":path", "/"}, {"x-envoy-internal", "true"}};
  captureForwardingHeaders(headers);
  const std::string stash(headers.get(StashHeader)[0]->value().getStringView());
  headers.addCopy(StashHeader, stash);
  headers.removeEnvoyInternalRequest();

  EXPECT_FALSE(restoreForwardingHeaders(headers, ::cilium::FULL, random));
  const Http::TestRequestHeaderMapImpl expected{{":path", "/"}};
  EXPECT_EQ(expected, headers);
}

void setMode(StreamInfo::MockStreamInfo& stream_info, ::cilium::HttpTransparency mode) {
  stream_info.filter_state_->setData(
      CiliumPolicyFilterState::key(),
      std::make_shared<CiliumPolicyFilterState>(0, 1, true, false, 80, "10.1.1.1", "", nullptr, 0,
                                                "", mode),
      StreamInfo::FilterState::LifeSpan::Connection);
}

TEST(HttpTransparencyCaptureTest, DoesNothingUnderNone) {
  testing::NiceMock<StreamInfo::MockStreamInfo> stream_info;
  setMode(stream_info, ::cilium::NONE);
  Http::TestRequestHeaderMapImpl headers{
      {":path", "/"}, {"x-envoy-internal", "true"}, {"x-cilium-http-transparency", "-4:true---"}};
  const Http::TestRequestHeaderMapImpl received = headers;

  EXPECT_TRUE(HttpTransparencyCapture().mutate(headers, stream_info));
  EXPECT_EQ(received, headers);
}

TEST(HttpTransparencyCaptureTest, DoesNothingWithoutPolicyFilterState) {
  testing::NiceMock<StreamInfo::MockStreamInfo> stream_info;
  Http::TestRequestHeaderMapImpl headers{{":path", "/"}, {"x-envoy-internal", "true"}};
  const Http::TestRequestHeaderMapImpl received = headers;

  EXPECT_TRUE(HttpTransparencyCapture().mutate(headers, stream_info));
  EXPECT_EQ(received, headers);
}

TEST(HttpTransparencyCaptureTest, CapturesUnderTraceAndFull) {
  for (const auto mode : {::cilium::TRACE, ::cilium::FULL}) {
    testing::NiceMock<StreamInfo::MockStreamInfo> stream_info;
    testing::StrictMock<Random::MockRandomGenerator> random;
    setMode(stream_info, mode);
    Http::TestRequestHeaderMapImpl headers{
        {":path", "/"}, {"x-envoy-internal", "true"}, {"x-request-id", "client-request-id"}};
    const Http::TestRequestHeaderMapImpl received = headers;

    EXPECT_TRUE(HttpTransparencyCapture().mutate(headers, stream_info));
    EXPECT_EQ(1, headers.get(StashHeader).size());
    rewriteForwardingHeaders(headers);
    EXPECT_TRUE(restoreForwardingHeaders(headers, mode, random));
    EXPECT_THAT(&headers, HeaderMapEqualIgnoreOrder(&received));
  }
}

} // namespace
} // namespace Cilium
} // namespace Envoy
