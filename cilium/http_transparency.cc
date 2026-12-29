#include "cilium/http_transparency.h"

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>

#include "envoy/common/random_generator.h"
#include "envoy/http/early_header_mutation.h"
#include "envoy/http/header_map.h"
#include "envoy/registry/registry.h"
#include "envoy/server/factory_context.h"
#include "envoy/stream_info/stream_info.h"

#include "source/common/common/macros.h"
#include "source/common/common/random_generator.h"
#include "source/common/config/utility.h"
#include "source/common/http/header_utility.h"
#include "source/common/http/headers.h"
#include "source/common/protobuf/protobuf.h"

#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "cilium/api/bpf_metadata.pb.h"
#include "cilium/api/http_transparency.pb.h"
#include "cilium/filter_state_cilium_policy.h"

namespace Envoy {
namespace Cilium {

namespace {

const Http::LowerCaseString& stashHeader() {
  CONSTRUCT_ON_FIRST_USE(Http::LowerCaseString, "x-cilium-http-transparency");
}

// Starts every stash, so that a client cannot forge one.
const std::string& stashToken() {
  CONSTRUCT_ON_FIRST_USE(std::string, Random::RandomGeneratorImpl().uuid());
}

constexpr size_t PreservedHeaderCount = 5;

std::array<const Http::LowerCaseString*, PreservedHeaderCount> preservedHeaders() {
  const auto& headers = Http::Headers::get();
  return {&headers.EnvoyExternalAddress, &headers.EnvoyInternalRequest, &headers.ForwardedFor,
          &headers.ForwardedProto, &headers.RequestId};
}

// After the token, each header is "-" if absent, else "<length>:<value>".
bool parseStash(absl::string_view stash,
                std::array<std::optional<absl::string_view>, PreservedHeaderCount>& values) {
  if (!absl::ConsumePrefix(&stash, stashToken())) {
    return false;
  }
  for (auto& value : values) {
    if (absl::ConsumePrefix(&stash, "-")) {
      continue;
    }
    const size_t colon = stash.find(':');
    size_t length;
    if (colon == absl::string_view::npos || !absl::SimpleAtoi(stash.substr(0, colon), &length) ||
        length > stash.size() - colon - 1) {
      return false;
    }
    value = stash.substr(colon + 1, length);
    stash.remove_prefix(colon + 1 + length);
  }
  return stash.empty();
}

class HttpTransparencyCaptureFactory : public Http::EarlyHeaderMutationFactory {
public:
  std::string name() const override { return "cilium.http_transparency"; }

  Http::EarlyHeaderMutationPtr
  createExtension(const Protobuf::Message& config,
                  Server::Configuration::FactoryContext& context) override {
    Config::Utility::translateAnyToFactoryConfig(
        *Protobuf::DynamicCastMessage<const Protobuf::Any>(&config),
        context.messageValidationVisitor(), *this);
    return std::make_unique<HttpTransparencyCapture>();
  }

  ProtobufTypes::MessagePtr createEmptyConfigProto() override {
    return std::make_unique<::cilium::HttpTransparencyCapture>();
  }
};

REGISTER_FACTORY(HttpTransparencyCaptureFactory, Http::EarlyHeaderMutationFactory);

} // namespace

bool HttpTransparencyCapture::mutate(Http::RequestHeaderMap& headers,
                                     const StreamInfo::StreamInfo& stream_info) const {
  const auto* policy_fs = stream_info.filterState().getDataReadOnly<CiliumPolicyFilterState>(
      CiliumPolicyFilterState::key());
  if (policy_fs != nullptr && policy_fs->http_transparency_ != ::cilium::NONE) {
    captureForwardingHeaders(headers);
  }
  return true;
}

void captureForwardingHeaders(Http::RequestHeaderMap& headers) {
  std::string stash = stashToken();
  for (const auto* name : preservedHeaders()) {
    const auto value = Http::HeaderUtility::getAllOfHeaderAsString(headers, *name);
    if (value.result().has_value()) {
      absl::StrAppend(&stash, value.result()->size(), ":", value.result().value());
    } else {
      stash.push_back('-');
    }
  }
  headers.setCopy(stashHeader(), stash);
}

bool restoreForwardingHeaders(Http::RequestHeaderMap& headers, ::cilium::HttpTransparency mode,
                              Random::RandomGenerator& random) {
  const auto stash = headers.get(stashHeader());
  if (stash.empty()) {
    return false;
  }
  std::array<std::optional<absl::string_view>, PreservedHeaderCount> values;
  const bool valid = stash.size() == 1 && parseStash(stash[0]->value().getStringView(), values);
  if (valid) {
    const auto names = preservedHeaders();
    for (size_t i = 0; i < names.size(); i++) {
      if (mode == ::cilium::TRACE && names[i] == &Http::Headers::get().RequestId &&
          values[i].value_or("").empty()) {
        if (headers.getRequestIdValue().empty()) {
          headers.setRequestId(random.uuid());
        }
      } else if (values[i].has_value()) {
        headers.setCopy(*names[i], values[i].value());
      } else {
        headers.remove(*names[i]);
      }
    }
  }
  // The values point into the stash, so remove it last.
  headers.remove(stashHeader());
  return valid;
}

} // namespace Cilium
} // namespace Envoy
