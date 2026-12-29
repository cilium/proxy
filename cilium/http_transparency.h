#pragma once

#include "envoy/common/random_generator.h"
#include "envoy/http/early_header_mutation.h"
#include "envoy/http/header_map.h"
#include "envoy/stream_info/stream_info.h"

#include "cilium/api/bpf_metadata.pb.h"

namespace Envoy {
namespace Cilium {

// Runs before the HTTP connection manager rewrites the forwarding headers.
class HttpTransparencyCapture : public Http::EarlyHeaderMutation {
public:
  bool mutate(Http::RequestHeaderMap& headers,
              const StreamInfo::StreamInfo& stream_info) const override;
};

void captureForwardingHeaders(Http::RequestHeaderMap& headers);

// Restores what captureForwardingHeaders() recorded, but under TRACE keeps or generates an
// X-Request-ID where none was received. Returns false if this process recorded nothing.
bool restoreForwardingHeaders(Http::RequestHeaderMap& headers, ::cilium::HttpTransparency mode,
                              Random::RandomGenerator& random);

} // namespace Cilium
} // namespace Envoy
