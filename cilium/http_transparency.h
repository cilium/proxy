#pragma once

#include "envoy/http/early_header_mutation.h"
#include "envoy/http/header_map.h"
#include "envoy/stream_info/stream_info.h"

namespace Envoy {
namespace Cilium {

// Runs before the HTTP connection manager rewrites the forwarding headers.
class HttpTransparencyCapture : public Http::EarlyHeaderMutation {
public:
  bool mutate(Http::RequestHeaderMap& headers,
              const StreamInfo::StreamInfo& stream_info) const override;
};

void captureForwardingHeaders(Http::RequestHeaderMap& headers);

// Restores what captureForwardingHeaders() recorded. Returns false if this process recorded nothing.
bool restoreForwardingHeaders(Http::RequestHeaderMap& headers);

} // namespace Cilium
} // namespace Envoy
