#pragma once

#include <memory>
#include <optional>
#include <string>

#include "envoy/buffer/buffer.h"
#include "envoy/common/optref.h"
#include "envoy/common/random_generator.h"
#include "envoy/common/time.h"
#include "envoy/http/filter.h"
#include "envoy/http/header_map.h"
#include "envoy/http/metadata_interface.h"
#include "envoy/stats/scope.h"
#include "envoy/stats/stats_macros.h" // IWYU pragma: keep
#include "envoy/upstream/host_description.h"

#include "source/common/common/logger.h"

#include "absl/strings/string_view.h"
#include "cilium/accesslog.h"
#include "cilium/api/accesslog.pb.h"
#include "cilium/api/l7policy.pb.h"

namespace Envoy {
namespace Cilium {

/**
 * All Cilium L7 filter stats. @see stats_macros.h
 */
// clang-format off
#define ALL_CILIUM_STATS(COUNTER)	\
  COUNTER(access_denied)
// clang-format on

/**
 * Struct definition for all Cilium L7 filter stats. @see stats_macros.h
 */
struct FilterStats {
  ALL_CILIUM_STATS(GENERATE_COUNTER_STRUCT)
};

/**
 * Per listener configuration for Cilium HTTP filter. This
 * is accessed by multiple working thread instances of the filter.
 */
class Config : public Logger::Loggable<Logger::Id::filter> {
public:
  Config(const std::string& access_log_path, const std::string& denied_403_body,
         TimeSource& time_source, Random::RandomGenerator& random, Stats::Scope& scope,
         bool is_upstream);
  Config(const ::cilium::L7Policy& config, TimeSource& time_source, Random::RandomGenerator& random,
         Stats::Scope& scope, bool is_upstream);

  void log(AccessLog::Entry&, ::cilium::EntryType);

  TimeSource& time_source_;
  Random::RandomGenerator& random_;
  FilterStats stats_;
  std::string denied_403_body_;
  bool is_upstream_;

private:
  Cilium::AccessLogSharedPtr access_log_;
};

using ConfigSharedPtr = std::shared_ptr<Config>;

// Each request gets their own instance of this filter, and
// they can run parallel from multiple worker threads, all accessing
// the shared configuration.
class AccessFilter : public Http::StreamFilter,
                     Logger::Loggable<Logger::Id::filter>,
                     public Http::UpstreamCallbacks {
public:
  AccessFilter(ConfigSharedPtr& config) : config_(config) {}

  // UpstreamCallbacks
  // Upstream host authorization is enforced by the Cilium network filter via the network-level
  // upstream authorization callbacks, so nothing is done here.
  void onHostSelected(const Upstream::HostDescriptionConstSharedPtr&) override {}
  void onUpstreamConnectionEstablished() override;

  // Http::StreamFilterBase
  void onStreamComplete() override;
  void onDestroy() override;

  // Http::StreamDecoderFilter
  Http::FilterHeadersStatus decodeHeaders(Http::RequestHeaderMap& headers, bool) override;
  Http::FilterDataStatus decodeData(Buffer::Instance&, bool) override {
    return Http::FilterDataStatus::Continue;
  }
  Http::FilterTrailersStatus decodeTrailers(Http::RequestTrailerMap&) override {
    return Http::FilterTrailersStatus::Continue;
  }
  void setDecoderFilterCallbacks(Http::StreamDecoderFilterCallbacks& callbacks) override;

  // Http::StreamEncoderFilter
  Http::Filter1xxHeadersStatus encode1xxHeaders(Http::ResponseHeaderMap&) override {
    return Http::Filter1xxHeadersStatus::Continue;
  }
  Http::FilterHeadersStatus encodeHeaders(Http::ResponseHeaderMap& headers,
                                          bool end_stream) override;
  Http::FilterDataStatus encodeData(Buffer::Instance&, bool) override {
    return Http::FilterDataStatus::Continue;
  }
  Http::FilterTrailersStatus encodeTrailers(Http::ResponseTrailerMap&) override {
    return Http::FilterTrailersStatus::Continue;
  }
  void setEncoderFilterCallbacks(Http::StreamEncoderFilterCallbacks&) override {}
  Http::FilterMetadataStatus encodeMetadata(Http::MetadataMap&) override {
    return Http::FilterMetadataStatus::Continue;
  }

private:
  void sendLocalError(absl::string_view details);

  ConfigSharedPtr config_;
  Http::StreamDecoderFilterCallbacks* callbacks_ = nullptr;

  AccessLog::Entry* log_entry_ = nullptr;

  OptRef<Http::RequestHeaderMap> latched_headers_;
  std::optional<bool> latched_end_stream_;
};

} // namespace Cilium
} // namespace Envoy
