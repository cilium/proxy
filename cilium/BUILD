load(
    "@envoy//bazel:envoy_build_system.bzl",
    "envoy_cc_library",
    "envoy_package",
)

licenses(["notice"])  # Apache 2

envoy_package()

envoy_cc_library(
    name = "tls_wrapper_lib",
    srcs = ["tls_wrapper.cc"],
    hdrs = ["tls_wrapper.h"],
    deps = [
        "//cilium:filter_state_lib",
        "//cilium:network_policy_lib",
        "//cilium/api:tls_wrapper_cc_proto",
        "@envoy//envoy/network:transport_socket_interface",
        "@envoy//envoy/registry",
        "@envoy//envoy/server:transport_socket_config_interface",
        "@envoy//source/common/network:raw_buffer_socket_lib",
        "@envoy//source/common/tls:server_context_config_lib",
        "@envoy//source/common/tls:ssl_socket_lib",
        "@envoy//source/server:transport_socket_config_lib",
        "@envoy_api//envoy/extensions/transport_sockets/tls/v3:pkg_cc_proto",
    ],
)

envoy_cc_library(
    name = "network_policy_lib",
    srcs = [
        "network_policy.cc",
        "secret_watcher.cc",
        "secret_watcher.h",
    ],
    hdrs = [
        "network_policy.h",
        "policy_id.h",
    ],
    deps = [
        "//cilium:accesslog_lib",
        "//cilium:conntrack_lib",
        "//cilium:grpc_subscription_lib",
        "//cilium:ipcache_lib",
        "//cilium:worker_barrier_lib",
        "//cilium/api:npds_cc_proto",
        "@envoy//envoy/common:optref_lib",
        "@envoy//envoy/server:factory_context_interface",
        "@envoy//envoy/singleton:manager_interface",
        "@envoy//envoy/thread_local:thread_local_interface",
        "@envoy//source/common/common:logger_lib",
        "@envoy//source/common/config:opaque_resource_decoder_lib",
        "@envoy//source/common/init:manager_lib",
        "@envoy//source/common/init:target_lib",
        "@envoy//source/common/init:watcher_lib",
        "@envoy//source/common/local_info:local_info_lib",
        "@envoy//source/common/network:address_lib",
        "@envoy//source/common/protobuf:arena_wrapped_proto_lib",
        "@envoy//source/common/router:config_utility_lib",
        "@envoy//source/common/runtime:runtime_features_lib",
        "@envoy//source/common/stats:timespan_lib",
        "@envoy//source/common/tls:context_config_lib",
        "@envoy//source/common/tls:server_context_config_lib",
        "@envoy//source/server:transport_socket_config_lib",
    ],
)

envoy_cc_library(
    name = "worker_barrier_lib",
    srcs = ["worker_barrier.cc"],
    hdrs = ["worker_barrier.h"],
    deps = [
        "@envoy//envoy/common:optref_lib",
        "@envoy//envoy/event:dispatcher_interface",
        "@envoy//envoy/server:factory_context_interface",
        "@envoy//envoy/singleton:instance_interface",
        "@envoy//envoy/singleton:manager_interface",
        "@envoy//envoy/thread_local:thread_local_interface",
        "@envoy//envoy/thread_local:thread_local_object",
    ],
)

envoy_cc_library(
    name = "socket_option_lib",
    srcs = [
        "socket_option_cilium_mark.cc",
        "socket_option_ip_transparent.cc",
        "socket_option_source_address.cc",
    ],
    hdrs = [
        "socket_option_cilium_mark.h",
        "socket_option_ip_transparent.h",
        "socket_option_source_address.h",
    ],
    deps = [
        "privileged_service_client_lib",
        "//cilium:filter_state_lib",
        "@envoy//source/common/common:hex_lib",
        "@envoy//source/common/network:address_lib",
    ],
)

envoy_cc_library(
    name = "filter_state_lib",
    srcs = [
        "filter_state_cilium_policy.cc",
    ],
    hdrs = [
        "filter_state_cilium_policy.h",
    ],
    deps = [
        "//cilium:network_policy_lib",
        "//cilium/api:bpf_metadata_cc_proto",
        "@envoy//source/common/common:logger_lib",
    ],
)

envoy_cc_library(
    name = "grpc_subscription_lib",
    srcs = [
        "grpc_subscription.cc",
    ],
    hdrs = [
        "grpc_subscription.h",
    ],
    deps = [
        "@abseil-cpp//absl/strings",
        "@envoy//envoy/network:connection_interface",
        "@envoy//source/common/config:type_to_endpoint_lib",
        "@envoy//source/extensions/config_subscription/grpc:grpc_subscription_lib",
        "@envoy_api//envoy/annotations:pkg_cc_proto",
        "@envoy_api//envoy/config/core/v3:pkg_cc_proto",
    ],
)

envoy_cc_library(
    name = "http_transparency_lib",
    srcs = [
        "http_transparency.cc",
    ],
    hdrs = [
        "http_transparency.h",
    ],
    deps = [
        "//cilium:filter_state_lib",
        "//cilium/api:bpf_metadata_cc_proto",
        "//cilium/api:http_transparency_cc_proto",
        "@envoy//envoy/common:random_generator_interface",
        "@envoy//envoy/http:early_header_mutation_interface",
        "@envoy//envoy/registry",
        "@envoy//source/common/common:macros",
        "@envoy//source/common/common:random_generator_lib",
        "@envoy//source/common/config:utility_lib",
        "@envoy//source/common/http:header_utility_lib",
        "@envoy//source/common/http:headers_lib",
    ],
)

envoy_cc_library(
    name = "l7policy_lib",
    srcs = [
        "l7policy.cc",
    ],
    hdrs = [
        "l7policy.h",
    ],
    deps = [
        "//cilium:accesslog_lib",
        "//cilium:filter_state_lib",
        "//cilium:http_transparency_lib",
        "//cilium:network_policy_lib",
        "//cilium/api:bpf_metadata_cc_proto",
        "//cilium/api:l7policy_cc_proto",
        "@envoy//envoy/api:api_interface",
        "@envoy//envoy/common:random_generator_interface",
        "@envoy//envoy/config:subscription_interface",
        "@envoy//envoy/upstream:host_description_interface",
        "@envoy//source/common/http:utility_lib",
        "@envoy//source/common/network:upstream_server_name_lib",
        "@envoy//source/common/network:upstream_subject_alt_names_lib",
        "@envoy//source/extensions/filters/http/common:factory_base_lib",
    ],
)

envoy_cc_library(
    name = "websocket_lib",
    srcs = [
        "websocket.cc",
        "websocket_codec.cc",
        "websocket_config.cc",
    ],
    hdrs = [
        "websocket.h",
        "websocket_codec.h",
        "websocket_config.h",
        "websocket_protocol.h",
    ],
    deps = [
        "//cilium:accesslog_lib",
        "//cilium:filter_state_lib",
        "//cilium/api:websocket_cc_proto",
        "@abseil-cpp//absl/types:span",
        "@envoy//bazel/external/http_parser",
        "@envoy//envoy/common/crypto:crypto_interface",
        "@envoy//source/common/common:base64_lib",
        "@envoy//source/common/common:hex_lib",
        "@envoy//source/common/crypto:utility_lib",
        "@envoy//source/common/http:codes_lib",
        "@envoy//source/common/http:header_utility_lib",
        "@envoy//source/common/http:request_id_extension_lib",
        "@envoy//source/common/http:utility_lib",
        "@envoy//source/common/network:filter_manager_lib",
        "@envoy//source/common/stream_info:bool_accessor_lib",
        "@envoy//source/common/stream_info:uint64_accessor_lib",
        "@envoy//source/common/tcp_proxy",
        "@envoy_api//envoy/extensions/request_id/uuid/v3:pkg_cc_proto",
        "@protobuf//third_party/utf8_range:utf8_validity",
    ],
)

envoy_cc_library(
    name = "accesslog_lib",
    srcs = [
        "accesslog.cc",
    ],
    hdrs = [
        "accesslog.h",
    ],
    deps = [
        "//cilium:uds_client_lib",
        "//cilium/api:accesslog_proto_cc_proto",
        "@envoy//envoy/http:header_map_interface",
        "@envoy//envoy/network:connection_interface",
        "@envoy//envoy/router:router_interface",
    ],
)

envoy_cc_library(
    name = "uds_client_lib",
    srcs = [
        "uds_client.cc",
    ],
    hdrs = [
        "uds_client.h",
    ],
    deps = [
        "@envoy//source/common/common:minimal_logger_lib",
        "@envoy//source/common/common:thread_lib",
        "@envoy//source/common/common:token_bucket_impl_lib",
        "@envoy//source/common/common:utility_lib",
        "@envoy//source/common/network:address_lib",
    ],
)

envoy_cc_library(
    name = "bpf_lib",
    srcs = [
        "bpf.cc",
    ],
    hdrs = [
        "bpf.h",
        "//:linux/bpf.h",
        "//:linux/bpf_common.h",
        "//:linux/type_mapper.h",
    ],
    deps = [
        "privileged_service_client_lib",
        "@envoy//source/common/common:logger_lib",
        "@envoy//source/common/common:utility_lib",
    ],
)

envoy_cc_library(
    name = "ipcache_lib",
    srcs = [
        "ipcache.cc",
    ],
    hdrs = [
        "ipcache.h",
    ],
    deps = [
        "//cilium:bpf_lib",
        "@envoy//envoy/singleton:manager_interface",
        "@envoy//source/common/common:assert_lib",
        "@envoy//source/common/common:logger_lib",
        "@envoy//source/common/network:address_lib",
    ],
)

envoy_cc_library(
    name = "conntrack_lib",
    srcs = [
        "conntrack.cc",
    ],
    hdrs = [
        "conntrack.h",
    ],
    deps = [
        "//cilium:bpf_lib",
        "@envoy//envoy/network:connection_interface",
        "@envoy//envoy/network:listen_socket_interface",
        "@envoy//envoy/singleton:manager_interface",
        "@envoy//source/common/common:assert_lib",
        "@envoy//source/common/common:logger_lib",
        "@envoy//source/common/network:address_lib",
    ],
)

envoy_cc_library(
    name = "network_filter_lib",
    srcs = [
        "network_filter.cc",
    ],
    hdrs = [
        "network_filter.h",
    ],
    deps = [
        "//cilium:conntrack_lib",
        "//cilium:filter_state_lib",
        "//cilium:network_policy_lib",
        "//cilium/api:network_filter_cc_proto",
        "@envoy//envoy/buffer:buffer_interface",
        "@envoy//envoy/network:connection_interface",
        "@envoy//envoy/network:filter_interface",
        "@envoy//envoy/registry",
        "@envoy//envoy/server:filter_config_interface",
        "@envoy//source/common/common:assert_lib",
        "@envoy//source/common/common:logger_lib",
        "@envoy//source/common/network:address_lib",
        "@envoy//source/common/network:upstream_server_name_lib",
        "@envoy//source/common/network:upstream_subject_alt_names_lib",
    ],
)

envoy_cc_library(
    name = "bpf_metadata_lib",
    srcs = [
        "bpf_metadata.cc",
        "host_map.cc",
    ],
    hdrs = [
        "bpf_metadata.h",
        "host_map.h",
    ],
    deps = [
        "//cilium:conntrack_lib",
        "//cilium:filter_state_lib",
        "//cilium:grpc_subscription_lib",
        "//cilium:ipcache_lib",
        "//cilium:network_policy_lib",
        "//cilium:socket_option_lib",
        "//cilium/api:bpf_metadata_cc_proto",
        "//cilium/api:nphds_cc_proto",
        "@abseil-cpp//absl/strings",
        "@envoy//envoy/buffer:buffer_interface",
        "@envoy//envoy/config:subscription_interface",
        "@envoy//envoy/network:connection_interface",
        "@envoy//envoy/network:filter_interface",
        "@envoy//envoy/registry",
        "@envoy//envoy/server:filter_config_interface",
        "@envoy//envoy/singleton:manager_interface",
        "@envoy//envoy/stats:stats_interface",
        "@envoy//envoy/stats:stats_macros",
        "@envoy//source/common/common:assert_lib",
        "@envoy//source/common/common:logger_lib",
        "@envoy//source/common/network:address_lib",
        "@envoy//source/common/protobuf:arena_wrapped_proto_lib",
        "@envoy//source/common/router:config_utility_lib",
        "@envoy_api//envoy/config/core/v3:pkg_cc_proto",
    ],
)

envoy_cc_library(
    name = "privileged_service_client_lib",
    srcs = ["privileged_service_client.cc"],
    hdrs = ["privileged_service_client.h"],
    deps = [
        "//starter:privileged_service_protocol",
        "@envoy//envoy/api:os_sys_calls_interface",
        "@envoy//source/common/common:thread_lib",
        "@envoy//source/common/singleton:threadsafe_singleton",
    ],
)

envoy_cc_library(
    name = "health_check_sink_lib",
    srcs = ["health_check_sink.cc"],
    hdrs = ["health_check_sink.h"],
    deps = [
        "//cilium:uds_client_lib",
        "//cilium/api:health_check_sink_cc_proto",
        "@envoy//envoy/registry",
        "@envoy//envoy/upstream:health_check_event_sink_interface",
    ],
)
