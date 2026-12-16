load(
    "@envoy//bazel:envoy_build_system.bzl",
    "envoy_benchmark_test",
    "envoy_cc_benchmark_binary",
    "envoy_cc_test",
    "envoy_cc_test_library",
    "envoy_package",
)
load(
    "@envoy_api//bazel:api_build_system.bzl",
    "api_cc_py_proto_library",
)

licenses(["notice"])  # Apache 2

envoy_package()

api_cc_py_proto_library(
    name = "bpf_metadata",
    srcs = ["bpf_metadata.proto"],
)

envoy_cc_test_library(
    name = "accesslog_server_lib",
    srcs = ["accesslog_server.cc"],
    hdrs = ["accesslog_server.h"],
    repository = "@envoy",
    deps = [
        ":uds_server_lib",
        "//cilium/api:accesslog_proto_cc_proto",
        "@envoy//test/test_common:utility_lib",
    ],
)

envoy_cc_test_library(
    name = "uds_server_lib",
    srcs = ["uds_server.cc"],
    hdrs = ["uds_server.h"],
    repository = "@envoy",
    deps = [
        "@envoy//source/common/common:logger_lib",
        "@envoy//source/common/common:thread_lib",
        "@envoy//source/common/network:address_lib",
        "@envoy//test/test_common:thread_factory_for_test_lib",
    ],
)

envoy_cc_test_library(
    name = "cilium_test_peer_lib",
    hdrs = ["cilium_test_peer.h"],
    repository = "@envoy",
    deps = [
        "//cilium:bpf_metadata_lib",
        "//cilium:network_policy_lib",
    ],
)

envoy_cc_test_library(
    name = "bpf_metadata_lib",
    srcs = ["bpf_metadata.cc"],
    hdrs = ["bpf_metadata.h"],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_cc_proto",
        ":cilium_test_peer_lib",
        "//cilium:bpf_metadata_lib",
        "//cilium:network_policy_lib",
        "//cilium:socket_option_lib",
        "@envoy//source/extensions/config_subscription/filesystem:filesystem_subscription_lib",
        "@envoy//test/test_common:environment_lib",
    ],
)

envoy_cc_test_library(
    name = "cilium_http_integration_lib",
    srcs = ["cilium_http_integration.cc"],
    hdrs = ["cilium_http_integration.h"],
    repository = "@envoy",
    deps = [
        ":accesslog_server_lib",
        ":bpf_metadata_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
        "@envoy//test/integration:http_integration_lib",
    ],
)

envoy_cc_test_library(
    name = "cilium_tls_integration_lib",
    srcs = ["cilium_tls_integration.cc"],
    hdrs = ["cilium_tls_integration.h"],
    data = [
        "@envoy//test/config/integration/certs",
    ],
    repository = "@envoy",
    deps = [
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
        "@envoy//source/extensions/filters/listener/tls_inspector:config",
        "@envoy//source/extensions/filters/network/tcp_proxy:config",
        "@envoy//test/integration:integration_lib",
    ],
)

envoy_cc_test_library(
    name = "cilium_tcp_integration_lib",
    srcs = ["cilium_tcp_integration.cc"],
    hdrs = ["cilium_tcp_integration.h"],
    repository = "@envoy",
    deps = [
        ":accesslog_server_lib",
        ":bpf_metadata_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
        "@envoy//source/extensions/filters/network/tcp_proxy:config",
        "@envoy//test/integration:integration_lib",
        "@envoy//test/integration/clusters:custom_static_cluster",
    ],
)

envoy_cc_test(
    name = "cilium_network_policy_test",
    srcs = ["cilium_network_policy_test.cc"],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_test_peer_lib",
        "//cilium:network_policy_lib",
        "@envoy//test/mocks/secret:secret_mocks",
        "@envoy//test/mocks/server:factory_context_mocks",
    ],
)

envoy_cc_benchmark_binary(
    name = "cilium_network_policy_benchmark",
    srcs = ["cilium_network_policy_benchmark.cc"],
    data = ["@envoy//test/config/integration/certs:upstreamcacert.pem"],
    external_deps = ["bazel_runfiles"],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_test_peer_lib",
        "//cilium:network_policy_lib",
        "@benchmark",
        "@envoy//source/common/memory:stats_lib",
        "@envoy//source/common/secret:sds_api_lib",
        "@envoy//test/mocks/secret:secret_mocks",
        "@envoy//test/mocks/server:factory_context_mocks",
        "@envoy//test/test_common:environment_lib",
    ],
)

envoy_benchmark_test(
    name = "cilium_network_policy_benchmark_test",
    benchmark_binary = "cilium_network_policy_benchmark",
    repository = "@envoy",
)

envoy_cc_test(
    name = "thread_local_test",
    srcs = ["thread_local_test.cc"],
    repository = "@envoy",
    deps = [
        "//cilium:worker_barrier_lib",
        "@envoy//envoy/api:api_interface",
        "@envoy//envoy/event:dispatcher_interface",
        "@envoy//source/common/common:thread_lib",
        "@envoy//source/common/init:manager_lib",
        "@envoy//source/common/router:rds_lib",
        "@envoy//source/common/thread_local:thread_local_lib",
        "@envoy//test/mocks/server:server_factory_context_mocks",
        "@envoy//test/test_common:thread_factory_for_test_lib",
        "@envoy//test/test_common:utility_lib",
        "@envoy_api//envoy/config/route/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
    ],
)

envoy_cc_test(
    name = "bpf_metadata_config_test",
    srcs = ["bpf_metadata_config_test.cc"],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        "@envoy//envoy/network:filter_interface",
        "@envoy//test/mocks/server:listener_factory_context_mocks",
    ],
)

envoy_cc_test(
    name = "accesslog_test",
    srcs = ["accesslog_test.cc"],
    repository = "@envoy",
    deps = [
        "//cilium:accesslog_lib",
        "@envoy//test/mocks/network:connection_mocks",
        "@envoy//test/mocks/stream_info:stream_info_mocks",
        "@envoy//test/test_common:utility_lib",
    ],
)

envoy_cc_test(
    name = "network_filter_test",
    srcs = ["network_filter_test.cc"],
    repository = "@envoy",
    deps = [
        "//cilium:network_filter_lib",
        "@envoy//test/mocks/network:network_mocks",
        "@envoy//test/mocks/server:listener_factory_context_mocks",
    ],
)

envoy_cc_test(
    name = "cilium_websocket_codec_test",
    srcs = ["cilium_websocket_codec_test.cc"],
    repository = "@envoy",
    deps = [
        "//cilium:websocket_lib",
        "@envoy//source/common/buffer:buffer_lib",
        "@envoy//test/mocks/network:connection_mocks",
        "@envoy//test/mocks/server:factory_context_mocks",
    ],
)

envoy_cc_test(
    name = "l7policy_test",
    srcs = ["l7policy_test.cc"],
    repository = "@envoy",
    deps = [
        "//cilium:l7policy_lib",
        "@envoy//source/common/network:address_lib",
        "@envoy//source/common/stats:isolated_store_lib",
        "@envoy//source/common/stream_info:stream_info_lib",
        "@envoy//test/mocks/http:http_mocks",
        "@envoy//test/mocks/network:connection_mocks",
        "@envoy//test/mocks/stream_info:stream_info_mocks",
        "@envoy//test/test_common:simulated_time_system_lib",
        "@envoy//test/test_common:utility_lib",
    ],
)

envoy_cc_test(
    name = "cilium_tcp_integration_test",
    srcs = ["cilium_tcp_integration_test.cc"],
    data = [
        "//proxylib:libcilium.so",
    ],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_tcp_integration_lib",
        "//cilium:network_filter_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
        "@envoy//test/integration/clusters:custom_static_cluster",
    ],
)

envoy_cc_test(
    name = "cilium_tls_http_integration_test",
    srcs = ["cilium_tls_http_integration_test.cc"],
    data = [
        "@envoy//test/config/integration/certs",
    ],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_http_integration_lib",
        ":cilium_tls_integration_lib",
        "//cilium:l7policy_lib",
        "//cilium:network_filter_lib",
        "//cilium:tls_wrapper_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
    ],
)

envoy_cc_test(
    name = "cilium_tls_tcp_integration_test",
    srcs = ["cilium_tls_tcp_integration_test.cc"],
    data = [
        "//proxylib:libcilium.so",
        "@envoy//test/config/integration/certs",
    ],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_tcp_integration_lib",
        ":cilium_tls_integration_lib",
        "//cilium:l7policy_lib",
        "//cilium:network_filter_lib",
        "//cilium:tls_wrapper_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
    ],
)

envoy_cc_test(
    name = "cilium_http_integration_test",
    srcs = ["cilium_http_integration_test.cc"],
    data = [
        "//proxylib:libcilium.so",
    ],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_http_integration_lib",
        "//cilium:l7policy_lib",
        "//cilium:network_filter_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
        "@envoy//test/integration/clusters:custom_static_cluster",
    ],
)

envoy_cc_test(
    name = "cilium_http_upstream_integration_test",
    srcs = ["cilium_http_upstream_integration_test.cc"],
    data = [
        "//proxylib:libcilium.so",
    ],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_http_integration_lib",
        "//cilium:l7policy_lib",
        "//cilium:network_filter_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
        "@envoy//source/extensions/upstreams/http/http:config",
        "@envoy//source/extensions/upstreams/http/http:upstream_request_lib",
        "@envoy//test/integration/clusters:custom_static_cluster",
    ],
)

envoy_cc_test(
    name = "cilium_websocket_decap_integration_test",
    srcs = ["cilium_websocket_decap_integration_test.cc"],
    data = [
        "//proxylib:libcilium.so",
    ],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_http_integration_lib",
        "//cilium:network_filter_lib",
        "//cilium:websocket_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
        "@envoy//source/extensions/filters/network/tcp_proxy:config",
    ],
)

envoy_cc_test(
    name = "cilium_websocket_codec_integration_test",
    srcs = ["cilium_websocket_codec_integration_test.cc"],
    data = [
        "//proxylib:libcilium.so",
    ],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_tcp_integration_lib",
        "//cilium:network_filter_lib",
        "//cilium:websocket_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
    ],
)

envoy_cc_test(
    name = "cilium_websocket_policy_integration_test",
    srcs = ["cilium_websocket_policy_integration_test.cc"],
    data = [
        "//proxylib:libcilium.so",
    ],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_http_integration_lib",
        ":cilium_tcp_integration_lib",
        "//cilium:l7policy_lib",
        "//cilium:network_filter_lib",
        "//cilium:websocket_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
        "@envoy//test/test_common:network_utility_lib",
    ],
)

envoy_cc_test(
    name = "cilium_websocket_encap_integration_test",
    srcs = ["cilium_websocket_encap_integration_test.cc"],
    data = [
        "//proxylib:libcilium.so",
    ],
    repository = "@envoy",
    deps = [
        ":bpf_metadata_lib",
        ":cilium_tcp_integration_lib",
        "//cilium:network_filter_lib",
        "//cilium:websocket_lib",
        "@envoy//source/extensions/clusters/logical_dns:logical_dns_cluster_lib",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/clusters/strict_dns:strict_dns_cluster_lib",
    ],
)

envoy_cc_test(
    name = "bpf_metadata_integration_test",
    srcs = ["bpf_metadata_integration_test.cc"],
    repository = "@envoy",
    deps = [
        "//cilium:bpf_metadata_lib",
        "//cilium/api:bpf_metadata_cc_proto",
        "//cilium/api:npds_cc_proto",
        "//cilium/api:nphds_cc_proto",
        "@envoy//envoy/grpc:status",
        "@envoy//source/extensions/clusters/original_dst:original_dst_cluster_lib",
        "@envoy//source/extensions/clusters/static:static_cluster_lib",
        "@envoy//source/extensions/filters/network/tcp_proxy:config",
        "@envoy//test/common/grpc:grpc_client_integration_lib",
        "@envoy//test/integration:integration_lib",
        "@envoy//test/test_common:resources_lib",
        "@envoy//test/test_common:simulated_time_system_lib",
        "@envoy//test/test_common:utility_lib",
    ],
)

envoy_cc_test(
    name = "health_check_sink_test",
    srcs = [
        "health_check_sink_server.cc",
        "health_check_sink_server.h",
        "health_check_sink_test.cc",
    ],
    repository = "@envoy",
    deps = [
        ":uds_server_lib",
        "//cilium:health_check_sink_lib",
        "@envoy//envoy/grpc:status",
        "@envoy//envoy/http:codec_interface",
        "@envoy//envoy/network:address_interface",
        "@envoy//source/common/common:assert_lib",
        "@envoy//test/mocks/access_log:access_log_mocks",
        "@envoy//test/mocks/server:health_checker_factory_context_mocks",
        "@envoy//test/test_common:environment_lib",
        "@envoy//test/test_common:utility_lib",
        "@envoy_api//envoy/config/core/v3:pkg_cc_proto",
    ],
)
