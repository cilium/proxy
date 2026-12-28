load("@bazel_skylib//rules:copy_file.bzl", "copy_file")
load(
    "@envoy//bazel:envoy_build_system.bzl",
    "envoy_cc_binary",
    "envoy_package",
)

licenses(["notice"])  # Apache 2

envoy_package()

exports_files([
    "linux/bpf.h",
    "linux/bpf_common.h",
    "linux/type_mapper.h",
])

cc_binary(
    name = "cilium-envoy-starter",
    deps = [
        "//starter:main_entry_lib",
    ],
)

envoy_cc_binary(
    name = "cilium-envoy",
    deps = [
        # Cilium filters.
        "//cilium:health_check_sink_lib",
        "//cilium:bpf_metadata_lib",
        "//cilium:network_filter_lib",
        "//cilium:l7policy_lib",
        "//cilium:websocket_lib",
        "//cilium:tls_wrapper_lib",
        "@envoy//source/exe:envoy_main_entry_lib",
    ],
)

copy_file(
    name = "cilium-envoy-healthcheck",
    src = "//healthcheck:cilium-envoy-healthcheck",
    out = "bin/cilium-envoy-healthcheck",
    is_executable = True,
)

sh_test(
    name = "envoy_binary_test",
    srcs = ["envoy_binary_test.sh"],
    data = [":cilium-envoy"],
)
