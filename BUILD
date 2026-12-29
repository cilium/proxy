load("@bazel_skylib//rules:copy_file.bzl", "copy_file")
load(
    "@envoy//bazel:envoy_build_system.bzl",
    "envoy_cc_binary",
    "envoy_package",
)
load("@rules_cc//cc:cc_binary.bzl", "cc_binary")
load("@rules_shell//shell:sh_binary.bzl", "sh_binary")
load("@rules_shell//shell:sh_test.bzl", "sh_test")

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

sh_binary(
    name = "check_format.py",
    srcs = ["@envoy//tools/code_format:check_format.py"],
    data = [
        ":envoy_build_fixer.py",
        ":header_order.py",
    ],
)

sh_binary(
    name = "header_order.py",
    srcs = ["@envoy//tools/code_format:header_order.py"],
)

sh_binary(
    name = "envoy_build_fixer.py",
    srcs = ["@envoy//tools/code_format:envoy_build_fixer.py"],
)
