#!/usr/bin/env bash
# Builds Warlock's Stave.
#
#   ./build.sh           library + tools (release)
#   ./build.sh --ebpf    also compile the eBPF probe and build with
#                        --features ebpf (needs clang with the BPF target
#                        and the libbpf headers)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

features=()
if [[ ${1:-} == --ebpf ]]; then
    if ! clang -print-targets 2>/dev/null | grep -q bpf; then
        echo "build.sh: clang with the BPF target is required for --ebpf" >&2
        exit 1
    fi
    if [[ ! -f /usr/include/bpf/bpf_helpers.h ]]; then
        echo "build.sh: bpf/bpf_helpers.h (libbpf headers) is required for --ebpf" >&2
        exit 1
    fi
    mkdir -p ebpf_bin
    clang -O2 -g -Wall -target bpf -c ebpf/stave_probe.bpf.c -o ebpf_bin/stave_probe.o
    echo "eBPF probe: ebpf_bin/stave_probe.o"
    features=(--features ebpf)
elif [[ -n ${1:-} ]]; then
    echo "usage: ./build.sh [--ebpf]" >&2
    exit 2
fi

cargo build --release "${features[@]}"
echo "Library: target/release/libstave_core.so"
echo "Tools:   target/release/{stave_daemon,ipc_client,gui_demo,environment_check}"
if (( ${#features[@]} )); then
    echo
    echo "Loading the probe needs CAP_BPF and CAP_PERFMON (or root) in the"
    echo "process that calls LinuxEbpfEngine::spawn_kernel_hooks."
fi
