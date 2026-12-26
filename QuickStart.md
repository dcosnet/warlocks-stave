# Quick Start

## Requirements

| Component | Needed for |
|---|---|
| Rust 1.82 or newer | Everything |
| X11 or Wayland client libraries | `gui_demo` (egui) |
| clang with the BPF target, libbpf headers | Only the `ebpf` feature |
| A JDK | Only the JNI bridge |

## Build

```bash
git clone https://github.com/dcosnet/warlocks-stave.git
cd warlocks-stave
cargo run --bin environment_check    # what is there, what is missing
./build.sh                           # release library and tools
./build.sh --ebpf                    # the same, plus the eBPF probe
```

## Try it

Two terminals:

```bash
# 1: the engine, listening on $XDG_RUNTIME_DIR/stave_bridge_ipc.sock
./target/release/stave_daemon

# 2: send it a few frames; each reply is one JSON line
./target/release/ipc_client
```

The C ABI without IPC:

```bash
gcc -o demo demo.c -ldl && ./demo
```

The workspace:

```bash
./target/release/gui_demo
```

| Key | Action |
|---|---|
| Space | Play / pause |
| Right | One step |
| R | Reset |
| G | Graph view |
| Esc, Q | Quit |

## eBPF connect() tracing

Build with `./build.sh --ebpf`. Loading the probe needs CAP_BPF and CAP_PERFMON (or root) in the process that calls `LinuxEbpfEngine::spawn_kernel_hooks`; capabilities belong on that executable, not on the shared library:

```bash
sudo setcap cap_bpf,cap_perfmon+ep ./your-host-binary
```

The live test runs the probe for real (as root):

```bash
cargo test --features ebpf --lib --no-run      # prints the test binary path
sudo <test-binary> --ignored live_probe_sees_a_connect
```
