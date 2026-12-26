# Warlock's Stave

An execution-trace analysis engine for Linux, written in Rust. The library crate is `stave-core`.

A host (debugger, emulator, tracer) hands the engine one execution frame at a time: the instruction bytes at RIP and the EFLAGS value. The engine decodes the instruction, predicts where control goes next, lists what it writes, scans the bytes against pattern rules, accumulates a heatmap of where execution spends its time, and returns all of it as one JSON object. Alongside the frame pipeline it audits the running system: memory permission changes, IPC channel switching, firmware tables and outbound connections (eBPF).

It builds as `libstave_core.so` (C ABI and JNI) and as a Rust library, with an egui workspace and command-line tools.

**License:** [AGPL-3.0-only](LICENSE)

---

## The frame report

Every frame, whichever way it arrives (C ABI, JNI, IPC), produces one JSON object:

```json
{"status":"OK","frame":3,"rip":"0x0000000000007FF6","hex_coords":{"q":246,"r":127},
 "cell_hits":1,"instruction":"je near 0x800c","length":6,
 "branch":{"kind":"ConditionMet","target_address":32780},
 "side_effects":{"written_registers":[],"memory_writes":[],"flags_modified":false},
 "scope":"global","dictionary_labels":[],"signature_hits":[]}
```

| Field | Meaning |
|---|---|
| `frame` | Frames this engine has ingested |
| `hex_coords`, `cell_hits` | Heatmap cell of this RIP (its low two bytes) and how often it was hit |
| `instruction`, `length` | NASM-syntax text and length; `null` / 0 when the bytes do not decode |
| `branch` | `ConditionMet` / `ConditionNotMet` (Jcc), `Unconditional` (direct jmp/call), `DependsOnRcx` (LOOP, JrCXZ), `Indirect` (register/memory target, ret), `NonControlFlow` |
| `side_effects` | Registers written (explicit and implicit, e.g. RSP for push, RDX:RAX for mul), memory addresses written when known from the instruction alone (absolute and RIP-relative), whether RFLAGS change |
| `scope` | Registered function containing RIP, or `global` |
| `dictionary_labels`, `signature_hits` | Pattern rules found in the bytes |

## Core engine

### Branch evaluator

Decodes with iced-x86 (at most 15 bytes, so a buffer ending at an unmapped page is safe) and evaluates all sixteen Jcc conditions against EFLAGS (CF, PF, ZF, SF, OF) following the Intel SDM table. LOOP/LOOPcc/JrCXZ are reported as `DependsOnRcx` with their target, because EFLAGS alone does not decide them.

### Side-effect prediction

Uses iced-x86's instruction info: every register the instruction writes, memory writes whose address needs no register value, and whether RFLAGS are modified (`mov` leaves them alone, `xor` does not).

### Heatmap and markers

Each frame adds a hit to the cell of its RIP. Cells carry markers the timeline filters use (Alt+L/B/D/N in the engine's filter mask):

| Marker | Set by |
|---|---|
| InsideLoop | The engine, when a taken backward branch lands on the cell |
| BreakpointHit | The host: `set_breakpoint` / `stave_set_breakpoint` |
| BulkDiskRead, BulkNetworkStream | The host: `record_io` / `stave_record_io`, past 4096 bytes at the cell |

### Pattern scanner and signature rules

A dictionary of byte patterns (HTTP/HTTPS URLs, IsDebuggerPresent, ptrace, the Base64 alphabet, the MZ header) and a signature database (UPX, Petite, VMProtect markers, LoadLibraryA). Hosts register more rules with `SignatureDatabaseEngine::register_rule`. The `ExternalScannerProvider` trait is the interface for YARA, ClamAV or hash-lookup backends; stave-core ships none.

### Scope engine

Hosts register function ranges (`scope.register_function`); each frame reports the function it falls in.

### Section-aware diff

`calculate_section_aware_diff` pairs ELF/PE sections by name, so code that moved with its section still lines up, and compares them in 16-byte rows. Bytes past the end of the shorter section are Deleted (only in A) or Inserted (only in B), and so are sections present on one side only.

### State decay

Register and memory highlights carry a frame counter (120 frames, about 2 s at 60 FPS) and fade when it runs out.

---

## IPC listener

The listener is not started by loading the library. A host starts it with `stave_start_ipc_listener` (C), `startIpcListener` (Java) or `HybridIpcOrchestrator::launch` (Rust); `stave_daemon` runs one in the foreground.

| Environment | Transport |
|---|---|
| Host | Unix socket: `$STAVE_SOCKET`, else `$XDG_RUNTIME_DIR/stave_bridge_ipc.sock`, else `/tmp/stave-<uid>/stave_bridge_ipc.sock` (directory mode 0700, socket 0600) |
| Container (`/.dockerenv`, `/run/.containerenv`, Kubernetes, or `STAVE_CONTAINER_MODE`) | TCP on 127.0.0.1, port `$STAVE_PORT` or 21860 |

A second listener on a live socket is refused; a stale socket file is replaced; a non-socket file at the path is left alone and reported.

Wire format, client to engine, 31 bytes little-endian per frame:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | rip |
| 8 | 4 | eflags |
| 12 | 4 | buffer_len (bytes used, at most 15) |
| 16 | 15 | instruction bytes |

The engine answers every frame with the frame report as one line of JSON.

---

## System auditing

### Shellcode sentinel

Compares successive `/proc/<pid>/maps` snapshots by address overlap, so an `mprotect` that splits a mapping is still caught, and records:

- **Execute added to writable memory** (RW- to RWX, or a writable page becoming R-X)
- **Write added to executable memory** (R-X to RWX)
- **Execute removed** (RWX to RW-, possibly cleanup after injection)

`audit_rwx_memory(pid)` lists anonymous writable+executable regions (anonymous, `[heap]`, `[stack]`).

### IPC channel audit

`IpcAuditor` samples every readable process: unix sockets, D-Bus connections, TCP sockets and unnamed pipes, from `/proc/<pid>/fd`, `/proc/net/tcp*` and netlink sock_diag (which gives each unix socket's peer, so a client connected to `/run/dbus/system_bus_socket` or `$XDG_RUNTIME_DIR/bus` counts as a D-Bus connection). A process that drops a D-Bus connection while its unnamed pipe count rises is flagged: a switch from a monitored bus to a private channel. `spawn_ipc_sampler` runs the audit in the background and fills `IPC_STATE_MATRIX`, which the workspace shows with a pipe-count sparkline. Without root only your own processes are readable.

`scan_hidden_ipc_channels` lists `/dev/shm` segments with long random-looking names.

### Firmware

- UEFI variables (efivarfs) under vendor GUIDs outside the known list (UEFI global, image security database, shim, systemd-boot, Microsoft, fwupd, ...).
- ACPI tables (`/sys/firmware/acpi/tables`) whose signature the ACPI specification neither defines nor reserves, plus any WPBT table (firmware handing the OS an executable to run at boot).

### eBPF connect() tracing (feature `ebpf`, x86-64)

`ebpf/stave_probe.bpf.c` attaches to the raw tracepoint `sys_enter`, keeps `connect(2)` calls and reports pid, tid, uid, command, address family and the IPv4/IPv6 destination. Raw tracepoints need neither tracefs nor debugfs. `LinuxEbpfEngine::spawn_kernel_hooks(callback)` loads it and calls back per event until the returned handle is dropped. Loading needs CAP_BPF and CAP_PERFMON (or root) in the process that calls it.

---

## Workspace UI

`stave_ui::WarlockAppWorkspace` (egui 0.27) renders the heatmap as a crow grid, the disassembly stream, the register matrix with change highlighting, a hex view of the hovered cell, the firmware and IPC audit results, and an interactive graph view (pan, zoom, branch edges, per-node register HUD). It starts empty; the host fills it.

`gui_demo` traces a small counting loop through the real pipeline: a minimal register emulator supplies register values and EFLAGS, `ingest_frame` decides the branches, and the next RIP is the predicted one.

---

## Integration

### C ABI

```c
void* initialize_warlock_stave(void);
int   stave_start_ipc_listener(void* ctx);           /* 0 ok, -2 running, -3 bind failed */
const char* stave_ingest_frame(void* ctx, const uint8_t* buf, size_t len,
                               uint64_t rip, uint32_t eflags);
int   stave_record_io(void* ctx, uint64_t rip, int kind /* 0 disk, 1 network */, uint64_t bytes);
int   stave_set_breakpoint(void* ctx, uint64_t rip, int enabled);
void  free_stave_string(const char* str);
void  destroy_warlock_stave(void* ctx);
```

`demo.c` loads the library with dlopen and walks through these calls.

### JNI

`bridges/WarlockStaveBridge.java` (package `org.stave`) wraps the native methods `initializeWarlockStave`, `startIpcListener`, `staveIngestFrame` and `destroyWarlockStave`. Reports go to the `Consumer<String>` given to the constructor. Run the JVM with `-Djava.library.path=target/release` and, on current JDKs, `--enable-native-access=ALL-UNNAMED`.

### Rust

```rust
let mut engine = stave_core::HexHeatmapEngine::new();
let report = engine.ingest_frame(&[0x74, 0x05], 0x1000, 0x246);
println!("{}", report.to_json());
```

`cargo doc --open` has the full API with safety notes.

---

## Tools

| Binary | Purpose |
|---|---|
| `stave_daemon` | IPC listener in the foreground; prints each report (`--tcp PORT`, `--socket PATH`) |
| `ipc_client` | Sends a short instruction sequence to a running daemon and prints the replies |
| `gui_demo` | Workspace demo (Space play/pause, Right step, R reset, G graph view, Esc/Q quit) |
| `environment_check` | Checks rustc, clang's BPF target, libbpf headers, procfs, sock_diag |

---

## Future work

- Debugger-style hotkeys in the workspace (go to address, pattern search, step into/over, follow pointer).
- Struct overlay parser for casting C struct definitions onto the hex view.
- Inline micro-assembler for patching opcodes from the UI.
- ExternalScannerProvider implementations (YARA, ClamAV).

---

## Project structure

```
warlocks-stave/
├── Cargo.toml
├── build.sh                         # release build; --ebpf adds the probe
├── demo.c                           # C ABI walkthrough
├── LICENSE  README.md  QuickStart.md  CHANGELOG.md  THIRD_PARTY_NOTICES.md
├── assets/crow.png                  # heatmap marker (crow.webp: source art)
├── bridges/WarlockStaveBridge.java  # JNI wrapper
├── ebpf/stave_probe.bpf.c           # eBPF probe source (built into ebpf_bin/)
└── src/
    ├── lib.rs                       # engine, IPC listener, C ABI, JNI
    ├── ebpf.rs                      # probe loader and event decoding
    ├── polymorphic_ipc.rs           # IPC audit, RWX memory, /dev/shm
    ├── firmware.rs                  # UEFI variables, ACPI tables
    ├── stave_ui.rs                  # egui workspace and graph view
    └── bin/                         # stave_daemon, ipc_client, gui_demo, environment_check
```

---

## Legal notices

Warlock's Stave is released under the GNU Affero General Public License v3.0 only. See [LICENSE](LICENSE) for the full text.

Product names in the documentation and code are trademarks of their owners, used to describe compatibility only. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
