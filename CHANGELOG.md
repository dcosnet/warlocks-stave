# Changelog

All notable changes to Warlock's Stave (`stave-core` crate) will be documented in this file.

## [8.0.0] - 2026-12-26

Linux only: the Windows port is gone. The C ABI, JNI names and the frame
report JSON changed (see below), hence the major version.

### Removed
- Windows support: the ETW "tap" (an empty trace session with no provider
  or consumer), the x64dbg/Wine plugin (it read the debugger's own thread
  and memory, not the debuggee's), MinGW build steps, the windows-sys
  dependency and every Windows/Wine/Proton mention
- MultiplatformTelemetryHub (it only printed a line per platform)
- The made-up cells, registers and disassembly the workspace started with
- tokio, tracing and lazy_static dependencies

### Fixed
- IPC: the TCP listener bound 0.0.0.0; it binds 127.0.0.1 only
- IPC: loading the library started a listener at once and every second
  `initialize_warlock_stave` deleted the first one's socket; binding
  errors panicked in a background thread. The listener now starts only on
  request, refuses a live socket, replaces only stale sockets, never
  deletes a non-socket file, lives in $XDG_RUNTIME_DIR (or a 0700
  directory) with mode 0600, and removes its socket when stopped
- IPC: every frame's branch, pattern and signature results were computed
  and thrown away; each frame is now answered with its report
- eBPF: build.sh generated a probe that returned 0 and wrote an empty
  stub when clang was missing; the loader looked for a program and map
  the probe did not have, included the object from outside the crate and
  called a read API aya 0.11 does not have, so `--features ebpf` never
  built. The probe is real source (ebpf/stave_probe.bpf.c): a raw
  tracepoint on sys_enter reporting each connect() with pid, uid, command
  and destination; tested live as root
- JNI: `initializeWarlockStave` and `destroyWarlockStave` had no native
  side (UnsatisfiedLinkError); failures panicked across the FFI boundary;
  the Java listener method was empty
- Branch evaluator: only JE/JNE/JG/JL were evaluated; all sixteen Jcc
  conditions follow EFLAGS now. Indirect jmp/call and ret claimed an
  unconditional branch to address 0; LOOP/JrCXZ reported no control flow
- Side effects: "flags affected" was true for every non-branch
  instruction (mov included) and implicit writes were missing; memory
  writes reported a displacement as an address even with a base register.
  The prediction now uses iced-x86's register, memory and RFLAGS info
- Shellcode sentinel: regions were matched by exact bounds, so an
  mprotect that split a mapping went unseen; matching is by overlap
- Section diff: the last partial 16-byte row of each section and any
  size difference were ignored; sections on one side only were skipped
- Firmware: four GUID prefixes (two mislabelled) flagged nearly every UEFI
  variable as "unauthorized", and six ACPI names flagged most real tables.
  The lists follow the UEFI vendors and the ACPI specification; WPBT is
  reported on its own
- "io_activity" in the report counted an MZ match as disk I/O and a URL
  as network I/O; I/O now comes from the host (`record_io`)
- The IPC evasion matrix was never filled, so the workspace always said
  "stable"
- gui_demo invented register values, hard-coded wrong disassembly, and
  its branch_taken check matched no outcome
- demo.c passed EFLAGS with ZF set for its "ZF clear" frame
- LICENSE held only the AGPL notice; it is the full license text now
- 13 `Stroke::new` float literals that a future compiler rejects

### Added
- IPC channel audit (IpcAuditor, spawn_ipc_sampler): unix sockets, D-Bus
  connections (via netlink sock_diag peers), TCP sockets and pipes per
  process; flags a process that drops D-Bus while opening pipes
- `HexHeatmapEngine::ingest_frame` and `FrameReport`, shared by the C ABI,
  JNI and IPC; reports carry the NASM text, length, branch, side effects
  and scope
- Loop marking (a taken backward branch landing on a cell), host-reported
  I/O and breakpoints: `record_io`, `set_breakpoint`, `stave_record_io`,
  `stave_set_breakpoint`, `stave_start_ipc_listener`
- `stave_daemon` (foreground listener) and `ipc_client` (replaces
  simulate_evasion_telemetry, which sent frames to a daemon nothing
  started)
- Tests: Jcc truth table, side effects, sentinel, section diff, IPC over a
  socket and TCP, C ABI, sock_diag, firmware lists, eBPF event decoding,
  the demo trace (34 total, plus the root-only live probe test)

### Changed
- Cargo metadata: author, repository github.com/dcosnet/warlocks-stave
- The firmware audit in the workspace runs every 30 s instead of every
  frame
- JNI: `staveIngestGhidraFrame` is `staveIngestFrame` and honours the
  buffer's position and limit

## [7.1.3] - 2026-07-06

### Fixed (2026-12-18 QA pass)
- Did not compile: the crow texture used `egui::load::load_image_from_memory`, which egui 0.27 does not have. The embedded PNG is now decoded with the `image` crate (PNG only) into an `egui::ColorImage`; a unit test checks that `assets/crow.png` decodes

### Changed
- Crow markers are drawn from an embedded image (`assets/crow.png`, loaded once as an egui texture) instead of vector silhouettes; crow spacing 42 → 30 px
- Graph view uses a spreadsheet layout (6 nodes per row) instead of a 2-row wide layout; the view starts panned half a row down

### Added
- Hovering a crow cell drives the panels below: a status bar (cell, address, hits, breakpoint), a hex dump at the cell's address, disassembly lines near the address highlighted with `>>`, and a cell context header

### Removed
- Auto-fit of the graph view when the node count changes

## [7.1.2] - 2026-07-04

### Fixed
- `abs()` on ambiguous integer type in crow grid initialization — explicit `i32` loop bounds
- `panel_stroke` field removed (does not exist on egui 0.27.0 `Visuals`)

### Added
- Interactive graph view (toggle via "Graph View >>" button or `G` key)
  - Pan/zoom canvas with mouse drag + scroll wheel (0.1x–5.0x zoom range)
  - Instruction nodes with address, bytes, ASM, hit-count badges, breakpoint markers
  - Fall-through, branch-taken (cubic bezier), and branch-not-taken edge rendering
  - HUD popup on node selection showing full register state, branch info, dict labels
  - Background reference grid, zoom-level indicator, node/edge counters
  - Culling for off-screen nodes and edges
- Graph data populated live from instruction stream (address, bytes, ASM, branch metadata, register snapshots)

### Changed
- Workspace layout now branches between crow-grid view and graph view via `GraphViewData.active` flag
- Q1<->Q2 decorative cubic-bezier connector retained in workspace view

## [7.0.0] - 2026-07-04

### Added
- Core engine with hexagonal heatmap timeline (axial coordinates, f64 pixel raycasting)
- Predictive branch evaluator (iced-x86 1.21.0, 15-byte safe decoder bounds)
- Dictionary scanner with default threat-hunting library (6 rules)
- Pluggable signature database engine with `ExternalScannerProvider` trait
- Mirror Illusion section-aware binary diff engine
- Tri-Tier Scope Engine (Global, Local, Micro)
- State Decay System for mutation highlight fadeout
- Shellcode Sentinel (memory permission transition monitor via `/proc/<pid>/maps`)
- Self-assembling IPC: Unix sockets, TCP loopback, named-pipe translation
- Thread-safe core via `Arc<Mutex<HexHeatmapEngine>>`
- C-FFI boundary layer (4 public functions with `#[no_mangle]`)
- JNI extension for Java-based host integration
- egui 0.27.0 4-quarter workspace UI
- Linux eBPF kernel tracing (aya 0.11.0, kprobe on `sys_enter_connect`)
- Windows ETW real-time telemetry session
- Polymorphic IPC evasion detection with Shannon entropy analysis
- UEFI NVRAM and ACPI table firmware analysis
- Pre-flight environment validator binary
- Evasion telemetry simulation binary
- Cross-compilation support for Wine plugin bridge (MinGW)
- Comprehensive unit test suite (14 tests)
- `rustdoc` examples on all FFI functions

### Design Decisions
- Engine is permanent; UI is disposable (Unix Philosophy)
- Host environments are untrusted; core has zero UI toolkit dependencies
- All IPC and FFI communication uses stateless JSON-Lines protocol
- Error paths return static data-segment strings to prevent host memory leaks
- `setcap` is never called inside the build script; printed as optional post-build step
