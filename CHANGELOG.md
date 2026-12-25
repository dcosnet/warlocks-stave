# Changelog

All notable changes to Warlock's Stave (`stave-core` crate) will be documented in this file.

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
