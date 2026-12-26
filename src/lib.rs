// ============================================================================
// WARLOCK'S STAVE: core library (stave-core)
// ============================================================================
//
// A host (debugger, emulator, tracer) hands the engine one execution frame
// at a time: the instruction bytes at RIP and the EFLAGS value. The engine
// decodes the instruction, predicts the branch outcome and side effects,
// scans the bytes against pattern rules, accumulates the heatmap and
// returns the result as one JSON object.
//
// Entry points: the Rust API (HexHeatmapEngine::ingest_frame), the C ABI
// (initialize_warlock_stave / stave_ingest_frame / ...), JNI
// (org.stave.WarlockStaveBridge) and the IPC listener
// (HybridIpcOrchestrator), which a host starts explicitly.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io::{ErrorKind, Read, Write};
use std::os::raw::{c_char, c_int};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

pub mod ebpf;
pub mod firmware;
pub mod polymorphic_ipc;
pub mod stave_ui;

use async_trait::async_trait;
use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Formatter, Instruction,
    InstructionInfoFactory, NasmFormatter, OpAccess, OpKind, Register,
};
use jni::objects::{JByteBuffer, JObject};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use serde::Serialize;

pub use ebpf::{EbpfHandle, KernelTraceEvent, LinuxEbpfEngine};
pub use firmware::HardwareFirmwareAnalyzer;
pub use polymorphic_ipc::*;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Square root of 3, used by the hexagonal pixel-raycaster.
pub const SQRT_3: f64 = 1.732_050_807_568_877_2;

/// Longest x86 instruction; the decoder never reads past it.
pub const MAX_INSTRUCTION_LEN: usize = 15;

/// Returned on error paths of the C ABI. It lives in the data segment, so a
/// host that forgets to free it leaks nothing; free_stave_string ignores it.
const STATIC_FFI_ERROR: &str =
    "{\"status\":\"ERROR\",\"message\":\"Invalid null parameters passed to core\"}\0";

/// Bytes of disk or network I/O at one cell that mark it as bulk I/O.
pub const BULK_IO_THRESHOLD: u64 = 4096;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ============================================================================
// HEX HEATMAP & PIXEL-RAYCASTER
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct HexCoordinate {
    pub q: i32,
    pub r: i32,
}

impl HexCoordinate {
    /// Cell of an instruction address: the low two bytes of RIP.
    pub fn for_rip(rip: u64) -> Self {
        Self { q: (rip & 0xFF) as i32, r: ((rip >> 8) & 0xFF) as i32 }
    }
}

pub struct FractionalHex {
    pub q: f64,
    pub r: f64,
    pub s: f64,
}

/// Markers attached to cells; the timeline filters (Alt+L/B/D/N) use them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum TimelineSemanticMarker {
    /// Reached again through a backward branch.
    InsideLoop,
    BreakpointHit,
    ModuleLoaded,
    BulkDiskRead,
    BulkNetworkStream,
}

/// I/O reported by the host for the instruction at a given RIP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoKind {
    Disk,
    Network,
}

/// State of one hexagonal cell.
pub struct HexCellState {
    pub coordinate: HexCoordinate,
    /// RIP of every frame that landed in this cell.
    pub associated_ticks: Vec<u64>,
    pub total_disk_bytes: u64,
    /// Instruction bytes ingested at this cell.
    pub total_mem_bytes: u64,
    pub total_net_bytes: u64,
    pub has_breakpoint: bool,
    pub markers: HashSet<TimelineSemanticMarker>,
}

impl HexCellState {
    fn new(coordinate: HexCoordinate) -> Self {
        Self {
            coordinate,
            associated_ticks: Vec::new(),
            total_disk_bytes: 0,
            total_mem_bytes: 0,
            total_net_bytes: 0,
            has_breakpoint: false,
            markers: HashSet::new(),
        }
    }
}

/// Central analysis engine; shared as Arc<Mutex<HexHeatmapEngine>>.
pub struct HexHeatmapEngine {
    pub cell_matrix: HashMap<HexCoordinate, HexCellState>,
    pub max_intensity_found: u64,
    pub frames_ingested: u64,
    pub hunting_dictionary: Vec<DictionaryRule>,
    pub signature_db: SignatureDatabaseEngine,
    pub scope: ScopeEngine,
    pub active_filter_mask: u8,
    /// Target of the last taken backward branch, to spot loop bodies.
    loop_target: Option<u64>,
}

impl Default for HexHeatmapEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl HexHeatmapEngine {
    pub fn new() -> Self {
        let mut signature_db = SignatureDatabaseEngine::new();
        signature_db.load_default_heuristics();
        Self {
            cell_matrix: HashMap::new(),
            max_intensity_found: 0,
            frames_ingested: 0,
            hunting_dictionary: DictionaryRule::get_default_hunting_library(),
            signature_db,
            scope: ScopeEngine::new(),
            active_filter_mask: 0x00,
            loop_target: None,
        }
    }

    fn cell_mut(&mut self, rip: u64) -> &mut HexCellState {
        let coord = HexCoordinate::for_rip(rip);
        self.cell_matrix.entry(coord).or_insert_with(|| HexCellState::new(coord))
    }

    /// Runs one execution frame through the pipeline and returns its report.
    /// Only the first 15 bytes are decoded; all of `bytes` is pattern-scanned.
    pub fn ingest_frame(&mut self, bytes: &[u8], rip: u64, eflags: u32) -> FrameReport {
        self.frames_ingested += 1;
        let decoded = decode_one(bytes, rip);
        let branch = BranchEvaluator::evaluate_execution_flow(bytes, rip, eflags);
        let side_effects = self.scope.predict_side_effects(bytes, rip);
        self.scope.update_scope_for_rip(rip);

        let entering_loop = self.loop_target == Some(rip);
        let cell = self.cell_mut(rip);
        cell.associated_ticks.push(rip);
        cell.total_mem_bytes += bytes.len() as u64;
        if entering_loop {
            cell.markers.insert(TimelineSemanticMarker::InsideLoop);
        }
        let hits = cell.associated_ticks.len() as u64;
        let coordinate = cell.coordinate;
        self.max_intensity_found = self.max_intensity_found.max(hits);

        self.loop_target = match branch {
            BranchOutcome::ConditionMet { target_address }
            | BranchOutcome::Unconditional { target_address }
                if target_address <= rip =>
            {
                Some(target_address)
            }
            _ => None,
        };

        let dictionary_labels = MemoryScanner::scan_buffer(bytes, &self.hunting_dictionary)
            .into_iter()
            .map(|m| m.label)
            .collect::<Vec<_>>();
        let signature_hits = self.signature_db.evaluate_buffer(bytes);

        FrameReport {
            status: "OK",
            frame: self.frames_ingested,
            rip: format!("{rip:#018X}"),
            hex_coords: coordinate,
            cell_hits: hits,
            instruction: decoded.as_ref().map(|d| d.text.clone()),
            length: decoded.as_ref().map(|d| d.length).unwrap_or(0),
            branch,
            side_effects,
            scope: match &self.scope.current_tier {
                ScopeTier::Local { function_name, .. } => function_name.clone(),
                _ => "global".to_string(),
            },
            dictionary_labels,
            signature_hits,
        }
    }

    /// Records host-observed I/O for the instruction at `rip`; cells past
    /// BULK_IO_THRESHOLD bytes get the bulk-I/O marker.
    pub fn record_io(&mut self, rip: u64, kind: IoKind, bytes: u64) {
        let cell = self.cell_mut(rip);
        let (total, marker) = match kind {
            IoKind::Disk => (&mut cell.total_disk_bytes, TimelineSemanticMarker::BulkDiskRead),
            IoKind::Network => (&mut cell.total_net_bytes, TimelineSemanticMarker::BulkNetworkStream),
        };
        *total += bytes;
        if *total >= BULK_IO_THRESHOLD {
            cell.markers.insert(marker);
        }
    }

    /// Sets or clears the breakpoint flag of the cell holding `rip`.
    pub fn set_breakpoint(&mut self, rip: u64, enabled: bool) {
        let cell = self.cell_mut(rip);
        cell.has_breakpoint = enabled;
        if enabled {
            cell.markers.insert(TimelineSemanticMarker::BreakpointHit);
        } else {
            cell.markers.remove(&TimelineSemanticMarker::BreakpointHit);
        }
    }

    /// Converts screen pixels to axial hex coordinates (f64 math).
    pub fn pixel_to_axial(
        &self,
        px: f32,
        py: f32,
        radius: f32,
        origin_x: f32,
        origin_y: f32,
    ) -> HexCoordinate {
        let lx = (px - origin_x) as f64;
        let ly = (py - origin_y) as f64;
        let r_val = radius as f64;

        let frac_q = (2.0 / 3.0 * lx) / r_val;
        let frac_r = (-1.0 / 3.0 * lx + SQRT_3 / 3.0 * ly) / r_val;
        let frac_s = -frac_q - frac_r;

        self.round_to_nearest_hex(FractionalHex { q: frac_q, r: frac_r, s: frac_s })
    }

    fn round_to_nearest_hex(&self, frac: FractionalHex) -> HexCoordinate {
        let mut q = frac.q.round() as i32;
        let mut r = frac.r.round() as i32;
        let s = frac.s.round() as i32;

        let q_diff = (q as f64 - frac.q).abs();
        let r_diff = (r as f64 - frac.r).abs();
        let s_diff = (s as f64 - frac.s).abs();

        if q_diff > r_diff && q_diff > s_diff {
            q = -r - s;
        } else if r_diff > s_diff {
            r = -q - s;
        }

        HexCoordinate { q, r }
    }

    /// Whether a cell passes the active filters (Alt+L / B / D / N).
    pub fn is_cell_visible(&self, cell: &HexCellState) -> bool {
        const FILTERS: [(u8, TimelineSemanticMarker); 4] = [
            (0b0001, TimelineSemanticMarker::InsideLoop),
            (0b0010, TimelineSemanticMarker::BreakpointHit),
            (0b0100, TimelineSemanticMarker::BulkDiskRead),
            (0b1000, TimelineSemanticMarker::BulkNetworkStream),
        ];
        FILTERS
            .iter()
            .all(|(bit, marker)| self.active_filter_mask & bit == 0 || cell.markers.contains(marker))
    }
}

/// Result of one frame, serialised as the JSON the C ABI, JNI and IPC
/// clients receive.
#[derive(Debug, Clone, Serialize)]
pub struct FrameReport {
    pub status: &'static str,
    pub frame: u64,
    pub rip: String,
    pub hex_coords: HexCoordinate,
    pub cell_hits: u64,
    /// NASM-syntax text, or null when the bytes do not decode.
    pub instruction: Option<String>,
    pub length: usize,
    pub branch: BranchOutcome,
    pub side_effects: MicroSideEffect,
    /// Registered function containing RIP, or "global".
    pub scope: String,
    pub dictionary_labels: Vec<String>,
    pub signature_hits: Vec<String>,
}

impl FrameReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|e| {
            format!("{{\"status\":\"ERROR\",\"message\":\"{}\"}}", e.to_string().replace('"', "'"))
        })
    }
}

/// One decoded instruction: its length and NASM text.
pub struct DecodedInstruction {
    pub length: usize,
    pub text: String,
}

/// Decodes the first instruction of `bytes` at `rip` (64-bit mode).
pub fn decode_one(bytes: &[u8], rip: u64) -> Option<DecodedInstruction> {
    let instruction = decode_instruction(bytes, rip)?;
    let mut formatter = NasmFormatter::new();
    let o = formatter.options_mut();
    o.set_hex_prefix("0x");
    o.set_hex_suffix("");
    o.set_uppercase_hex(false);
    o.set_leading_zeros(false);
    o.set_branch_leading_zeros(false);
    o.set_space_after_operand_separator(true);
    let mut text = String::new();
    formatter.format(&instruction, &mut text);
    Some(DecodedInstruction { length: instruction.len(), text })
}

fn decode_instruction(bytes: &[u8], rip: u64) -> Option<Instruction> {
    let window = &bytes[..bytes.len().min(MAX_INSTRUCTION_LEN)];
    if window.is_empty() {
        return None;
    }
    let mut decoder = Decoder::with_ip(64, window, rip, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    decoder.decode_out(&mut instruction);
    (!instruction.is_invalid()).then_some(instruction)
}

// ============================================================================
// BRANCH EVALUATOR
// ============================================================================

/// Predicted control flow of one instruction under the given EFLAGS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind")]
pub enum BranchOutcome {
    ConditionMet { target_address: u64 },
    ConditionNotMet,
    Unconditional { target_address: u64 },
    /// LOOP / LOOPcc / JrCXZ: the outcome depends on RCX, not EFLAGS alone.
    DependsOnRcx { target_address: u64 },
    /// Target comes from a register or memory (indirect jmp/call, ret).
    Indirect,
    NonControlFlow,
}

/// EFLAGS bits used by condition codes.
const CF: u32 = 1 << 0;
const PF: u32 = 1 << 2;
const ZF: u32 = 1 << 6;
const SF: u32 = 1 << 7;
const OF: u32 = 1 << 11;

/// Whether condition code `cc` holds for `eflags` (Intel SDM, Jcc table).
pub fn condition_holds(cc: ConditionCode, eflags: u32) -> bool {
    let set = |bit: u32| eflags & bit != 0;
    match cc {
        ConditionCode::None => true,
        ConditionCode::o => set(OF),
        ConditionCode::no => !set(OF),
        ConditionCode::b => set(CF),
        ConditionCode::ae => !set(CF),
        ConditionCode::e => set(ZF),
        ConditionCode::ne => !set(ZF),
        ConditionCode::be => set(CF) || set(ZF),
        ConditionCode::a => !set(CF) && !set(ZF),
        ConditionCode::s => set(SF),
        ConditionCode::ns => !set(SF),
        ConditionCode::p => set(PF),
        ConditionCode::np => !set(PF),
        ConditionCode::l => set(SF) != set(OF),
        ConditionCode::ge => set(SF) == set(OF),
        ConditionCode::le => set(ZF) || set(SF) != set(OF),
        ConditionCode::g => !set(ZF) && set(SF) == set(OF),
    }
}

pub struct BranchEvaluator;

impl BranchEvaluator {
    /// Predicts the control flow of the instruction at `rip`. Decodes at
    /// most 15 bytes, so a short buffer at the end of a page is safe.
    pub fn evaluate_execution_flow(bytes: &[u8], rip: u64, eflags: u32) -> BranchOutcome {
        let Some(instruction) = decode_instruction(bytes, rip) else {
            return BranchOutcome::NonControlFlow;
        };
        let near = matches!(
            instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        );
        match instruction.flow_control() {
            FlowControl::UnconditionalBranch | FlowControl::Call if near => {
                BranchOutcome::Unconditional { target_address: instruction.near_branch_target() }
            }
            FlowControl::UnconditionalBranch
            | FlowControl::Call
            | FlowControl::IndirectBranch
            | FlowControl::IndirectCall
            | FlowControl::Return => BranchOutcome::Indirect,
            FlowControl::ConditionalBranch if instruction.is_jcc_short_or_near() => {
                if condition_holds(instruction.condition_code(), eflags) {
                    BranchOutcome::ConditionMet { target_address: instruction.near_branch_target() }
                } else {
                    BranchOutcome::ConditionNotMet
                }
            }
            FlowControl::ConditionalBranch if near => {
                BranchOutcome::DependsOnRcx { target_address: instruction.near_branch_target() }
            }
            _ => BranchOutcome::NonControlFlow,
        }
    }
}

// ============================================================================
// DICTIONARY SCANNER & SIGNATURE DATABASE
// ============================================================================

/// A byte pattern searched for in every frame.
pub struct DictionaryRule {
    pub label: String,
    pub pattern: Vec<u8>,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct DictionaryMatch {
    pub label: String,
    pub start_offset: usize,
    pub length: usize,
}

impl DictionaryRule {
    fn rule(label: &str, pattern: &[u8], description: &str) -> Self {
        Self { label: label.into(), pattern: pattern.to_vec(), description: description.into() }
    }

    /// Default hunting rules: URLs, anti-debug APIs, the Base64 alphabet,
    /// and the PE header magic.
    pub fn get_default_hunting_library() -> Vec<Self> {
        vec![
            Self::rule("NET_URI_HTTP", b"http://", "Outbound HTTP connection string"),
            Self::rule("NET_URI_HTTPS", b"https://", "HTTPS connection string"),
            Self::rule("ANTI_DBG_PRESENT", b"IsDebuggerPresent", "Anti-debug presence check API"),
            Self::rule("ANTI_DBG_PTRACE", b"ptrace", "Process trace request (Linux)"),
            Self::rule(
                "CRYPTO_BASE64",
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
                "Base64 encoding alphabet",
            ),
            Self::rule("PE_MAGIC_HEADER", b"MZ", "Embedded PE executable header"),
        ]
    }
}

/// Linear search of a buffer against a rule set.
pub struct MemoryScanner;

impl MemoryScanner {
    pub fn scan_buffer(buffer: &[u8], dictionary: &[DictionaryRule]) -> Vec<DictionaryMatch> {
        let mut matches = Vec::new();
        for rule in dictionary {
            if rule.pattern.is_empty() {
                continue;
            }
            for (i, window) in buffer.windows(rule.pattern.len()).enumerate() {
                if window == rule.pattern.as_slice() {
                    matches.push(DictionaryMatch {
                        label: rule.label.clone(),
                        start_offset: i,
                        length: rule.pattern.len(),
                    });
                }
            }
        }
        matches
    }
}

/// A signature rule: a byte sequence with an id, source and severity.
#[derive(Debug, Clone)]
pub struct SignatureRule {
    pub rule_id: String,
    pub engine_source: String,
    pub pattern: Vec<u8>,
    pub description: String,
    pub severity: u8, // 0=info, 1=low, 2=medium, 3=high, 4=critical
}

/// Signature rules evaluated against each buffer.
#[derive(Default)]
pub struct SignatureDatabaseEngine {
    pub active_rules_count: u32,
    rules: Vec<SignatureRule>,
}

impl SignatureDatabaseEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_rule(&mut self, rule: SignatureRule) {
        self.active_rules_count += 1;
        self.rules.push(rule);
    }

    /// Packer and injection markers.
    pub fn load_default_heuristics(&mut self) {
        let defaults: [(&str, &[u8], &str, u8); 4] = [
            ("SIG_UPX_PACKED", b"UPX0", "UPX-compressed binary section marker", 1),
            ("SIG_PETITE_PACKED", b"petite", "Petite packer section header", 1),
            ("SIG_VM_PROTECT", b".vmp0", "VMProtect virtualization section marker", 3),
            ("SIG_IMPORT_DLL_INJECT", b"LoadLibraryA", "Dynamic library loading API import", 2),
        ];
        for (id, pattern, description, severity) in defaults {
            self.register_rule(SignatureRule {
                rule_id: id.to_string(),
                engine_source: "builtin".to_string(),
                pattern: pattern.to_vec(),
                description: description.to_string(),
                severity,
            });
        }
    }

    /// Rules found in `buffer`, one entry per rule.
    pub fn evaluate_buffer(&self, buffer: &[u8]) -> Vec<String> {
        self.rules
            .iter()
            .filter(|rule| {
                !rule.pattern.is_empty()
                    && buffer.windows(rule.pattern.len()).any(|w| w == rule.pattern.as_slice())
            })
            .map(|rule| format!("[{}] {} (severity: {})", rule.engine_source, rule.rule_id, rule.severity))
            .collect()
    }
}

// ============================================================================
// STRUCTURAL & SECTION-AWARE DIFF
// ============================================================================

/// Status of a byte (or entry) in the diff view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffStatus {
    Identical,
    Modified,
    Inserted,
    Deleted,
}

/// One row of the diff grid: up to 16 bytes from each side.
#[derive(Debug, Clone)]
pub struct DiffGridLine {
    pub file_a_offset: u64,
    pub file_a_bytes: Vec<u8>,
    pub file_b_offset: u64,
    pub file_b_bytes: Vec<u8>,
    pub per_byte_status: Vec<DiffStatus>,
    pub section_name: String,
}

/// An ELF/PE section: where it sits in the file and how long it is.
#[derive(Debug, Clone)]
pub struct BinarySectionBoundary {
    pub name: String,
    pub virtual_address: u64,
    pub file_offset: u64,
    pub size: u64,
}

/// Lightweight diff entry for heatmap integration.
#[derive(Debug, Clone)]
pub struct DiffEntry {
    pub address: u64,
    pub length: u8,
    pub status: DiffStatus,
}

/// Compares two instruction streams given as (address, length) pairs.
pub fn calculate_structural_diff(baseline: &[(u64, u8)], current: &[(u64, u8)]) -> Vec<DiffEntry> {
    let base_set: HashSet<(u64, u8)> = baseline.iter().copied().collect();
    let curr_set: HashSet<(u64, u8)> = current.iter().copied().collect();
    let base_addrs: HashSet<u64> = baseline.iter().map(|(a, _)| *a).collect();
    let curr_addrs: HashSet<u64> = current.iter().map(|(a, _)| *a).collect();
    let mut diffs = Vec::new();

    for &(address, length) in baseline {
        if !curr_set.contains(&(address, length)) {
            let status = if curr_addrs.contains(&address) { DiffStatus::Modified } else { DiffStatus::Deleted };
            diffs.push(DiffEntry { address, length, status });
        }
    }
    for &(address, length) in current {
        if !base_set.contains(&(address, length)) && !base_addrs.contains(&address) {
            diffs.push(DiffEntry { address, length, status: DiffStatus::Inserted });
        }
    }
    diffs.sort_by_key(|d| d.address);
    diffs
}

/// Bytes of a section inside `data`, clipped to the file.
fn section_bytes<'a>(data: &'a [u8], sec: Option<&BinarySectionBoundary>) -> (&'a [u8], u64) {
    match sec {
        Some(s) => {
            let start = (s.file_offset as usize).min(data.len());
            let end = start.saturating_add(s.size as usize).min(data.len());
            (&data[start..end], s.file_offset)
        }
        None => (&[], 0),
    }
}

fn diff_section(name: &str, a: &[u8], a_off: u64, b: &[u8], b_off: u64, out: &mut Vec<DiffGridLine>) {
    let longest = a.len().max(b.len());
    for row in (0..longest).step_by(16) {
        let ca = &a[row.min(a.len())..(row + 16).min(a.len())];
        let cb = &b[row.min(b.len())..(row + 16).min(b.len())];
        let width = ca.len().max(cb.len());
        let status: Vec<DiffStatus> = (0..width)
            .map(|i| match (ca.get(i), cb.get(i)) {
                (Some(x), Some(y)) if x == y => DiffStatus::Identical,
                (Some(_), Some(_)) => DiffStatus::Modified,
                (Some(_), None) => DiffStatus::Deleted,
                _ => DiffStatus::Inserted,
            })
            .collect();
        if status.iter().any(|s| *s != DiffStatus::Identical) {
            out.push(DiffGridLine {
                file_a_offset: a_off + row as u64,
                file_a_bytes: ca.to_vec(),
                file_b_offset: b_off + row as u64,
                file_b_bytes: cb.to_vec(),
                per_byte_status: status,
                section_name: name.to_string(),
            });
        }
    }
}

/// Section-aware binary diff: sections are paired by name, so code that
/// moved with its section still lines up. Rows hold 16 bytes; bytes past
/// the end of the shorter section are Deleted (only in A) or Inserted
/// (only in B), and so are whole sections present on one side.
pub fn calculate_section_aware_diff(
    data_a: &[u8],
    data_b: &[u8],
    sections_a: &[BinarySectionBoundary],
    sections_b: &[BinarySectionBoundary],
) -> Vec<DiffGridLine> {
    let mut grid_lines = Vec::new();
    for sec_a in sections_a {
        let sec_b = sections_b.iter().find(|s| s.name == sec_a.name);
        let (a, a_off) = section_bytes(data_a, Some(sec_a));
        let (b, b_off) = section_bytes(data_b, sec_b);
        diff_section(&sec_a.name, a, a_off, b, b_off, &mut grid_lines);
    }
    for sec_b in sections_b.iter().filter(|b| !sections_a.iter().any(|a| a.name == b.name)) {
        let (b, b_off) = section_bytes(data_b, Some(sec_b));
        diff_section(&sec_b.name, &[], 0, b, b_off, &mut grid_lines);
    }
    grid_lines
}

// ============================================================================
// SCOPE ENGINE
// ============================================================================

/// Analytical scope of a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeTier {
    /// Outside any registered function.
    Global,
    /// Inside a registered function.
    Local { function_name: String, start_rip: u64 },
    /// Single-instruction view.
    Micro,
}

/// Registers and memory an instruction writes, and whether it changes
/// RFLAGS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MicroSideEffect {
    /// Registers written, explicit operands and implicit ones (RSP for
    /// push, RDX:RAX for mul, ...).
    pub written_registers: Vec<String>,
    /// Addresses written whose value is known from the instruction alone
    /// (absolute and RIP-relative operands).
    pub memory_writes: Vec<u64>,
    /// True when the instruction modifies any RFLAGS bit.
    pub flags_modified: bool,
}

/// Tracks registered function ranges and the scope of the current RIP.
pub struct ScopeEngine {
    pub current_tier: ScopeTier,
    pub function_boundaries: HashMap<String, (u64, u64)>,
}

impl Default for ScopeEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopeEngine {
    pub fn new() -> Self {
        Self { current_tier: ScopeTier::Global, function_boundaries: HashMap::new() }
    }

    /// Sets the tier from the function ranges that contain `rip`.
    pub fn update_scope_for_rip(&mut self, rip: u64) {
        self.current_tier = self
            .function_boundaries
            .iter()
            .find(|(_, (start, end))| rip >= *start && rip < *end)
            .map(|(name, (start, _))| ScopeTier::Local { function_name: name.clone(), start_rip: *start })
            .unwrap_or(ScopeTier::Global);
    }

    /// Registers a function range [start, end).
    pub fn register_function(&mut self, name: String, start: u64, end: u64) {
        self.function_boundaries.insert(name, (start, end));
    }

    /// Side effects of the instruction at `rip`, from iced-x86's
    /// instruction info (used registers, used memory, RFLAGS written).
    pub fn predict_side_effects(&self, bytes: &[u8], rip: u64) -> MicroSideEffect {
        let Some(instruction) = decode_instruction(bytes, rip) else {
            return MicroSideEffect::default();
        };
        let writes = |a: OpAccess| {
            matches!(a, OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite)
        };
        let mut factory = InstructionInfoFactory::new();
        let info = factory.info(&instruction);

        let mut written_registers: Vec<String> = Vec::new();
        for used in info.used_registers().iter().filter(|u| writes(u.access())) {
            let name = format!("{:?}", used.register()).to_uppercase();
            if !written_registers.contains(&name) {
                written_registers.push(name);
            }
        }
        let memory_writes = info
            .used_memory()
            .iter()
            .filter(|m| writes(m.access()))
            .filter_map(|m| {
                // 64-bit mode: CS/DS/ES/SS have base 0; FS/GS and general
                // registers are unknown without the thread's state.
                m.virtual_address(0, |reg, _, _| {
                    matches!(reg, Register::CS | Register::DS | Register::ES | Register::SS).then_some(0)
                })
            })
            .collect();

        MicroSideEffect {
            written_registers,
            memory_writes,
            flags_modified: instruction.rflags_modified() != 0,
        }
    }
}

// ============================================================================
// EXTERNAL SCANNER INTERFACE
// ============================================================================

/// Aggregate result from a multi-engine lookup service.
#[derive(Debug, Clone)]
pub struct GlobalSpreadMetrics {
    pub detection_count: u32,
    pub total_scanners: u32,
    pub velocity_flag: String,
}

#[derive(Debug, Clone)]
pub enum ScanEngineStatus {
    Clean,
    Infected { threat_name: String },
    GlobalAwarenessUpdate(GlobalSpreadMetrics),
    Pending,
    Error(String),
}

/// Interface for scanner backends (a YARA or ClamAV binding, a hash
/// lookup service). stave-core ships no implementation; hosts plug theirs
/// in.
#[async_trait]
pub trait ExternalScannerProvider: Send + Sync {
    fn name(&self) -> &'static str;
    async fn scan_file_path(&self, path: &std::path::Path) -> ScanEngineStatus;
    async fn scan_hash(&self, sha256: &str) -> ScanEngineStatus;
}

// ============================================================================
// IPC LISTENER
// ============================================================================

/// Default TCP port of the loopback transport.
pub const DEFAULT_IPC_PORT: u16 = 21860;

/// Where the listener accepts frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcTransport {
    UnixSocket(PathBuf),
    /// TCP on 127.0.0.1 only.
    TcpLoopback(u16),
}

/// One frame on the wire, little-endian, 31 bytes:
/// u64 rip, u32 eflags, u32 buffer_len (bytes used, <= 15), u8[15] bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramePayload {
    pub rip: u64,
    pub eflags: u32,
    pub buffer_len: u32,
    pub bytes: [u8; 15],
}

impl FramePayload {
    pub const WIRE_SIZE: usize = 31;

    pub fn new(rip: u64, eflags: u32, instruction: &[u8]) -> Self {
        let mut bytes = [0u8; 15];
        let n = instruction.len().min(15);
        bytes[..n].copy_from_slice(&instruction[..n]);
        Self { rip, eflags, buffer_len: n as u32, bytes }
    }

    pub fn encode(&self) -> [u8; Self::WIRE_SIZE] {
        let mut out = [0u8; Self::WIRE_SIZE];
        out[0..8].copy_from_slice(&self.rip.to_le_bytes());
        out[8..12].copy_from_slice(&self.eflags.to_le_bytes());
        out[12..16].copy_from_slice(&self.buffer_len.to_le_bytes());
        out[16..31].copy_from_slice(&self.bytes);
        out
    }

    pub fn decode(raw: &[u8; Self::WIRE_SIZE]) -> Self {
        let mut bytes = [0u8; 15];
        bytes.copy_from_slice(&raw[16..31]);
        Self {
            rip: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            eflags: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            buffer_len: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            bytes,
        }
    }

    /// The instruction bytes actually in use.
    pub fn instruction(&self) -> &[u8] {
        &self.bytes[..(self.buffer_len as usize).min(15)]
    }
}

/// Called with every JSON report the listener sends back.
pub type FrameObserver = Arc<dyn Fn(&str) + Send + Sync>;

/// A running listener. Dropping it stops accepting connections and
/// removes the socket file.
pub struct IpcListenerHandle {
    pub transport: IpcTransport,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for IpcListenerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let IpcTransport::UnixSocket(path) = &self.transport {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Chooses and runs the IPC transport.
pub struct HybridIpcOrchestrator;

impl HybridIpcOrchestrator {
    pub fn is_containerized() -> bool {
        Path::new("/.dockerenv").exists()
            || Path::new("/run/.containerenv").exists()
            || Path::new("/var/run/secrets/kubernetes.io").exists()
            || std::env::var_os("STAVE_CONTAINER_MODE").is_some()
    }

    /// $STAVE_SOCKET, else $XDG_RUNTIME_DIR/stave_bridge_ipc.sock, else
    /// /tmp/stave-<uid>/stave_bridge_ipc.sock (a private directory).
    pub fn default_socket_path() -> PathBuf {
        if let Some(p) = std::env::var_os("STAVE_SOCKET") {
            return PathBuf::from(p);
        }
        if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
            return Path::new(&dir).join("stave_bridge_ipc.sock");
        }
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        std::env::temp_dir().join(format!("stave-{uid}")).join("stave_bridge_ipc.sock")
    }

    /// Unix socket on the host, TCP loopback (port $STAVE_PORT or 21860)
    /// inside a container.
    pub fn auto_assemble_transport() -> IpcTransport {
        if Self::is_containerized() {
            let port = std::env::var("STAVE_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(DEFAULT_IPC_PORT);
            IpcTransport::TcpLoopback(port)
        } else {
            IpcTransport::UnixSocket(Self::default_socket_path())
        }
    }

    /// Binds `transport` and serves clients on background threads: every
    /// 31-byte frame a client sends is ingested and answered with one JSON
    /// line. Binding errors are returned, not swallowed.
    pub fn launch(
        core: Arc<Mutex<HexHeatmapEngine>>,
        transport: IpcTransport,
        observer: Option<FrameObserver>,
    ) -> std::io::Result<IpcListenerHandle> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = match &transport {
            IpcTransport::UnixSocket(path) => {
                let listener = bind_unix(path)?;
                listener.set_nonblocking(true)?;
                std::thread::spawn(move || {
                    accept_loop(&flag, || listener.accept().map(|(s, _)| s), core, observer)
                })
            }
            IpcTransport::TcpLoopback(port) => {
                let listener = std::net::TcpListener::bind(("127.0.0.1", *port))?;
                listener.set_nonblocking(true)?;
                std::thread::spawn(move || {
                    accept_loop(
                        &flag,
                        || {
                            let (s, _) = listener.accept()?;
                            s.set_nodelay(true)?;
                            Ok(s)
                        },
                        core,
                        observer,
                    )
                })
            }
        };
        Ok(IpcListenerHandle { transport, stop, thread: Some(thread) })
    }
}

/// Binds a unix socket at `path`. A stale socket is replaced; a live one
/// (another listener answers) or a non-socket file is an error.
fn bind_unix(path: &Path) -> std::io::Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    if let Some(dir) = path.parent() {
        if !dir.exists() {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        let meta = std::fs::metadata(dir)?;
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let shared = meta.permissions().mode() & 0o022 != 0 && meta.permissions().mode() & 0o1000 == 0;
        if meta.uid() != uid && shared {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!("{} is writable by others and not ours", dir.display()),
            ));
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(std::io::Error::new(
                ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return Err(std::io::Error::new(
                ErrorKind::AddrInUse,
                format!("another listener is serving {}", path.display()),
            ));
        }
        std::fs::remove_file(path)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

trait FrameStream: Read + Write + Send + 'static {
    fn set_timeout(&self, t: Duration) -> std::io::Result<()>;
}

impl FrameStream for std::os::unix::net::UnixStream {
    fn set_timeout(&self, t: Duration) -> std::io::Result<()> {
        self.set_nonblocking(false)?;
        self.set_read_timeout(Some(t))
    }
}

impl FrameStream for std::net::TcpStream {
    fn set_timeout(&self, t: Duration) -> std::io::Result<()> {
        self.set_nonblocking(false)?;
        self.set_read_timeout(Some(t))
    }
}

fn accept_loop<S: FrameStream>(
    stop: &Arc<AtomicBool>,
    mut accept: impl FnMut() -> std::io::Result<S>,
    core: Arc<Mutex<HexHeatmapEngine>>,
    observer: Option<FrameObserver>,
) {
    let mut clients = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        match accept() {
            Ok(stream) => {
                let (core, observer, stop) = (core.clone(), observer.clone(), stop.clone());
                clients.push(std::thread::spawn(move || serve_client(stream, &core, observer, &stop)));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
        clients.retain(|c| !c.is_finished());
    }
    for c in clients {
        let _ = c.join();
    }
}

fn serve_client<S: FrameStream>(
    mut stream: S,
    core: &Mutex<HexHeatmapEngine>,
    observer: Option<FrameObserver>,
    stop: &AtomicBool,
) {
    if stream.set_timeout(Duration::from_millis(200)).is_err() {
        return;
    }
    let mut frame = [0u8; FramePayload::WIRE_SIZE];
    let mut filled = 0;
    while !stop.load(Ordering::Relaxed) {
        match stream.read(&mut frame[filled..]) {
            Ok(0) => return,
            Ok(n) => filled += n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                continue
            }
            Err(_) => return,
        }
        if filled < frame.len() {
            continue;
        }
        filled = 0;
        let payload = FramePayload::decode(&frame);
        let json = lock(core).ingest_frame(payload.instruction(), payload.rip, payload.eflags).to_json();
        if let Some(obs) = &observer {
            obs(&json);
        }
        if stream.write_all(json.as_bytes()).and_then(|_| stream.write_all(b"\n")).is_err() {
            return;
        }
    }
}

// ============================================================================
// C ABI
// ============================================================================

/// Opaque handle given to C/C++ hosts.
pub struct StaveCoreContext {
    core: Arc<Mutex<HexHeatmapEngine>>,
    listener: Mutex<Option<IpcListenerHandle>>,
}

impl StaveCoreContext {
    pub fn engine(&self) -> Arc<Mutex<HexHeatmapEngine>> {
        self.core.clone()
    }
}

/// Creates an engine and returns its handle. No listener is started; call
/// `stave_start_ipc_listener` for that.
///
/// # Safety
/// The returned pointer must be released with `destroy_warlock_stave()`
/// exactly once.
///
/// # Example (C)
/// ```c
/// void* ctx = initialize_warlock_stave();
/// const char* result = stave_ingest_frame(ctx, buf, len, rip, eflags);
/// free_stave_string(result);
/// destroy_warlock_stave(ctx);
/// ```
#[no_mangle]
pub unsafe extern "C" fn initialize_warlock_stave() -> *mut StaveCoreContext {
    Box::into_raw(Box::new(StaveCoreContext {
        core: Arc::new(Mutex::new(HexHeatmapEngine::new())),
        listener: Mutex::new(None),
    }))
}

/// Starts the IPC listener for this engine on the default transport.
/// Returns 0 on success, -1 for a null handle, -2 when one is already
/// running, -3 when binding failed.
///
/// # Safety
/// `context` must come from `initialize_warlock_stave()` and not be
/// destroyed.
#[no_mangle]
pub unsafe extern "C" fn stave_start_ipc_listener(context: *mut StaveCoreContext) -> c_int {
    let Some(ctx) = context.as_ref() else { return -1 };
    let mut slot = lock(&ctx.listener);
    if slot.is_some() {
        return -2;
    }
    match HybridIpcOrchestrator::launch(ctx.core.clone(), HybridIpcOrchestrator::auto_assemble_transport(), None) {
        Ok(handle) => {
            *slot = Some(handle);
            0
        }
        Err(_) => -3,
    }
}

/// Ingests one execution frame. Returns the JSON report; free it with
/// `free_stave_string()`.
///
/// # Safety
/// - `context` must be a live pointer from `initialize_warlock_stave()`.
/// - `raw_buffer_ptr` must point to at least `buffer_length` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn stave_ingest_frame(
    context: *mut StaveCoreContext,
    raw_buffer_ptr: *const u8,
    buffer_length: usize,
    current_rip: u64,
    eflags: u32,
) -> *mut c_char {
    let Some(ctx) = context.as_ref() else {
        return STATIC_FFI_ERROR.as_ptr() as *mut c_char;
    };
    if raw_buffer_ptr.is_null() || buffer_length == 0 {
        return STATIC_FFI_ERROR.as_ptr() as *mut c_char;
    }
    let bytes = std::slice::from_raw_parts(raw_buffer_ptr, buffer_length);
    let json = lock(&ctx.core).ingest_frame(bytes, current_rip, eflags).to_json();
    match CString::new(json) {
        Ok(s) => s.into_raw(),
        Err(_) => STATIC_FFI_ERROR.as_ptr() as *mut c_char,
    }
}

/// Records host-observed I/O at `rip`: kind 0 = disk, 1 = network.
/// Returns 0, or -1 for a null handle or unknown kind.
///
/// # Safety
/// `context` must be a live pointer from `initialize_warlock_stave()`.
#[no_mangle]
pub unsafe extern "C" fn stave_record_io(context: *mut StaveCoreContext, rip: u64, kind: c_int, bytes: u64) -> c_int {
    let Some(ctx) = context.as_ref() else { return -1 };
    let kind = match kind {
        0 => IoKind::Disk,
        1 => IoKind::Network,
        _ => return -1,
    };
    lock(&ctx.core).record_io(rip, kind, bytes);
    0
}

/// Sets (non-zero) or clears (0) the breakpoint flag of the cell at `rip`.
///
/// # Safety
/// `context` must be a live pointer from `initialize_warlock_stave()`.
#[no_mangle]
pub unsafe extern "C" fn stave_set_breakpoint(context: *mut StaveCoreContext, rip: u64, enabled: c_int) -> c_int {
    let Some(ctx) = context.as_ref() else { return -1 };
    lock(&ctx.core).set_breakpoint(rip, enabled != 0);
    0
}

/// Frees a string returned by `stave_ingest_frame`. The static error
/// string and null are ignored.
///
/// # Safety
/// `ptr` must be null or a pointer returned by `stave_ingest_frame`, freed
/// once.
#[no_mangle]
pub unsafe extern "C" fn free_stave_string(ptr: *mut c_char) {
    if !ptr.is_null() && ptr != STATIC_FFI_ERROR.as_ptr() as *mut c_char {
        drop(CString::from_raw(ptr));
    }
}

/// Stops the listener (if any) and frees the engine.
///
/// # Safety
/// `context` must come from `initialize_warlock_stave()`; do not use it
/// afterwards.
#[no_mangle]
pub unsafe extern "C" fn destroy_warlock_stave(context: *mut StaveCoreContext) {
    if !context.is_null() {
        drop(Box::from_raw(context));
    }
}

// ============================================================================
// JNI (org.stave.WarlockStaveBridge)
// ============================================================================

fn jni_string(env: &mut JNIEnv, text: &str) -> jstring {
    env.new_string(text).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// `private native long initializeWarlockStave();`
#[no_mangle]
pub extern "system" fn Java_org_stave_WarlockStaveBridge_initializeWarlockStave(
    _env: JNIEnv,
    _this: JObject,
) -> jlong {
    // SAFETY: no preconditions; the handle goes back to Java as a long.
    unsafe { initialize_warlock_stave() as jlong }
}

/// `private native int startIpcListener(long ctx);`
///
/// # Safety
/// `context_ptr` must be 0 or a live handle from initializeWarlockStave.
#[no_mangle]
pub unsafe extern "system" fn Java_org_stave_WarlockStaveBridge_startIpcListener(
    _env: JNIEnv,
    _this: JObject,
    context_ptr: jlong,
) -> jint {
    stave_start_ipc_listener(context_ptr as *mut StaveCoreContext)
}

/// `private native String staveIngestFrame(long ctx, ByteBuffer buf, long rip, int eflags);`
/// The buffer must be a direct NIO buffer; bytes from its position to its
/// limit are used.
///
/// # Safety
/// `context_ptr` must be 0 or a live handle from initializeWarlockStave.
#[no_mangle]
pub unsafe extern "system" fn Java_org_stave_WarlockStaveBridge_staveIngestFrame(
    mut env: JNIEnv,
    _this: JObject,
    context_ptr: jlong,
    byte_buffer: JObject,
    rip: jlong,
    eflags: jint,
) -> jstring {
    let error = |env: &mut JNIEnv, msg: &str| {
        jni_string(env, &serde_json::json!({"status": "ERROR", "message": msg}).to_string())
    };
    let Some(ctx) = (context_ptr as *mut StaveCoreContext).as_ref() else {
        return error(&mut env, "null engine handle");
    };
    if byte_buffer.is_null() {
        return error(&mut env, "null buffer");
    }
    let buffer = JByteBuffer::from(byte_buffer);
    let (Ok(address), Ok(capacity)) =
        (env.get_direct_buffer_address(&buffer), env.get_direct_buffer_capacity(&buffer))
    else {
        return error(&mut env, "buffer is not a direct ByteBuffer");
    };
    let position = env.call_method(&buffer, "position", "()I", &[]).and_then(|v| v.i());
    let limit = env.call_method(&buffer, "limit", "()I", &[]).and_then(|v| v.i());
    let (Ok(position), Ok(limit)) = (position, limit) else {
        let _ = env.exception_clear();
        return error(&mut env, "cannot read buffer position/limit");
    };
    let start = (position.max(0) as usize).min(capacity);
    let end = (limit.max(0) as usize).clamp(start, capacity);
    if address.is_null() || end == start {
        return error(&mut env, "empty buffer");
    }
    let bytes = std::slice::from_raw_parts(address.add(start), end - start);
    let json = lock(&ctx.core).ingest_frame(bytes, rip as u64, eflags as u32).to_json();
    jni_string(&mut env, &json)
}

/// `private native void destroyWarlockStave(long ctx);`
///
/// # Safety
/// `context_ptr` must be 0 or a live handle, destroyed once.
#[no_mangle]
pub unsafe extern "system" fn Java_org_stave_WarlockStaveBridge_destroyWarlockStave(
    _env: JNIEnv,
    _this: JObject,
    context_ptr: jlong,
) {
    destroy_warlock_stave(context_ptr as *mut StaveCoreContext)
}

// ============================================================================
// STATE DECAY SYSTEM
// ============================================================================

/// Frames a highlight stays visible; about 2 seconds at 60 FPS.
const DEFAULT_HIGHLIGHT_TTL: u8 = 120;

#[derive(Debug, Clone)]
pub struct RegisterHighlight {
    pub register_name: String,
    pub old_value: u64,
    pub new_value: u64,
    pub frames_remaining: u8,
}

#[derive(Debug, Clone)]
pub struct MemoryHighlight {
    pub address: u64,
    pub old_byte: u8,
    pub new_byte: u8,
    pub frames_remaining: u8,
}

/// Highlights for changed registers and bytes, fading one step per frame.
pub struct StateDecayEngine {
    pub register_highlights: HashMap<String, RegisterHighlight>,
    pub memory_highlights: HashMap<u64, MemoryHighlight>,
    pub highlight_ttl: u8,
}

impl Default for StateDecayEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl StateDecayEngine {
    pub fn new() -> Self {
        Self {
            register_highlights: HashMap::new(),
            memory_highlights: HashMap::new(),
            highlight_ttl: DEFAULT_HIGHLIGHT_TTL,
        }
    }

    pub fn mark_register_mutated(&mut self, name: &str, old_val: u64, new_val: u64) {
        let key = name.to_uppercase();
        self.register_highlights.insert(
            key.clone(),
            RegisterHighlight {
                register_name: key,
                old_value: old_val,
                new_value: new_val,
                frames_remaining: self.highlight_ttl,
            },
        );
    }

    pub fn mark_memory_mutated(&mut self, address: u64, old_byte: u8, new_byte: u8) {
        self.memory_highlights.insert(
            address,
            MemoryHighlight { address, old_byte, new_byte, frames_remaining: self.highlight_ttl },
        );
    }

    /// Advances one frame. Returns the registers and addresses whose
    /// highlight expired.
    pub fn tick(&mut self) -> (Vec<String>, Vec<u64>) {
        let mut expired_registers = Vec::new();
        let mut expired_memory = Vec::new();

        self.register_highlights.retain(|name, h| {
            h.frames_remaining = h.frames_remaining.saturating_sub(1);
            if h.frames_remaining == 0 {
                expired_registers.push(name.clone());
            }
            h.frames_remaining > 0
        });
        self.memory_highlights.retain(|addr, h| {
            h.frames_remaining = h.frames_remaining.saturating_sub(1);
            if h.frames_remaining == 0 {
                expired_memory.push(*addr);
            }
            h.frames_remaining > 0
        });

        (expired_registers, expired_memory)
    }

    pub fn is_register_highlighted(&self, name: &str) -> bool {
        self.register_highlights.contains_key(&name.to_uppercase())
    }

    pub fn is_memory_highlighted(&self, addr: u64) -> bool {
        self.memory_highlights.contains_key(&addr)
    }
}

// ============================================================================
// SHELLCODE SENTINEL (memory permission transitions)
// ============================================================================
//
// The typical shellcode indicator is a page going from writable to
// executable: legitimate code rarely writes to memory it then runs. The
// sentinel compares successive /proc/<pid>/maps snapshots by address
// overlap, so an mprotect that splits a mapping is still caught.

/// A memory region and its observed permission state.
#[derive(Debug, Clone)]
pub struct TrackedMemoryRegion {
    pub start_address: u64,
    pub end_address: u64,
    pub permissions: String,
    pub pathname: Option<String>,
    pub transition_count: u32,
    pub last_transition_kind: Option<PermissionTransition>,
}

impl TrackedMemoryRegion {
    fn overlaps(&self, other: &TrackedMemoryRegion) -> bool {
        self.start_address < other.end_address && other.start_address < self.end_address
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionTransition {
    WriteAddedToExecutable,
    ExecuteAddedToWritable,
    ExecuteRemoved,
}

#[derive(Debug, Clone)]
pub struct ShellcodeAlert {
    pub pid: u32,
    pub region: TrackedMemoryRegion,
    pub transition: PermissionTransition,
    pub timestamp: std::time::Instant,
}

/// Watches processes for suspicious permission transitions.
#[derive(Default)]
pub struct ShellcodeSentinel {
    previous_snapshots: HashMap<u32, Vec<TrackedMemoryRegion>>,
    pub active_alerts: Vec<ShellcodeAlert>,
}

impl ShellcodeSentinel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses the text of a /proc/<pid>/maps file.
    pub fn parse_maps(content: &str) -> Vec<TrackedMemoryRegion> {
        content
            .lines()
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                let (start, end) = parts.first()?.split_once('-')?;
                Some(TrackedMemoryRegion {
                    start_address: u64::from_str_radix(start, 16).ok()?,
                    end_address: u64::from_str_radix(end, 16).ok()?,
                    permissions: parts.get(1)?.to_string(),
                    pathname: (parts.len() >= 6).then(|| parts[5..].join(" ")),
                    transition_count: 0,
                    last_transition_kind: None,
                })
            })
            .collect()
    }

    /// The transition between two permission strings, if suspicious.
    pub fn detect_suspicious_transition(old_perms: &str, new_perms: &str) -> Option<PermissionTransition> {
        let bit = |p: &str, i: usize, c: u8| p.as_bytes().get(i) == Some(&c);
        let (old_w, old_x) = (bit(old_perms, 1, b'w'), bit(old_perms, 2, b'x'));
        let (new_w, new_x) = (bit(new_perms, 1, b'w'), bit(new_perms, 2, b'x'));

        if !old_x && new_x && (new_w || old_w) {
            return Some(PermissionTransition::ExecuteAddedToWritable);
        }
        if !old_w && new_w && (new_x || old_x) {
            return Some(PermissionTransition::WriteAddedToExecutable);
        }
        if old_x && !new_x {
            return Some(PermissionTransition::ExecuteRemoved);
        }
        None
    }

    /// Compares a new snapshot against the previous one of the same pid
    /// and records alerts. Returns how many alerts were added.
    pub fn observe(&mut self, pid: u32, mut current: Vec<TrackedMemoryRegion>) -> usize {
        let before = self.active_alerts.len();
        if let Some(previous) = self.previous_snapshots.get(&pid) {
            for curr in current.iter_mut() {
                let overlapping: Vec<&TrackedMemoryRegion> = previous.iter().filter(|p| p.overlaps(curr)).collect();
                for prev in overlapping {
                    curr.transition_count = curr.transition_count.max(prev.transition_count);
                    let Some(transition) = Self::detect_suspicious_transition(&prev.permissions, &curr.permissions)
                    else {
                        continue;
                    };
                    curr.transition_count += 1;
                    curr.last_transition_kind = Some(transition.clone());
                    self.active_alerts.push(ShellcodeAlert {
                        pid,
                        region: curr.clone(),
                        transition,
                        timestamp: std::time::Instant::now(),
                    });
                    break;
                }
            }
        }
        self.previous_snapshots.insert(pid, current);
        self.active_alerts.len() - before
    }

    /// Takes a fresh snapshot of /proc/<pid>/maps and compares it.
    pub fn scan_process(&mut self, pid: u32) -> usize {
        let content = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
        self.observe(pid, Self::parse_maps(&content))
    }

    /// Drops alerts older than `max_age`.
    pub fn expire_old_alerts(&mut self, max_age: Duration) {
        let now = std::time::Instant::now();
        self.active_alerts.retain(|a| now.duration_since(a.timestamp) < max_age);
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn eval(bytes: &[u8], rip: u64, flags: u32) -> BranchOutcome {
        BranchEvaluator::evaluate_execution_flow(bytes, rip, flags)
    }

    #[test]
    fn test_branch_evaluator_unconditional_jmp() {
        assert_eq!(eval(&[0xEB, 0x05], 0x1000, 0), BranchOutcome::Unconditional { target_address: 0x1007 });
    }

    #[test]
    fn test_branch_evaluator_conditional_je() {
        assert_eq!(eval(&[0x74, 0x05], 0x2000, ZF), BranchOutcome::ConditionMet { target_address: 0x2007 });
        assert_eq!(eval(&[0x74, 0x05], 0x2000, 0), BranchOutcome::ConditionNotMet);
    }

    /// Every short Jcc opcode 0x70..0x7F against the SDM condition.
    #[test]
    fn every_jcc_condition_follows_the_flags() {
        // (opcode, expected outcome given CF, PF, ZF, SF, OF)
        type Condition = fn(bool, bool, bool, bool, bool) -> bool;
        let table: [(u8, Condition); 16] = [
            (0x70, |_, _, _, _, of| of),
            (0x71, |_, _, _, _, of| !of),
            (0x72, |cf, _, _, _, _| cf),
            (0x73, |cf, _, _, _, _| !cf),
            (0x74, |_, _, zf, _, _| zf),
            (0x75, |_, _, zf, _, _| !zf),
            (0x76, |cf, _, zf, _, _| cf || zf),
            (0x77, |cf, _, zf, _, _| !cf && !zf),
            (0x78, |_, _, _, sf, _| sf),
            (0x79, |_, _, _, sf, _| !sf),
            (0x7A, |_, pf, _, _, _| pf),
            (0x7B, |_, pf, _, _, _| !pf),
            (0x7C, |_, _, _, sf, of| sf != of),
            (0x7D, |_, _, _, sf, of| sf == of),
            (0x7E, |_, _, zf, sf, of| zf || sf != of),
            (0x7F, |_, _, zf, sf, of| !zf && sf == of),
        ];
        for (opcode, expected) in table {
            for flags in 0u32..32 {
                let (cf, pf, zf, sf, of) =
                    (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0, flags & 8 != 0, flags & 16 != 0);
                let eflags = [(cf, CF), (pf, PF), (zf, ZF), (sf, SF), (of, OF)]
                    .iter()
                    .filter(|(on, _)| *on)
                    .fold(0x202, |acc, (_, bit)| acc | bit);
                let got = eval(&[opcode, 0x10], 0x4000, eflags);
                let want = if expected(cf, pf, zf, sf, of) {
                    BranchOutcome::ConditionMet { target_address: 0x4012 }
                } else {
                    BranchOutcome::ConditionNotMet
                };
                assert_eq!(got, want, "opcode {opcode:#04x} eflags {eflags:#x}");
            }
        }
    }

    #[test]
    fn near_jcc_call_indirect_and_loop() {
        // 0F 8F rel32 = jg near
        assert_eq!(
            eval(&[0x0F, 0x8F, 0x10, 0, 0, 0], 0x1000, 0x202),
            BranchOutcome::ConditionMet { target_address: 0x1016 }
        );
        assert_eq!(eval(&[0xE8, 0, 0, 0, 0], 0x1000, 0), BranchOutcome::Unconditional { target_address: 0x1005 });
        assert_eq!(eval(&[0xFF, 0xE0], 0x1000, 0), BranchOutcome::Indirect, "jmp rax");
        assert_eq!(eval(&[0xFF, 0xD0], 0x1000, 0), BranchOutcome::Indirect, "call rax");
        assert_eq!(eval(&[0xC3], 0x1000, 0), BranchOutcome::Indirect, "ret");
        assert_eq!(eval(&[0xE2, 0xFE], 0x1000, 0), BranchOutcome::DependsOnRcx { target_address: 0x1000 });
        assert_eq!(eval(&[0x48, 0x31, 0xC0], 0x3000, 0), BranchOutcome::NonControlFlow);
        assert_eq!(eval(&[], 0x4000, 0), BranchOutcome::NonControlFlow);
        let _ = eval(&[0u8; 20], 0x5000, 0); // never reads past 15 bytes
    }

    #[test]
    fn side_effects_include_implicit_writes() {
        let scope = ScopeEngine::new();
        let push = scope.predict_side_effects(&[0x50], 0x1000); // push rax
        assert_eq!(push.written_registers, vec!["RSP"]);
        assert!(push.memory_writes.is_empty(), "stack address needs RSP");
        assert!(!push.flags_modified);

        let mul = scope.predict_side_effects(&[0x48, 0xF7, 0xE1], 0x1000); // mul rcx
        assert!(mul.written_registers.contains(&"RAX".to_string()));
        assert!(mul.written_registers.contains(&"RDX".to_string()));
        assert!(mul.flags_modified);

        let mov = scope.predict_side_effects(&[0x48, 0x89, 0xC3], 0x1000); // mov rbx, rax
        assert_eq!(mov.written_registers, vec!["RBX"]);
        assert!(!mov.flags_modified, "mov leaves RFLAGS alone");

        // mov [rip+0x10], eax at 0x1000 (6 bytes) writes 0x1016
        let rel = scope.predict_side_effects(&[0x89, 0x05, 0x10, 0, 0, 0], 0x1000);
        assert_eq!(rel.memory_writes, vec![0x1016]);
        // mov [rbx+0x10], eax: address depends on RBX, so none is claimed
        let based = scope.predict_side_effects(&[0x89, 0x43, 0x10], 0x1000);
        assert!(based.memory_writes.is_empty());
    }

    #[test]
    fn ingest_frame_reports_and_marks_loops() {
        let mut engine = HexHeatmapEngine::new();
        engine.scope.register_function("main".into(), 0x1000, 0x1100);
        let r = engine.ingest_frame(&[0x48, 0x31, 0xC0], 0x1000, 0x202);
        assert_eq!(r.instruction.as_deref(), Some("xor rax, rax"));
        assert_eq!((r.frame, r.length, r.cell_hits), (1, 3, 1));
        assert_eq!(r.scope, "main");
        assert!(r.side_effects.flags_modified);

        // jmp back to 0x1000 (EB F9 at 0x1005), then 0x1000 again: loop body
        engine.ingest_frame(&[0xEB, 0xF9], 0x1005, 0x202);
        let again = engine.ingest_frame(&[0x48, 0x31, 0xC0], 0x1000, 0x202);
        assert_eq!(again.cell_hits, 2);
        let cell = &engine.cell_matrix[&HexCoordinate::for_rip(0x1000)];
        assert!(cell.markers.contains(&TimelineSemanticMarker::InsideLoop));
        assert_eq!(engine.max_intensity_found, 2);

        let json: serde_json::Value = serde_json::from_str(&again.to_json()).unwrap();
        assert_eq!(json["branch"]["kind"], "NonControlFlow");
        assert_eq!(json["hex_coords"]["q"], 0);
        assert_eq!(json["rip"], "0x0000000000001000");
    }

    #[test]
    fn filters_use_host_reported_io_and_breakpoints() {
        let mut engine = HexHeatmapEngine::new();
        engine.ingest_frame(&[0x90], 0x2000, 0);
        engine.record_io(0x2000, IoKind::Network, 1000);
        engine.active_filter_mask = 0b1000;
        let coord = HexCoordinate::for_rip(0x2000);
        assert!(!engine.is_cell_visible(&engine.cell_matrix[&coord]));
        engine.record_io(0x2000, IoKind::Network, 4000);
        assert!(engine.is_cell_visible(&engine.cell_matrix[&coord]));
        engine.active_filter_mask = 0b1010;
        assert!(!engine.is_cell_visible(&engine.cell_matrix[&coord]));
        engine.set_breakpoint(0x2000, true);
        assert!(engine.is_cell_visible(&engine.cell_matrix[&coord]));
    }

    #[test]
    fn test_dictionary_scanner() {
        let rules = DictionaryRule::get_default_hunting_library();
        let matches = MemoryScanner::scan_buffer(b"GET http://example.com HTTP/1.1", &rules);
        assert!(matches.iter().any(|m| m.label == "NET_URI_HTTP" && m.start_offset == 4));
        assert!(MemoryScanner::scan_buffer(&[], &rules).is_empty());
    }

    #[test]
    fn test_signature_db_load_and_evaluate() {
        let mut db = SignatureDatabaseEngine::new();
        db.load_default_heuristics();
        assert_eq!(db.active_rules_count, 4);
        assert_eq!(db.evaluate_buffer(b"..UPX0..UPX0"), vec!["[builtin] SIG_UPX_PACKED (severity: 1)"]);
    }

    #[test]
    fn test_structural_diff() {
        let diffs = calculate_structural_diff(&[(0x1000, 5), (0x1005, 3)], &[(0x1000, 5), (0x1005, 3), (0x2000, 7)]);
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].status, DiffStatus::Inserted);
        let diffs = calculate_structural_diff(&[(0x1000, 5)], &[(0x1000, 7)]);
        assert_eq!(diffs[0].status, DiffStatus::Modified);
        let diffs = calculate_structural_diff(&[(0x1000, 5)], &[]);
        assert_eq!(diffs[0].status, DiffStatus::Deleted);
    }

    fn sec(name: &str, off: u64, size: u64) -> BinarySectionBoundary {
        BinarySectionBoundary { name: name.into(), virtual_address: 0, file_offset: off, size }
    }

    #[test]
    fn section_diff_covers_tails_and_size_changes() {
        // .text: 20 bytes in A, 24 in B, last byte of A changed
        let mut a = vec![0u8; 20];
        a[19] = 1;
        let b = vec![0u8; 24];
        let lines = calculate_section_aware_diff(&a, &b, &[sec(".text", 0, 20)], &[sec(".text", 0, 24)]);
        assert_eq!(lines.len(), 1, "row 0 is identical, row 16 differs");
        let row = &lines[0];
        assert_eq!(row.file_a_offset, 16);
        assert_eq!(row.per_byte_status[3], DiffStatus::Modified);
        assert_eq!(&row.per_byte_status[4..], &[DiffStatus::Inserted; 4]);

        // a section only in A is Deleted throughout
        let lines = calculate_section_aware_diff(&[7u8; 8], &[], &[sec(".old", 0, 8)], &[]);
        assert_eq!(lines[0].per_byte_status, vec![DiffStatus::Deleted; 8]);
        // and one only in B is Inserted
        let lines = calculate_section_aware_diff(&[], &[7u8; 3], &[], &[sec(".new", 0, 3)]);
        assert_eq!(lines[0].per_byte_status, vec![DiffStatus::Inserted; 3]);
    }

    #[test]
    fn test_shannon_entropy() {
        assert_eq!(calculate_shannon_entropy(&[0u8; 256]), 0);
        assert_eq!(calculate_shannon_entropy(&[]), 0);
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(calculate_shannon_entropy(&all), 100);
    }

    #[test]
    fn test_state_decay_tick() {
        let mut engine = StateDecayEngine::new();
        engine.mark_register_mutated("RAX", 0, 1);
        assert!(engine.is_register_highlighted("rax"));
        for _ in 0..DEFAULT_HIGHLIGHT_TTL {
            engine.tick();
        }
        assert!(!engine.is_register_highlighted("RAX"));
    }

    #[test]
    fn test_scope_engine_function_boundary() {
        let mut scope = ScopeEngine::new();
        scope.register_function("main".to_string(), 0x1000, 0x1100);
        scope.update_scope_for_rip(0x1050);
        assert_eq!(scope.current_tier, ScopeTier::Local { function_name: "main".into(), start_rip: 0x1000 });
        scope.update_scope_for_rip(0x2000);
        assert_eq!(scope.current_tier, ScopeTier::Global);
    }

    #[test]
    fn test_pixel_to_axial_center() {
        let engine = HexHeatmapEngine::new();
        assert_eq!(engine.pixel_to_axial(0.0, 0.0, 18.0, 0.0, 0.0), HexCoordinate { q: 0, r: 0 });
    }

    #[test]
    fn sentinel_catches_split_mapping() {
        let mut s = ShellcodeSentinel::new();
        s.observe(1, ShellcodeSentinel::parse_maps("1000-3000 rw-p 00000000 00:00 0\n"));
        // mprotect(0x2000, 0x1000, RWX) splits the region
        let added = s.observe(
            1,
            ShellcodeSentinel::parse_maps("1000-2000 rw-p 00000000 00:00 0\n2000-3000 rwxp 00000000 00:00 0\n"),
        );
        assert_eq!(added, 1);
        assert_eq!(s.active_alerts[0].region.start_address, 0x2000);
        assert_eq!(s.active_alerts[0].transition, PermissionTransition::ExecuteAddedToWritable);
        // unchanged next time: no new alert
        assert_eq!(
            s.observe(1, ShellcodeSentinel::parse_maps("1000-2000 rw-p 0 0 0\n2000-3000 rwxp 0 0 0\n")),
            0
        );
    }

    #[test]
    fn frame_payload_roundtrip() {
        let p = FramePayload::new(0x7FFF_F7A0_1000, 0x246, &[0x48, 0x31, 0xC0]);
        let wire = p.encode();
        assert_eq!(wire.len(), 31);
        let back = FramePayload::decode(&wire);
        assert_eq!(back, p);
        assert_eq!(back.instruction(), &[0x48, 0x31, 0xC0]);
    }

    #[test]
    fn ipc_listener_answers_frames_over_unix_socket() {
        use std::io::{BufRead, BufReader};
        let dir = std::env::temp_dir().join(format!("stave-ipc-test-{}", std::process::id()));
        let path = dir.join("s.sock");
        let core = Arc::new(Mutex::new(HexHeatmapEngine::new()));
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let handle = HybridIpcOrchestrator::launch(
            core.clone(),
            IpcTransport::UnixSocket(path.clone()),
            Some(Arc::new(move |j: &str| lock(&seen2).push(j.to_string()))),
        )
        .unwrap();
        // a second listener on the same live socket is refused
        let second = HybridIpcOrchestrator::launch(core.clone(), IpcTransport::UnixSocket(path.clone()), None);
        assert_eq!(second.err().map(|e| e.kind()), Some(ErrorKind::AddrInUse));

        let mut client = std::os::unix::net::UnixStream::connect(&path).unwrap();
        client.write_all(&FramePayload::new(0x1000, ZF, &[0x74, 0x05]).encode()).unwrap();
        let mut line = String::new();
        BufReader::new(client.try_clone().unwrap()).read_line(&mut line).unwrap();
        let json: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(json["branch"]["kind"], "ConditionMet");
        assert_eq!(json["branch"]["target_address"], 0x1007);
        assert_eq!(lock(&core).frames_ingested, 1);
        assert_eq!(lock(&seen).len(), 1);
        drop(client);
        drop(handle);
        assert!(!path.exists(), "socket removed on drop");
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn ipc_tcp_listener_is_loopback_only() {
        let core = Arc::new(Mutex::new(HexHeatmapEngine::new()));
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let _handle = HybridIpcOrchestrator::launch(core, IpcTransport::TcpLoopback(port), None).unwrap();
        let listening = std::fs::read_to_string("/proc/net/tcp").unwrap();
        let local = format!("0100007F:{port:04X}");
        let any = format!("00000000:{port:04X}");
        assert!(listening.contains(&local));
        assert!(!listening.contains(&any));
    }

    #[test]
    fn stale_socket_replaced_but_regular_file_kept() {
        let dir = std::env::temp_dir().join(format!("stave-bind-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("not-a-socket");
        std::fs::write(&file, b"keep me").unwrap();
        assert_eq!(bind_unix(&file).err().map(|e| e.kind()), Some(ErrorKind::AlreadyExists));
        assert_eq!(std::fs::read(&file).unwrap(), b"keep me");

        let sock = dir.join("stale.sock");
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap()); // leaves a dead socket file
        assert!(bind_unix(&sock).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn c_abi_roundtrip_without_listener() {
        unsafe {
            let ctx = initialize_warlock_stave();
            let bytes = [0x0F, 0x84, 0x10, 0, 0, 0];
            let out = stave_ingest_frame(ctx, bytes.as_ptr(), bytes.len(), 0x7FF6, 0x246);
            let json: serde_json::Value = serde_json::from_str(CStr::from_ptr(out).to_str().unwrap()).unwrap();
            assert_eq!(json["branch"]["kind"], "ConditionMet");
            assert_eq!(json["instruction"], "je near 0x800c");
            free_stave_string(out);
            let err = stave_ingest_frame(ctx, std::ptr::null(), 0, 0, 0);
            assert!(CStr::from_ptr(err).to_str().unwrap().contains("ERROR"));
            free_stave_string(err); // ignored, static
            assert_eq!(stave_record_io(ctx, 0x7FF6, 9, 1), -1);
            assert_eq!(stave_set_breakpoint(ctx, 0x7FF6, 1), 0);
            assert_eq!(stave_start_ipc_listener(std::ptr::null_mut()), -1);
            destroy_warlock_stave(ctx);
        }
    }
}
