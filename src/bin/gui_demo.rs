//! Warlock's Stave: workspace demo.
//!
//! Traces a small x86-64 program (a counting loop) through the analysis
//! pipeline. A minimal register emulator supplies the values and EFLAGS
//! for the instructions the program uses; each frame then goes through
//! HexHeatmapEngine::ingest_frame (decoding, branch prediction, side
//! effects, pattern scan, loop marking), and the next RIP is the one the
//! branch evaluator predicts. The IPC audit runs in the background and
//! feeds the telemetry panel.
//!
//! Run:  cargo run --bin gui_demo
//!
//! Keys: Space play/pause, Right step, R reset, G graph view, Esc/Q quit

use std::collections::HashMap;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use stave_core::stave_ui::{
    AxialCoordinate, GraphEdge, GraphEdgeType, GraphNode, VisualCellMetrics, WarlockAppWorkspace,
};
use stave_core::{spawn_ipc_sampler, BranchOutcome, HexHeatmapEngine, IpcSamplerHandle};

const BASE: u64 = 0x401000;

/// The traced program, followed by a data string the pattern scanner
/// finds in the memory window of the last instructions.
const PROGRAM: &[u8] = &[
    0x48, 0x31, 0xC0, //                         401000 xor rax, rax
    0x48, 0xC7, 0xC1, 0x05, 0x00, 0x00, 0x00, // 401003 mov rcx, 5
    0x48, 0xFF, 0xC0, //                         40100A inc rax        (loop)
    0x48, 0x39, 0xC8, //                         40100D cmp rax, rcx
    0x75, 0xF8, //                               401010 jne 40100A
    0x48, 0x89, 0xC3, //                         401012 mov rbx, rax
    0x48, 0x85, 0xDB, //                         401015 test rbx, rbx
    0x74, 0x03, //                               401018 je 40101D (not taken)
    0x48, 0xFF, 0xCB, //                         40101A dec rbx
    0xEB, 0xE1, //                               40101D jmp 401000
    b'h', b't', b't', b'p', b':', b'/', b'/', b'e', b'x', b'a', b'm', b'p', b'l', b'e',
];

/// Bytes after the code: data, not instructions.
const CODE_LEN: usize = 31;

const COLOR_NEON: Color32 = Color32::from_rgb(0, 230, 180);
const COLOR_ACCENT: Color32 = Color32::from_rgb(0, 150, 255);
const COLOR_DIM: Color32 = Color32::from_rgb(120, 120, 130);
const COLOR_BG: Color32 = Color32::from_rgb(10, 10, 12);

const CF: u64 = 1 << 0;
const PF: u64 = 1 << 2;
const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const OF: u64 = 1 << 11;

/// Register file of the emulated CPU.
#[derive(Clone)]
struct Cpu {
    regs: HashMap<Register, u64>,
    rflags: u64,
}

impl Cpu {
    fn new() -> Self {
        let regs = [Register::RAX, Register::RBX, Register::RCX, Register::RSP]
            .into_iter()
            .map(|r| (r, if r == Register::RSP { 0x7FFF_FFFF_E000 } else { 0 }))
            .collect();
        Self { regs, rflags: 0x202 }
    }

    fn get(&self, r: Register) -> u64 {
        self.regs.get(&r.full_register()).copied().unwrap_or(0)
    }

    fn set_result_flags(&mut self, result: u64, carry: bool, overflow: bool, keep_cf: bool) {
        let mut f = self.rflags & !(ZF | SF | PF | OF);
        if !keep_cf {
            f &= !CF;
            if carry {
                f |= CF;
            }
        }
        if result == 0 {
            f |= ZF;
        }
        if result >> 63 == 1 {
            f |= SF;
        }
        if (result as u8).count_ones() % 2 == 0 {
            f |= PF;
        }
        if overflow {
            f |= OF;
        }
        self.rflags = f;
    }

    /// Applies one instruction's data effects (flow is decided by the
    /// branch evaluator). Supports the forms PROGRAM uses.
    fn execute(&mut self, ins: &Instruction) {
        let src = |cpu: &Cpu| match ins.op1_kind() {
            OpKind::Register => cpu.get(ins.op1_register()),
            _ => ins.immediate(1),
        };
        let dst = ins.op0_register().full_register();
        let a = self.get(dst);
        match ins.mnemonic() {
            Mnemonic::Mov => {
                let v = src(self);
                self.regs.insert(dst, v);
            }
            Mnemonic::Xor => {
                let r = a ^ src(self);
                self.set_result_flags(r, false, false, false);
                self.regs.insert(dst, r);
            }
            Mnemonic::Test => {
                let r = a & src(self);
                self.set_result_flags(r, false, false, false);
            }
            Mnemonic::Inc | Mnemonic::Dec => {
                let (r, of) = if ins.mnemonic() == Mnemonic::Inc {
                    (a.wrapping_add(1), a == i64::MAX as u64)
                } else {
                    (a.wrapping_sub(1), a == i64::MIN as u64)
                };
                self.set_result_flags(r, false, of, true);
                self.regs.insert(dst, r);
            }
            Mnemonic::Cmp => {
                let b = src(self);
                let (r, borrow) = a.overflowing_sub(b);
                let of = ((a ^ b) & (a ^ r)) >> 63 == 1;
                self.set_result_flags(r, borrow, of, false);
            }
            _ => {}
        }
    }
}

/// Position of the n-th instruction on the crow grid.
fn grid_position(index: usize) -> AxialCoordinate {
    AxialCoordinate { q: (index % 4) as i32 - 2, r: (index / 4) as i32 - 1 }
}

struct GuiDemo {
    workspace: WarlockAppWorkspace,
    engine: HexHeatmapEngine,
    cpu: Cpu,
    rip: u64,
    /// Address -> index in program order (grid position, graph node).
    layout: HashMap<u64, usize>,
    auto_step: bool,
    interval_ms: u64,
    last_step: Instant,
    branch_log: Vec<(u64, String, String)>,
    dict_log: Vec<(u64, String)>,
    show_graph: bool,
    /// Node and edge kind of the previous step, joined to the next node.
    pending_edge: Option<(usize, GraphEdgeType)>,
    _ipc_audit: Option<IpcSamplerHandle>,
}

impl GuiDemo {
    fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let mut layout = HashMap::new();
        let mut decoder = Decoder::with_ip(64, &PROGRAM[..CODE_LEN], BASE, DecoderOptions::NONE);
        let mut ins = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut ins);
            let n = layout.len();
            layout.insert(ins.ip(), n);
        }
        Self::build(layout, Some(spawn_ipc_sampler(Duration::from_secs(2), |_| {})))
    }

    fn build(layout: HashMap<u64, usize>, audit: Option<IpcSamplerHandle>) -> Self {
        let mut engine = HexHeatmapEngine::new();
        engine.scope.register_function("count_loop".into(), BASE, BASE + CODE_LEN as u64);
        engine.set_breakpoint(0x401018, true);
        Self {
            workspace: WarlockAppWorkspace::new(),
            engine,
            cpu: Cpu::new(),
            rip: BASE,
            layout,
            auto_step: true,
            interval_ms: 350,
            last_step: Instant::now(),
            branch_log: Vec::new(),
            dict_log: Vec::new(),
            show_graph: false,
            pending_edge: None,
            _ipc_audit: audit,
        }
    }

    /// Back to the first instruction with fresh state; the IPC audit keeps
    /// running.
    fn reset(&mut self) {
        let (layout, audit) = (std::mem::take(&mut self.layout), self._ipc_audit.take());
        let (speed, graph) = (self.interval_ms, self.show_graph);
        *self = Self::build(layout, audit);
        self.interval_ms = speed;
        self.show_graph = graph;
    }

    /// Executes the instruction at RIP and records it everywhere.
    fn do_step(&mut self) {
        let offset = (self.rip - BASE) as usize;
        let window = &PROGRAM[offset..(offset + 15).min(PROGRAM.len())];
        let mut decoder = Decoder::with_ip(64, window, self.rip, DecoderOptions::NONE);
        let ins = decoder.decode();
        let before = self.cpu.clone();
        self.cpu.execute(&ins);

        let rip = self.rip;
        let report = self.engine.ingest_frame(window, rip, self.cpu.rflags as u32);
        let length = report.length.max(1);
        let asm = report.instruction.clone().unwrap_or_else(|| "(bad)".into());
        let hex: String = window[..length].iter().map(|b| format!("{b:02X} ")).collect();
        let next = match report.branch {
            BranchOutcome::ConditionMet { target_address } | BranchOutcome::Unconditional { target_address } => {
                target_address
            }
            _ => rip + length as u64,
        };

        // crow grid cell
        let index = self.layout.get(&rip).copied().unwrap_or(0);
        let cell = self.workspace.cell_database.entry(grid_position(index)).or_insert(VisualCellMetrics {
            total_hits: 0,
            is_breakpoint: self.engine.cell_matrix.get(&report.hex_coords).is_some_and(|c| c.has_breakpoint),
            address_reference: rip,
        });
        cell.total_hits = report.cell_hits;

        // registers: value and whether this instruction changed it
        let written = &report.side_effects.written_registers;
        for r in [Register::RAX, Register::RBX, Register::RCX, Register::RSP] {
            let name = format!("{r:?}").to_uppercase();
            let changed = written.contains(&name) && before.get(r) != self.cpu.get(r);
            self.workspace.register_states.insert(name, (self.cpu.get(r), changed));
        }
        self.workspace.register_states.insert("RIP".into(), (next, true));
        self.workspace
            .register_states
            .insert("EFLAGS".into(), (self.cpu.rflags, before.rflags != self.cpu.rflags));

        self.workspace.disassembly_buffer.push((rip, hex.trim_end().to_string(), asm.clone()));
        if self.workspace.disassembly_buffer.len() > 60 {
            self.workspace.disassembly_buffer.remove(0);
        }

        self.update_graph(rip, &hex, &asm, &report.branch, &report.dictionary_labels);

        if !matches!(report.branch, BranchOutcome::NonControlFlow) {
            self.branch_log.push((rip, asm.clone(), format!("{:?}", report.branch)));
            if self.branch_log.len() > 30 {
                self.branch_log.remove(0);
            }
        }
        for label in &report.dictionary_labels {
            self.dict_log.push((rip, format!("[{label}] in the window at {asm}")));
            if self.dict_log.len() > 20 {
                self.dict_log.remove(0);
            }
        }
        self.rip = next;
    }

    /// One node per address; an edge joins the previous node to this one
    /// the first time that path is taken.
    fn update_graph(&mut self, rip: u64, hex: &str, asm: &str, branch: &BranchOutcome, labels: &[String]) {
        let regs: Vec<(String, u64, bool)> = self
            .workspace
            .register_states
            .iter()
            .map(|(r, (v, m))| (r.clone(), *v, *m))
            .collect();
        let g = &mut self.workspace.graph;
        let (is_branch, target, taken) = match *branch {
            BranchOutcome::ConditionMet { target_address } => (true, Some(target_address), true),
            BranchOutcome::Unconditional { target_address } => (true, Some(target_address), true),
            BranchOutcome::ConditionNotMet => (true, None, false),
            _ => (false, None, false),
        };
        let from = match g.nodes.iter().position(|n| n.addr == rip) {
            Some(i) => {
                let n = &mut g.nodes[i];
                n.hit_count += 1;
                n.branch_taken = taken;
                n.regs = regs;
                i
            }
            None => {
                g.nodes.push(GraphNode {
                    addr: rip,
                    bytes_hex: hex.trim_end().to_string(),
                    asm: asm.to_string(),
                    is_branch,
                    branch_target_addr: target,
                    branch_taken: taken,
                    is_breakpoint: rip == 0x401018,
                    hit_count: 1,
                    dict_labels: labels.to_vec(),
                    regs,
                });
                g.nodes.len() - 1
            }
        };
        if let Some((prev, edge_type)) = self.pending_edge.take() {
            if !g.edges.iter().any(|e| e.from == prev && e.to == from) {
                g.edges.push(GraphEdge { from: prev, to: from, edge_type });
            }
        }
        let edge_type = match (is_branch, taken) {
            (true, true) => GraphEdgeType::BranchTaken,
            (true, false) => GraphEdgeType::BranchNotTaken,
            _ => GraphEdgeType::FallThrough,
        };
        self.pending_edge = Some((from, edge_type));
    }

    fn render_controls(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("controls").show(ctx, |ui| {
            ui.set_height(36.0);
            ui.horizontal(|ui| {
                ui.style_mut().visuals.panel_fill = COLOR_BG;
                if ui.button(if self.auto_step { "Pause" } else { "Play" }).clicked() {
                    self.auto_step = !self.auto_step;
                }
                if ui.button("Step").clicked() {
                    self.do_step();
                }
                ui.label(RichText::new("Speed:").color(COLOR_DIM));
                ui.add(egui::Slider::new(&mut self.interval_ms, 50..=1000).suffix("ms"));
                if ui.button("Reset").clicked() {
                    self.reset();
                }
                ui.separator();
                let graph_btn = if self.show_graph {
                    RichText::new("<< Workspace").color(COLOR_NEON)
                } else {
                    RichText::new("Graph View >>").color(COLOR_ACCENT)
                };
                if ui.button(graph_btn).clicked() {
                    self.show_graph = !self.show_graph;
                }
                ui.separator();
                ui.label(
                    RichText::new(format!(
                        "Frame {}  |  RIP {:#X}  |  Cells {}  |  Pattern hits {}",
                        self.engine.frames_ingested,
                        self.rip,
                        self.workspace.cell_database.len(),
                        self.dict_log.len(),
                    ))
                    .color(COLOR_NEON),
                );
            });
        });
    }

    fn render_log_panel(&self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("log").show(ctx, |ui| {
            ui.set_height(100.0);
            ui.style_mut().visuals.panel_fill = COLOR_BG;
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("BRANCH EVALUATOR LOG").strong().color(COLOR_ACCENT));
                    ui.separator();
                    ui.label(RichText::new("PATTERN SCANNER LOG").strong().color(Color32::from_rgb(255, 200, 50)));
                });
                egui::ScrollArea::vertical().max_height(72.0).stick_to_bottom(true).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            for (rip, asm, outcome) in &self.branch_log {
                                ui.monospace(
                                    RichText::new(format!(" {rip:#010X} {asm} -> {outcome}"))
                                        .color(Color32::from_rgb(180, 220, 255)),
                                );
                            }
                        });
                        ui.separator();
                        ui.vertical(|ui| {
                            for (rip, msg) in &self.dict_log {
                                ui.monospace(
                                    RichText::new(format!(" {rip:#010X} {msg}")).color(Color32::from_rgb(255, 220, 100)),
                                );
                            }
                        });
                    });
                });
            });
        });
    }
}

impl eframe::App for GuiDemo {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.auto_step {
            if self.last_step.elapsed().as_millis() as u64 >= self.interval_ms {
                self.do_step();
                self.last_step = Instant::now();
            }
            ctx.request_repaint_after(Duration::from_millis(50));
        }

        let (toggle, step, reset, graph, quit) = ctx.input(|i| {
            (
                i.key_pressed(egui::Key::Space),
                i.key_pressed(egui::Key::ArrowRight),
                i.key_pressed(egui::Key::R),
                i.key_pressed(egui::Key::G),
                i.key_pressed(egui::Key::Escape) || i.key_pressed(egui::Key::Q),
            )
        });
        if toggle {
            self.auto_step = !self.auto_step;
        }
        if step {
            self.do_step();
        }
        if reset {
            self.reset();
        }
        if graph {
            self.show_graph = !self.show_graph;
        }
        if quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        self.render_controls(ctx);
        self.workspace.graph.active = self.show_graph;
        if !self.show_graph {
            self.render_log_panel(ctx);
        }
        self.workspace.update_workspace_layout(ctx);
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Warlock's Stave")
            .with_inner_size([1280.0, 860.0])
            .with_min_inner_size([800.0, 500.0]),
        ..Default::default()
    };
    eframe::run_native("Warlock's Stave", options, Box::new(|cc| Box::new(GuiDemo::new(cc))))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The trace runs the loop body five times, then leaves it, and the
    /// emulated registers match the program's arithmetic.
    #[test]
    fn trace_follows_the_program() {
        let mut cpu = Cpu::new();
        let mut engine = HexHeatmapEngine::new();
        let mut rip = BASE;
        let mut visits_inc = 0;
        for _ in 0..22 { // 2 setup + 5 x (inc, cmp, jne) + 5 tail instructions
            let off = (rip - BASE) as usize;
            let window = &PROGRAM[off..(off + 15).min(PROGRAM.len())];
            let ins = Decoder::with_ip(64, window, rip, DecoderOptions::NONE).decode();
            cpu.execute(&ins);
            let r = engine.ingest_frame(window, rip, cpu.rflags as u32);
            if rip == 0x40100A {
                visits_inc += 1;
            }
            rip = match r.branch {
                BranchOutcome::ConditionMet { target_address } | BranchOutcome::Unconditional { target_address } => {
                    target_address
                }
                _ => rip + r.length as u64,
            };
        }
        assert_eq!(visits_inc, 5);
        assert_eq!(cpu.get(Register::RAX), 5);
        assert_eq!(cpu.get(Register::RBX), 4, "mov rbx,rax; test; je not taken; dec rbx");
        assert_eq!(rip, BASE, "jmp back to the start");
        let loop_cell = &engine.cell_matrix[&stave_core::HexCoordinate::for_rip(0x40100A)];
        assert!(loop_cell.markers.contains(&stave_core::TimelineSemanticMarker::InsideLoop));
    }
}
