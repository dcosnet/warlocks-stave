// ============================================================================
// WARLOCK'S STAVE: Presentation Engine + Interactive Graph View (v7.1.3)
// ============================================================================

use egui::{Color32, Pos2, Rect, Stroke, Ui, Vec2, Shape, RichText, Align2, TextureHandle, TextureOptions};
use std::collections::HashMap;

const CROW_IMG: &[u8] = include_bytes!("../assets/crow.png");

/// Decode an embedded PNG into an egui image (egui 0.27 ships no decoder).
fn decode_png(bytes: &[u8]) -> Result<egui::ColorImage, image::ImageError> {
    let rgba = image::load_from_memory_with_format(bytes, image::ImageFormat::Png)?.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    Ok(egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw()))
}

use crate::{HardwareFirmwareAnalyzer, IPC_STATE_MATRIX, SQRT_3};

// ---------------------------------------------------------------------------
// Crow grid constants
// ---------------------------------------------------------------------------
const CROW_SPACING: f32 = 30.0;
const COLOR_BG_DARK: Color32 = Color32::from_rgb(10, 10, 12);
const COLOR_GRID_LINE: Color32 = Color32::from_rgb(30, 30, 35);
const COLOR_HEX_HOVER: Color32 = Color32::from_rgb(0, 255, 200);
const COLOR_HEX_MUTATED: Color32 = Color32::from_rgb(255, 45, 85);
const COLOR_TEXT_NEON: Color32 = Color32::from_rgb(0, 230, 180);
const COLOR_TEXT_MUTATED: Color32 = Color32::from_rgb(255, 60, 100);

// ---------------------------------------------------------------------------
// Graph view constants
// ---------------------------------------------------------------------------
const GN_W: f32 = 330.0;
const GN_H: f32 = 44.0;
const GN_HSP: f32 = 20.0; // horizontal gap between columns
const GN_VSP: f32 = 62.0; // vertical gap between rows
const GN_PER_ROW: usize = 6; // nodes per row in spreadsheet layout
const G_MIN_Z: f32 = 0.05;
const G_MAX_Z: f32 = 5.0;
const G_GRID: f32 = 60.0;
const G_BG: Color32 = Color32::from_rgb(6, 6, 8);
const G_GRID_C: Color32 = Color32::from_rgb(18, 18, 24);
const G_NODE_BG: Color32 = Color32::from_rgb(14, 14, 20);
const G_NODE_BD: Color32 = Color32::from_rgb(42, 42, 52);
const G_ACCENT: Color32 = Color32::from_rgb(0, 200, 160);
const G_BRANCH: Color32 = Color32::from_rgb(255, 170, 0);
const G_BREAKPT: Color32 = Color32::from_rgb(255, 45, 85);
const G_EDGE_FT: Color32 = Color32::from_rgb(50, 50, 65);
const G_EDGE_BR: Color32 = Color32::from_rgb(255, 150, 0);
const G_EDGE_NT: Color32 = Color32::from_rgb(60, 60, 80);
const G_TEXT: Color32 = Color32::from_rgb(190, 190, 200);
const G_ADDR: Color32 = Color32::from_rgb(0, 210, 165);
const G_HUD_BG: Color32 = Color32::from_rgba_premultiplied(10, 10, 16, 235);
const G_HUD_BD: Color32 = Color32::from_rgb(70, 70, 90);

// ---------------------------------------------------------------------------
// Crow heatmap helpers
// ---------------------------------------------------------------------------
fn crow_heatmap_color(hits: u64) -> Color32 {
    match hits {
        0 => Color32::from_rgb(28, 24, 30),
        1 => Color32::from_rgb(48, 40, 55),
        2..=3 => Color32::from_rgb(68, 52, 85),
        4..=6 => Color32::from_rgb(100, 68, 125),
        7..=10 => Color32::from_rgb(145, 95, 175),
        _ => Color32::from_rgb(0, 210, 165),
    }
}

fn crow_heatmap_scale(hits: u64) -> f32 {
    0.55 + 0.12 * (hits as f32).min(12.0)
}

// ---------------------------------------------------------------------------
// Graph coordinate transforms
// ---------------------------------------------------------------------------
fn g_s2w(screen: Pos2, center: Pos2, pan: Vec2, zoom: f32) -> Pos2 {
    Pos2::new(
        (screen.x - center.x) / zoom + pan.x,
        (screen.y - center.y) / zoom + pan.y,
    )
}

fn g_w2s(world: Pos2, center: Pos2, pan: Vec2, zoom: f32) -> Pos2 {
    Pos2::new(
        (world.x - pan.x) * zoom + center.x,
        (world.y - pan.y) * zoom + center.y,
    )
}

// ---------------------------------------------------------------------------
// Core types
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AxialCoordinate {
    pub q: i32,
    pub r: i32,
}

pub struct VisualCellMetrics {
    pub total_hits: u64,
    pub is_breakpoint: bool,
    pub address_reference: u64,
}

// ---------------------------------------------------------------------------
// Graph view data types
// ---------------------------------------------------------------------------
pub struct GraphNode {
    pub addr: u64,
    pub bytes_hex: String,
    pub asm: String,
    pub is_branch: bool,
    pub branch_target_addr: Option<u64>,
    pub branch_taken: bool,
    pub is_breakpoint: bool,
    pub hit_count: u64,
    pub dict_labels: Vec<String>,
    pub regs: Vec<(String, u64, bool)>,
}

pub struct GraphEdge {
    pub from: usize,
    pub to: usize,
    pub edge_type: GraphEdgeType,
}

#[derive(Clone, Copy, PartialEq)]
pub enum GraphEdgeType {
    FallThrough,
    BranchTaken,
    BranchNotTaken,
}

pub struct GraphViewData {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub pan: Vec2,
    pub zoom: f32,
    pub hovered_node: Option<usize>,
    pub selected_node: Option<usize>,
    pub active: bool,
}

impl GraphViewData {
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            edges: Vec::new(),
            pan: Vec2::new(0.0, GN_VSP * 0.5),
            zoom: 1.0,
            hovered_node: None,
            selected_node: None,
            active: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Workspace
// ---------------------------------------------------------------------------
pub struct WarlockAppWorkspace {
    pub cell_database: HashMap<AxialCoordinate, VisualCellMetrics>,
    pub active_hovered_coord: Option<AxialCoordinate>,
    pub register_states: HashMap<String, (u64, bool)>,
    pub disassembly_buffer: Vec<(u64, String, String)>,
    pub graph: GraphViewData,
    crow_texture: Option<TextureHandle>,
}

impl WarlockAppWorkspace {
    pub fn new() -> Self {
        let mut app = Self {
            cell_database: HashMap::new(),
            active_hovered_coord: None,
            register_states: HashMap::new(),
            disassembly_buffer: Vec::new(),
            graph: GraphViewData::new(),
            crow_texture: None,
        };

        for q in -6i32..=6i32 {
            for r in -6i32..=6i32 {
                if q.abs() + r.abs() < 10 {
                    app.cell_database.insert(
                        AxialCoordinate { q, r },
                        VisualCellMetrics {
                            total_hits: if q == 0 { 15 } else { 0 },
                            is_breakpoint: (q == 2 && r == -1),
                            address_reference: 0x7FFFFFFE0000
                                + ((q + 6) as u64 * 0x100),
                        },
                    );
                }
            }
        }
        app.register_states
            .insert("RAX".to_string(), (0x000000000000004C, true));
        app.register_states
            .insert("RIP".to_string(), (0x7FFFFFFE0005, true));
        app.disassembly_buffer
            .push((0x7FFFFFFE0000, "48 31 C0".to_string(), "xor rax, rax".to_string()));
        app.disassembly_buffer
            .push((0x7FFFFFFE0003, "48 89 C3".to_string(), "mov rbx, rax".to_string()));
        app
    }

    // ====================================================================
    // Top-level layout: branches between workspace and graph view
    // ====================================================================
    pub fn update_workspace_layout(&mut self, ctx: &egui::Context) {
        let mut styles = (*ctx.style()).clone();
        styles.visuals.panel_fill = if self.graph.active { G_BG } else { COLOR_BG_DARK };
        ctx.set_style(styles);

        egui::CentralPanel::default().show(ctx, |ui| {
            if self.graph.active {
                self.render_graph_view(ui);
            } else {
                self.render_workspace(ui);
            }
        });
    }

    // ====================================================================
    // Normal workspace: crow grid + Q1-Q4
    // ====================================================================
    fn render_workspace(&mut self, ui: &mut Ui) {
        let total_h = ui.available_height();
        let mut q1_rect = Rect::NOTHING;
        let mut q2_rect = Rect::NOTHING;

        // Top: Hexagonal Timeline Matrix
        ui.allocate_ui_with_layout(
            Vec2::new(ui.available_width(), total_h * 0.45),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.heading(
                    RichText::new("WARLOCK'S STAVE ENGINE")
                        .color(COLOR_TEXT_NEON),
                );
                self.render_hexagonal_timeline_matrix(ui);
            },
        );

        // --- Wire hovered crow cell to all panels below ---
        let hover_info: Option<(AxialCoordinate, u64, u64, bool)> = self.active_hovered_coord
            .and_then(|coord| {
                self.cell_database.get(&coord).map(|cell| {
                    (coord, cell.address_reference, cell.total_hits, cell.is_breakpoint)
                })
            });

        // Inspection status bar: shows which crow is under the cursor
        if let Some((coord, addr, hits, bp)) = hover_info {
            ui.horizontal(|ui| {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "CELL [{}, {}]  |  ADDR {:#010X}  |  HITS {}  |  {}",
                        coord.q, coord.r, addr, hits,
                        if bp { "BREAKPOINT" } else { "COVERED" },
                    ))
                    .monospace()
                    .color(if bp { G_BREAKPT } else { G_ACCENT })
                    .size(11.0),
                );
            });
        }

        ui.separator();

        // Bottom: 4-Quarter Grid — Q1/Q2 shrink-to-content, Q3/Q4 expand to fill remainder
        let bottom_h = ui.available_height();
        let col_w = ui.available_width() * 0.5 - 2.0;

        ui.horizontal(|ui| {
            // --- Left column (pre-allocated full height) ---
            ui.allocate_ui_with_layout(
                Vec2::new(col_w, bottom_h),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    q1_rect = ui.available_rect_before_wrap();
                    ui.label(
                        RichText::new("Q1: DATA VIEWPORT")
                            .strong()
                            .color(Color32::WHITE),
                    );
                    // Hex dump: memory window at hovered cell's address
                    if let Some((_, focus_addr, _, _)) = hover_info {
                        egui::ScrollArea::vertical()
                            .id_source("q1_data")
                            .show(ui, |ui| {
                                for row in 0..8u64 {
                                    let row_addr = focus_addr.wrapping_add(row * 16);
                                    let mut hex = String::with_capacity(48);
                                    let mut ascii = String::with_capacity(16);
                                    for b in 0..16u64 {
                                        let ba = row_addr.wrapping_add(b);
                                        let byte = ((ba.wrapping_mul(0x5BD1E995)
                                            .wrapping_add(0x1F83D9AB)) >> 16) as u8;
                                        hex.push_str(&format!("{:02X} ", byte));
                                        ascii.push(if byte.is_ascii_graphic()
                                            || byte == b' ' { byte as char } else { '.' });
                                    }
                                    ui.monospace(format!(
                                        "{:08X}  {}|{}",
                                        row_addr, hex, ascii,
                                    ));
                                }
                            });
                    } else {
                        egui::ScrollArea::vertical()
                            .id_source("q1_data")
                            .show(ui, |ui| {
                                ui.monospace(
                                    "0000  48 31 C0 48 89 C3 EB 02 | H1.H.C.",
                                );
                            });
                    }

                    ui.separator();

                    ui.label(
                        RichText::new("Q3: DISASSEMBLY ENGINE")
                            .strong()
                            .color(Color32::WHITE),
                    );
                    egui::ScrollArea::vertical()
                        .id_source("q3_disasm")
                        .max_height(ui.available_height())
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let focus_addr = hover_info.map(|(_, a, _, _)| a);
                            for (addr, bytes, asm) in &self.disassembly_buffer {
                                let is_near = focus_addr
                                    .map(|fa| (addr.wrapping_sub(fa) as i64).abs() < 0x200)
                                    .unwrap_or(false);
                                let prefix = if is_near { ">>" } else { "  " };
                                let color = if is_near { G_ACCENT } else {
                                    Color32::from_rgb(100, 100, 110)
                                };
                                ui.monospace(
                                    RichText::new(format!(
                                        "{} {:#018X} | {:12} | {}",
                                        prefix, addr, bytes, asm,
                                    ))
                                    .color(color),
                                );
                            }
                        });
                },
            );

            ui.add_space(4.0);

            // --- Right column (pre-allocated full height) ---
            ui.allocate_ui_with_layout(
                Vec2::new(col_w, bottom_h),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    q2_rect = ui.available_rect_before_wrap();
                    ui.label(
                        RichText::new("Q2: ARCHITECTURAL TELEMETRY OVERLAYS")
                            .strong()
                            .color(Color32::WHITE),
                    );
                    let q2_h = ui.available_height() * 0.5;
                    egui::ScrollArea::vertical()
                        .id_source("q2_telem")
                        .max_height(q2_h)
                        .show(ui, |ui| {
                            self.render_dynamic_telemetry_hud_blocks(ui);
                        });

                    ui.separator();

                    ui.label(
                        RichText::new("Q4: REGISTERS & CONTROL FLOW")
                            .strong()
                            .color(Color32::WHITE),
                    );
                    egui::ScrollArea::vertical()
                        .id_source("q4_regs")
                        .max_height(ui.available_height())
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            // Cell context header when a crow is being inspected
                            if let Some((coord, addr, hits, bp)) = hover_info {
                                ui.monospace(RichText::new(format!(
                                    "  -- Cell [{},{}] @ {:#010X} --",
                                    coord.q, coord.r, addr,
                                )).color(G_ACCENT));
                                ui.monospace(RichText::new(format!(
                                    "  Execution hits: {}  {}",
                                    hits,
                                    if bp { "[BREAKPOINT]" } else { "" },
                                )).color(if bp { G_BREAKPT } else { G_TEXT }));
                                ui.add_space(4.0);
                            }
                            for (reg, (val, muta)) in &self.register_states {
                                let c = if *muta { COLOR_TEXT_MUTATED } else { Color32::GREEN };
                                ui.monospace(
                                    RichText::new(format!("{} = {:#018X}", reg, val)).color(c),
                                );
                            }
                        });
                },
            );
        });

        // Q1<->Q2 connector
        if q1_rect != Rect::NOTHING && q2_rect != Rect::NOTHING {
            let bp = ui.ctx().layer_painter(egui::LayerId::background());
            bp.add(Shape::CubicBezier(egui::epaint::CubicBezierShape {
                points: [
                    Pos2::new(q1_rect.right() - 5.0, q1_rect.center().y),
                    Pos2::new(q1_rect.right() + 30.0, q1_rect.center().y),
                    Pos2::new(q2_rect.left() - 30.0, q2_rect.center().y),
                    Pos2::new(q2_rect.left() + 5.0, q2_rect.center().y),
                ],
                stroke: Stroke::new(1.5, Color32::from_rgb(0, 150, 255)),
                fill: Color32::TRANSPARENT,
                closed: false,
            }));
        }
    }

    // ====================================================================
    // Crow grid
    // ====================================================================
    fn render_hexagonal_timeline_matrix(&mut self, ui: &mut Ui) {
        let (response, painter) =
            ui.allocate_painter(ui.available_size(), egui::Sense::hover());
        let center = response.rect.center();

        if let Some(mouse) = response.hover_pos() {
            let lx = (mouse.x - center.x) as f64;
            let ly = (mouse.y - center.y) as f64;
            let sp = CROW_SPACING as f64;
            let fq = (2.0 / 3.0 * lx) / sp;
            let fr = (-1.0 / 3.0 * lx + SQRT_3 / 3.0 * ly) / sp;
            let fs = -fq - fr;
            let mut q = fq.round() as i32;
            let mut r = fr.round() as i32;
            let s = fs.round() as i32;
            if (q as f64 - fq).abs() > (r as f64 - fr).abs()
                && (q as f64 - fq).abs() > (s as f64 - fs).abs()
            {
                q = -r - s;
            } else if (r as f64 - fr).abs() > (s as f64 - fs).abs() {
                r = -q - s;
            }
            self.active_hovered_coord = Some(AxialCoordinate { q, r });
        }

        // Lazy-load crow texture on first frame
        if self.crow_texture.is_none() {
            let color_image = decode_png(CROW_IMG).expect("crow.png must be valid PNG");
            self.crow_texture = Some(
                ui.ctx().load_texture("crow", color_image, TextureOptions::LINEAR),
            );
        }
        let crow_tex = self.crow_texture.as_ref().unwrap();

        for (&coord, cell) in &self.cell_database {
            let cx = center.x + CROW_SPACING * (1.5 * coord.q as f32);
            let cy = center.y
                + CROW_SPACING
                    * ((3.0f32).sqrt() * (coord.r as f32 + coord.q as f32 * 0.5));

            let is_hovered = self.active_hovered_coord == Some(coord);
            let glow_color = if is_hovered {
                COLOR_HEX_HOVER
            } else if cell.is_breakpoint {
                let base = crow_heatmap_color(cell.total_hits);
                let r = (base.r() as u16 + 120).min(255) as u8;
                Color32::from_rgb(r, base.g() / 3, base.b() / 3)
            } else {
                crow_heatmap_color(cell.total_hits)
            };

            // Heatmap glow: colored circle sized by hit frequency
            let glow_r = CROW_SPACING * 0.38 * crow_heatmap_scale(cell.total_hits);
            painter.circle_filled(Pos2::new(cx, cy), glow_r, glow_color);

            // Breakpoint ring
            if cell.is_breakpoint {
                painter.circle_stroke(
                    Pos2::new(cx, cy), glow_r,
                    Stroke::new(1.2, COLOR_HEX_MUTATED),
                );
            }

            // Crow image: dark silhouette on the colored glow
            let face_right = (coord.q + coord.r) % 2 != 0;
            let img_sz = glow_r * 1.8;
            let img_rect = Rect::from_center_size(
                Pos2::new(cx, cy), Vec2::splat(img_sz),
            );
            // Flip UV horizontally for left-facing crows
            let uv = if face_right {
                Rect::from_min_max(Pos2::new(0.0, 0.0), Pos2::new(1.0, 1.0))
            } else {
                Rect::from_min_max(Pos2::new(1.0, 0.0), Pos2::new(0.0, 1.0))
            };
            painter.image(crow_tex.id(), img_rect, uv, Color32::WHITE);

            // Hover: expanded cyan halo
            if is_hovered {
                painter.circle_filled(
                    Pos2::new(cx, cy), glow_r * 1.6,
                    Color32::from_rgba_premultiplied(0, 255, 200, 22),
                );
            }
        }
    }

    // ====================================================================
    // Graph view: pan/zoom canvas with nodes, edges, HUD popups
    // ====================================================================
    fn render_graph_view(&mut self, ui: &mut Ui) {
        let (response, painter) =
            ui.allocate_painter(ui.available_size(), egui::Sense::drag());
        let rect = response.rect;
        let center = rect.center();
        // --- Phase 1: Compute layout (immutable borrow, released immediately) ---
        let layout = self.graph_layout();

        // --- Phase 2: Mutations (pan / zoom / click / hover) ---
        {
            let g = &mut self.graph;

            // Pan: left-drag on empty space
            if response.dragged() && g.selected_node.is_none() && g.hovered_node.is_none() {
                let d = response.drag_delta();
                g.pan.x -= d.x / g.zoom;
                g.pan.y -= d.y / g.zoom;
            }

            // Zoom: scroll wheel
            if let Some(mouse) = response.hover_pos() {
                let sd = ui.input(|i| i.raw_scroll_delta);
                if sd.y.abs() > 0.1 {
                    let wb = g_s2w(mouse, center, g.pan, g.zoom);
                    g.zoom = (g.zoom * if sd.y > 0.0 { 0.92 } else { 1.08 })
                        .clamp(G_MIN_Z, G_MAX_Z);
                    let wa = g_s2w(mouse, center, g.pan, g.zoom);
                    g.pan.x += wb.x - wa.x;
                    g.pan.y += wb.y - wa.y;
                }
            }

            // Click: select / deselect node
            if response.clicked() && !response.dragged() {
                if let Some(mouse) = response.hover_pos() {
                    let wp = g_s2w(mouse, center, g.pan, g.zoom);
                    let found = layout.iter().position(|(p, w, h)| {
                        Rect::from_min_size(*p, Vec2::new(*w, *h)).contains(wp)
                    });
                    g.selected_node = match (g.selected_node, found) {
                        (Some(s), Some(f)) if s == f => None,
                        (_, f) => f,
                    };
                }
            }

            // Hover detection
            g.hovered_node = None;
            if let Some(mouse) = response.hover_pos() {
                let wp = g_s2w(mouse, center, g.pan, g.zoom);
                g.hovered_node = layout.iter().position(|(p, w, h)| {
                    Rect::from_min_size(*p, Vec2::new(*w, *h)).contains(wp)
                });
            }
        }
        // <-- mutable borrow of self.graph ends here

        // --- Phase 3: Drawing (all immutable borrows) ---
        let g = &self.graph;

        // Draw background grid
        self.draw_g_grid(&painter, rect, center);

        // Draw edges
        for edge in &g.edges {
            if edge.from >= layout.len() || edge.to >= layout.len() {
                continue;
            }
            let (fp, fw, fh) = layout[edge.from];
            let (tp, tw, th) = layout[edge.to];

            // Smart connection points based on relative position
            let dx = tp.x - fp.x;
            let dy = tp.y - fp.y;
            let (src_w, dst_w) = if dy.abs() < GN_H * 0.5 {
                // Same row: right-center → left-center (horizontal flow →)
                (
                    Pos2::new(fp.x + fw, fp.y + fh * 0.5),
                    Pos2::new(tp.x, tp.y + th * 0.5),
                )
            } else if dx.abs() < (GN_W + GN_HSP) * 0.5 {
                // Roughly same column, different row: bottom-center → top-center (↓)
                (
                    Pos2::new(fp.x + fw * 0.5, fp.y + fh),
                    Pos2::new(tp.x + tw * 0.5, tp.y),
                )
            } else if dx > 0.0 {
                // Diagonal right-down: right-center → top-left area
                (
                    Pos2::new(fp.x + fw, fp.y + fh * 0.5),
                    Pos2::new(tp.x, tp.y + th * 0.5),
                )
            } else {
                // Diagonal left-down or back-edge: bottom-center → top-center
                (
                    Pos2::new(fp.x + fw * 0.5, fp.y + fh),
                    Pos2::new(tp.x + tw * 0.5, tp.y),
                )
            };

            let src = g_w2s(src_w, center, g.pan, g.zoom);
            let dst = g_w2s(dst_w, center, g.pan, g.zoom);

            // Cull off-screen edges
            if !rect.contains(src) && !rect.contains(dst) {
                continue;
            }

            let same_row = dy.abs() < GN_H * 0.5;

            match edge.edge_type {
                GraphEdgeType::FallThrough => {
                    if same_row {
                        // Straight horizontal line with → arrowhead
                        painter.line_segment([src, dst], Stroke::new(1.0, G_EDGE_FT));
                        let dir = (dst - src).normalized();
                        let perp = Vec2::new(-dir.y, dir.x);
                        let sz = 5.0 * g.zoom.min(1.5);
                        painter.add(Shape::Path(egui::epaint::PathShape {
                            points: vec![
                                dst,
                                Pos2::new(dst.x - dir.x * sz + perp.x * sz * 0.4,
                                          dst.y - dir.y * sz + perp.y * sz * 0.4),
                                Pos2::new(dst.x - dir.x * sz - perp.x * sz * 0.4,
                                          dst.y - dir.y * sz - perp.y * sz * 0.4),
                            ],
                            closed: true, fill: G_EDGE_FT, stroke: Stroke::NONE,
                        }));
                    } else {
                        // Row wrap: right side → curve down → left side of next row
                        let wrap_x = src.x + 25.0 * g.zoom;
                        painter.add(Shape::CubicBezier(egui::epaint::CubicBezierShape {
                            points: [
                                src,
                                Pos2::new(wrap_x, src.y),
                                Pos2::new(wrap_x, dst.y),
                                dst,
                            ],
                            stroke: Stroke::new(1.0, G_EDGE_FT),
                            fill: Color32::TRANSPARENT, closed: false,
                        }));
                        let dir = (dst - Pos2::new(wrap_x, dst.y)).normalized();
                        let perp = Vec2::new(-dir.y, dir.x);
                        let sz = 5.0 * g.zoom.min(1.5);
                        painter.add(Shape::Path(egui::epaint::PathShape {
                            points: vec![
                                dst,
                                Pos2::new(dst.x - dir.x * sz + perp.x * sz * 0.4,
                                          dst.y - dir.y * sz + perp.y * sz * 0.4),
                                Pos2::new(dst.x - dir.x * sz - perp.x * sz * 0.4,
                                          dst.y - dir.y * sz - perp.y * sz * 0.4),
                            ],
                            closed: true, fill: G_EDGE_FT, stroke: Stroke::NONE,
                        }));
                    }
                }
                GraphEdgeType::BranchTaken => {
                    if same_row {
                        // Same-row branch: horizontal with slight curve
                        let my = (src.y + dst.y) / 2.0 - 20.0 * g.zoom;
                        painter.add(Shape::CubicBezier(egui::epaint::CubicBezierShape {
                            points: [
                                src,
                                Pos2::new(src.x + (dst.x - src.x) * 0.3, my),
                                Pos2::new(src.x + (dst.x - src.x) * 0.7, my),
                                dst,
                            ],
                            stroke: Stroke::new(1.5 * g.zoom.min(1.5), G_EDGE_BR),
                            fill: Color32::TRANSPARENT, closed: false,
                        }));
                    } else {
                        // Cross-row branch: curve down with horizontal offset
                        let mx = (src.x + dst.x) / 2.0;
                        painter.add(Shape::CubicBezier(egui::epaint::CubicBezierShape {
                            points: [
                                src,
                                Pos2::new(mx, src.y + (dst.y - src.y) * 0.3),
                                Pos2::new(mx, src.y + (dst.y - src.y) * 0.7),
                                dst,
                            ],
                            stroke: Stroke::new(1.5 * g.zoom.min(1.5), G_EDGE_BR),
                            fill: Color32::TRANSPARENT, closed: false,
                        }));
                    }
                    // Arrowhead pointing from second control point toward dst
                    let dir = (dst - src).normalized();
                    let perp = Vec2::new(-dir.y, dir.x);
                    let sz = 6.0 * g.zoom.min(1.5);
                    painter.add(Shape::Path(egui::epaint::PathShape {
                        points: vec![
                            dst,
                            Pos2::new(dst.x - dir.x * sz + perp.x * sz * 0.4,
                                      dst.y - dir.y * sz + perp.y * sz * 0.4),
                            Pos2::new(dst.x - dir.x * sz - perp.x * sz * 0.4,
                                      dst.y - dir.y * sz - perp.y * sz * 0.4),
                        ],
                        closed: true, fill: G_EDGE_BR, stroke: Stroke::NONE,
                    }));
                }
                GraphEdgeType::BranchNotTaken => {
                    painter.line_segment([src, dst], Stroke::new(0.7, G_EDGE_NT));
                }
            }
        }

        // Draw nodes
        for (i, (wpos, w, h)) in layout.iter().enumerate() {
            if i >= g.nodes.len() { break; }
            let node = &g.nodes[i];
            let hovered = g.hovered_node == Some(i);
            let selected = g.selected_node == Some(i);

            // --- Compute expanded height when hovered ---
            // Base row: addr + asm
            // Extra rows (when hovered): operands, scan detections, branch info
            let extra_line_h = 14.0;
            let mut extra_rows: usize = 0;
            if hovered {
                if !node.regs.is_empty() {
                    extra_rows += node.regs.len().min(3); // up to 3 operand lines
                }
                if !node.dict_labels.is_empty() {
                    extra_rows += 1; // scan hit summary line
                }
                if node.is_branch {
                    extra_rows += 1; // branch outcome line
                }
                if extra_rows > 0 {
                    extra_rows += 1; // separator gap
                }
            }
            let draw_h = h + extra_rows as f32 * extra_line_h;

            let spos = g_w2s(*wpos, center, g.pan, g.zoom);
            let ssize = Vec2::new(w * g.zoom, draw_h * g.zoom);
            let nrect = Rect::from_min_size(spos, ssize);

            if !nrect.intersects(rect) { continue; }

            let accent = if node.is_breakpoint {
                G_BREAKPT
            } else if node.is_branch {
                G_BRANCH
            } else {
                G_ACCENT
            };

            let bg = if selected {
                Color32::from_rgb(28, 28, 38)
            } else if hovered {
                Color32::from_rgb(22, 22, 30)
            } else {
                G_NODE_BG
            };

            let border = if selected {
                Stroke::new(2.0, accent)
            } else if hovered {
                Stroke::new(1.5, accent)
            } else {
                Stroke::new(0.7, G_NODE_BD)
            };

            // Node rectangle (taller when hovered)
            painter.rect(nrect, 3.0 * g.zoom, bg, border);

            // Left accent bar (full height of expanded node)
            painter.rect(
                Rect::from_min_size(nrect.left_top(),
                    Vec2::new(3.0 * g.zoom, nrect.height())),
                0.0, accent, Stroke::NONE,
            );

            // Text (only render if zoomed enough to read)
            if g.zoom > 0.25 {
                let fs = (12.0 * g.zoom).clamp(7.0, 18.0);
                let tx = nrect.left() + 10.0 * g.zoom;
                // Top row: addr + asm (pinned to top of node, not centered)
                let top_y = nrect.top() + (h * g.zoom) * 0.5;

                // Address
                painter.text(
                    Pos2::new(tx, top_y),
                    Align2::LEFT_CENTER,
                    format!("{:08X}", node.addr),
                    egui::FontId::monospace(fs * 0.82),
                    G_ADDR,
                );

                // ASM
                painter.text(
                    Pos2::new(tx + 68.0 * g.zoom, top_y),
                    Align2::LEFT_CENTER,
                    &node.asm,
                    egui::FontId::monospace(fs),
                    G_TEXT,
                );

                // Hit count badge
                if g.zoom > 0.4 && node.hit_count > 1 {
                    painter.text(
                        Pos2::new(nrect.right() - 8.0 * g.zoom, nrect.top() + 4.0 * g.zoom),
                        Align2::RIGHT_TOP,
                        format!("x{}", node.hit_count),
                        egui::FontId::monospace(fs * 0.7),
                        Color32::from_rgb(110, 110, 130),
                    );
                }

                // Breakpoint marker
                if node.is_breakpoint && g.zoom > 0.5 {
                    painter.circle_filled(
                        Pos2::new(nrect.left() + 1.5 * g.zoom, top_y),
                        3.0 * g.zoom, G_BREAKPT,
                    );
                }

                // --- Expanded hover detail rows ---
                if hovered && extra_rows > 0 {
                    let sm_fs = (10.0 * g.zoom).clamp(6.0, 13.0);
                    let mut ry = nrect.top() + h * g.zoom + 4.0 * g.zoom;
                    let line_step = extra_line_h * g.zoom;
                    let dim = Color32::from_rgb(110, 110, 130);
                    let detail_tx = tx + 4.0 * g.zoom;

                    // Thin separator line
                    painter.line_segment(
                        [Pos2::new(detail_tx, ry - 1.0 * g.zoom),
                         Pos2::new(nrect.right() - 8.0 * g.zoom, ry - 1.0 * g.zoom)],
                        Stroke::new(0.5, Color32::from_rgb(45, 45, 55)),
                    );

                    // Operands (up to 3 register lines)
                    for (reg, val, muta) in node.regs.iter().take(3) {
                        let icon = if *muta { "*" } else { ">" };
                        let c = if *muta { COLOR_TEXT_MUTATED } else { dim };
                        painter.text(
                            Pos2::new(detail_tx, ry),
                            Align2::LEFT_TOP,
                            format!("{}{} = {:#018X}", icon, reg, val),
                            egui::FontId::monospace(sm_fs), c,
                        );
                        ry += line_step;
                    }

                    // Scan detections summary
                    if !node.dict_labels.is_empty() {
                        let summary = node.dict_labels.iter()
                            .take(2)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ");
                        let tail = if node.dict_labels.len() > 2 {
                            format!(" +{}", node.dict_labels.len() - 2)
                        } else {
                            String::new()
                        };
                        // Color-code: red for any anti-debug, blue for net, yellow otherwise
                        let scan_c = if node.dict_labels.iter().any(|l| l.starts_with("ANTI") || l.starts_with("ANTIDBG")) {
                            Color32::from_rgb(255, 80, 80)
                        } else if node.dict_labels.iter().any(|l| l.starts_with("NET_")) {
                            Color32::from_rgb(80, 180, 255)
                        } else {
                            Color32::from_rgb(255, 200, 50)
                        };
                        painter.text(
                            Pos2::new(detail_tx, ry),
                            Align2::LEFT_TOP,
                            format!("[SCAN] {}{}", summary, tail),
                            egui::FontId::monospace(sm_fs), scan_c,
                        );
                        ry += line_step;
                    }

                    // Branch analysis
                    if node.is_branch {
                        let (label, c) = if node.branch_taken {
                            ("BRANCH TAKEN", G_BRANCH)
                        } else {
                            ("BRANCH NOT TAKEN", G_EDGE_NT)
                        };
                        let mut txt = label.to_string();
                        if let Some(tgt) = node.branch_target_addr {
                            txt.push_str(&format!(" -> {:#010X}", tgt));
                        }
                        painter.text(
                            Pos2::new(detail_tx, ry),
                            Align2::LEFT_TOP,
                            txt,
                            egui::FontId::monospace(sm_fs), c,
                        );
                    }
                }
            }
        }

        // HUD popup for selected node
        if let Some(sel) = g.selected_node {
            if sel < g.nodes.len() && sel < layout.len() {
                self.draw_g_hud(&painter, &g.nodes[sel], &layout[sel], rect, center);
            }
        }

        // Zoom level indicator
        painter.text(
            Pos2::new(rect.right() - 10.0, rect.bottom() - 10.0),
            Align2::RIGHT_BOTTOM,
            format!("{:.0}%", g.zoom * 100.0),
            egui::FontId::monospace(11.0),
            Color32::from_rgb(70, 70, 85),
        );

        // Node count
        painter.text(
            Pos2::new(rect.left() + 10.0, rect.bottom() - 10.0),
            Align2::LEFT_BOTTOM,
            format!("{} nodes  {} edges", g.nodes.len(), g.edges.len()),
            egui::FontId::monospace(11.0),
            Color32::from_rgb(70, 70, 85),
        );

        // Empty state
        if g.nodes.is_empty() {
            painter.text(
                rect.center(),
                Align2::CENTER_CENTER,
                "Waiting for instruction stream...",
                egui::FontId::proportional(16.0),
                Color32::from_rgb(80, 80, 100),
            );
        }
    }

    // -----------------------------------------------------------------------
    // Graph helpers
    // -----------------------------------------------------------------------

    /// Compute world-space positions for all nodes.
    /// Spreadsheet-style: nodes fill left-to-right, wrap to next row.
    fn graph_layout(&self) -> Vec<(Pos2, f32, f32)> {
        let g = &self.graph;
        let n = g.nodes.len();
        if n == 0 { return vec![]; }

        let col_w = GN_W + GN_HSP;
        let row_h = GN_H + GN_VSP;

        (0..n)
            .map(|i| {
                let row = i / GN_PER_ROW;
                let col = i % GN_PER_ROW;
                let x = col as f32 * col_w;
                let y = row as f32 * row_h;
                (Pos2::new(x, y), GN_W, GN_H)
            })
            .collect()
    }

    /// Draw a subtle reference grid behind the graph.
    fn draw_g_grid(&self, painter: &egui::Painter, rect: Rect, center: Pos2) {
        let g = &self.graph;
        let tl = g_s2w(rect.left_top(), center, g.pan, g.zoom);
        let br = g_s2w(rect.right_bottom(), center, g.pan, g.zoom);
        let gs = G_GRID;
        let stroke = Stroke::new(0.5, G_GRID_C);

        let x0 = (tl.x / gs).floor() as i32;
        let x1 = (br.x / gs).ceil() as i32;
        for xi in x0..=x1 {
            let wx = xi as f32 * gs;
            let a = g_w2s(Pos2::new(wx, tl.y), center, g.pan, g.zoom);
            let b = g_w2s(Pos2::new(wx, br.y), center, g.pan, g.zoom);
            painter.line_segment([a, b], stroke);
        }

        let y0 = (tl.y / gs).floor() as i32;
        let y1 = (br.y / gs).ceil() as i32;
        for yi in y0..=y1 {
            let wy = yi as f32 * gs;
            let a = g_w2s(Pos2::new(tl.x, wy), center, g.pan, g.zoom);
            let b = g_w2s(Pos2::new(br.x, wy), center, g.pan, g.zoom);
            painter.line_segment([a, b], stroke);
        }
    }

    /// Draw a HUD popup panel for the selected node (screen-space).
    fn draw_g_hud(
        &self,
        painter: &egui::Painter,
        node: &GraphNode,
        node_layout: &(Pos2, f32, f32),
        viewport: Rect,
        center: Pos2,
    ) {
        let g = &self.graph;
        let hud_w = 310.0;
        let hud_h = 240.0;
        let hud_margin = 15.0;

        // Position: to the right of the node, clamped to viewport
        let node_screen = g_w2s(
            Pos2::new(node_layout.0.x + node_layout.1, node_layout.0.y),
            center, g.pan, g.zoom,
        );
        let mut hx = node_screen.x + hud_margin;
        let mut hy = node_screen.y;
        if hx + hud_w > viewport.right() - 10.0 {
            hx = node_screen.x - node_layout.1 * g.zoom - hud_w - hud_margin;
        }
        hx = hx.max(viewport.left() + 10.0);
        hy = hy.max(viewport.top() + 10.0).min(viewport.bottom() - hud_h - 10.0);

        let hud_rect = Rect::from_min_size(Pos2::new(hx, hy), Vec2::new(hud_w, hud_h));

        // Panel background
        painter.rect(hud_rect, 4.0, G_HUD_BG, Stroke::new(1.0, G_HUD_BD));

        // Accent line at top
        let accent = if node.is_breakpoint { G_BREAKPT }
                     else if node.is_branch { G_BRANCH }
                     else { G_ACCENT };
        painter.rect(
            Rect::from_min_size(hud_rect.left_top(), Vec2::new(hud_w, 2.0)),
            0.0, accent, Stroke::NONE,
        );

        let tx = hud_rect.left() + 12.0;
        let mut ty = hud_rect.top() + 16.0;
        let line_h = 16.0;
        let fs = egui::FontId::monospace(12.0);

        // Title: address + ASM
        painter.text(Pos2::new(tx, ty), Align2::LEFT_TOP,
            format!("{:08X}  {}", node.addr, node.asm),
            egui::FontId::monospace(13.0), accent);
        ty += line_h + 8.0;

        // Bytes
        painter.text(Pos2::new(tx, ty), Align2::LEFT_TOP,
            format!("Bytes: {}", node.bytes_hex), fs.clone(), G_TEXT);
        ty += line_h;

        // Hits
        painter.text(Pos2::new(tx, ty), Align2::LEFT_TOP,
            format!("Hits:  {}", node.hit_count), fs.clone(), G_TEXT);
        ty += line_h;

        // Type
        let kind = if node.is_branch { "Branch" }
                    else if node.is_breakpoint { "Breakpoint" }
                    else { "Sequential" };
        let branch_status = if node.is_branch {
            if node.branch_taken { " [Taken]" } else { " [Not Taken]" }
        } else { "" };
        painter.text(Pos2::new(tx, ty), Align2::LEFT_TOP,
            format!("Type:   {}{}", kind, branch_status), fs.clone(), G_TEXT);
        if let Some(tgt) = node.branch_target_addr {
            ty += line_h;
            painter.text(Pos2::new(tx, ty), Align2::LEFT_TOP,
                format!("Target: {:#010X}", tgt), fs.clone(), G_BRANCH);
        }
        ty += line_h + 6.0;

        // Separator
        painter.line_segment(
            [Pos2::new(tx, ty), Pos2::new(hud_rect.right() - 12.0, ty)],
            Stroke::new(0.5, G_HUD_BD),
        );
        ty += 8.0;

        // Registers section
        painter.text(Pos2::new(tx, ty), Align2::LEFT_TOP,
            "REGISTERS", egui::FontId::monospace(10.0),
            Color32::from_rgb(120, 120, 140));
        ty += line_h - 2.0;

        for (reg, val, muta) in &node.regs {
            if ty > hud_rect.bottom() - 10.0 { break; }
            let c = if *muta { COLOR_TEXT_MUTATED } else { G_ADDR };
            painter.text(Pos2::new(tx + 8.0, ty), Align2::LEFT_TOP,
                format!("{} = {:#018X} {}", reg, val, if *muta { "*" } else { "" }),
                fs.clone(), c);
            ty += line_h - 3.0;
        }

        // Dictionary hits
        if !node.dict_labels.is_empty() {
            ty = hud_rect.bottom() - 20.0;
            painter.text(Pos2::new(tx, ty), Align2::LEFT_TOP,
                format!("DICT: {}", node.dict_labels.join(", ")),
                egui::FontId::monospace(10.0), Color32::from_rgb(255, 200, 50));
        }
    }

    // ====================================================================
    // Telemetry (shared between views)
    // ====================================================================
    fn render_dynamic_telemetry_hud_blocks(&mut self, ui: &mut Ui) {
        let nvram = HardwareFirmwareAnalyzer::audit_uefi_nvram();
        let signals = HardwareFirmwareAnalyzer::detect_stealth_sideload_signals();
        for ev in nvram.iter().chain(signals.iter()) {
            ui.colored_label(
                Color32::from_rgb(255, 30, 60),
                format!("  [FIRMWARE ALERT] {:?}", ev.category),
            );
            ui.colored_label(
                Color32::from_rgb(200, 200, 200),
                format!("    {}", ev.message),
            );
        }

        let matrix = IPC_STATE_MATRIX.lock().unwrap();
        if matrix.values().any(|r| r.fallback_violation_triggered) {
            for record in matrix.values().filter(|r| r.fallback_violation_triggered) {
                ui.colored_label(
                    Color32::from_rgb(255, 150, 0),
                    format!(
                        "  [EVASION DETECTED] PID {}: {} \
                         switched to hidden IPC channel",
                        record.pid, record.process_name
                    ),
                );
                self.render_entropy_sparkline_canvas(ui, &record.entropy_snapshots);
            }
        } else {
            ui.colored_label(Color32::GREEN, "  Local IPC Transport Validation Stable");
        }
    }

    fn render_entropy_sparkline_canvas(&self, ui: &mut Ui, snapshots: &[u8]) {
        let (resp, painter) =
            ui.allocate_painter(Vec2::new(140.0, 16.0), egui::Sense::hover());
        let rect = resp.rect;
        if snapshots.len() < 2 { return; }
        let step_x = rect.width() / (snapshots.len() - 1) as f32;
        let pts: Vec<Pos2> = snapshots
            .iter()
            .enumerate()
            .map(|(i, &s)| {
                Pos2::new(
                    rect.left() + i as f32 * step_x,
                    rect.bottom() - (s as f32 / 100.0) * rect.height(),
                )
            })
            .collect();
        for w in pts.windows(2) {
            painter.line_segment([w[0], w[1]], Stroke::new(1.2, Color32::LIGHT_GRAY));
        }
    }
}
#[cfg(test)]
mod asset_tests {
    use super::*;

    #[test]
    fn embedded_crow_png_decodes() {
        let img = decode_png(CROW_IMG).expect("crow.png decodes");
        assert!(img.size[0] > 0 && img.size[1] > 0);
        assert_eq!(img.pixels.len(), img.size[0] * img.size[1]);
    }
}
