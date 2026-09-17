//! IDA-like monospace listing: no column grid, subroutine banners, jump arrows.

use egui::{Align2, Color32, FontId, Pos2, Rect, Sense, Stroke, Ui, Vec2};
use egui::scroll_area::ScrollArea;

use crate::i18n::{Key, Locale};
use crate::theme::{accent, danger, ink, ink_dim, muted, ok, selection, surface, warn};
use crate::view::{ListingInsn, LoadState, ViewState};

const ROW_H: f32 = 16.0;
const GUTTER_W: f32 = 52.0;
const ADDR_W: f32 = 168.0;
const BYTES_W: f32 = 88.0;

enum Row<'a> {
    Banner { title: &'a str },
    Insn { insn: &'a ListingInsn, in_current: bool },
}

pub(crate) fn listing_pane(
    ui: &mut Ui,
    view: &ViewState,
    loc: Locale,
    click: &mut Option<u64>,
    scroll_to: &mut Option<u64>,
    analysis_open: bool,
) {
    match view.current_snapshot() {
        None if !analysis_open => {
            ui.label(egui::RichText::new(loc.t(Key::SampleLockedHint)).color(muted()));
        }
        None | Some(LoadState::Loading) => {
            ui.label(egui::RichText::new(loc.t(Key::StateComputing)).color(muted()));
        }
        Some(LoadState::Failed(err)) => {
            ui.label(egui::RichText::new(err).color(danger()));
        }
        Some(LoadState::Ready(snap))
            if snap.listing_insns.is_empty()
                && snap.listing_prev.is_empty()
                && snap.listing_next.is_empty() =>
        {
            ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
                ui.monospace(egui::RichText::new(&snap.listing).size(12.0).color(ink_dim()));
            });
        }
        Some(LoadState::Ready(snap)) => {
            let highlighted = view.highlighted_listing_addrs();
            let mut rows: Vec<Row<'_>> = Vec::new();
            if !snap.listing_prev.is_empty() {
                let title = if snap.listing_prev_name.is_empty() {
                    "prev"
                } else {
                    snap.listing_prev_name.as_str()
                };
                rows.push(Row::Banner { title });
                for insn in &snap.listing_prev {
                    rows.push(Row::Insn { insn, in_current: false });
                }
            }
            if let Some(cur) = view.current_row() {
                rows.push(Row::Banner { title: cur.name.as_str() });
            }
            for insn in &snap.listing_insns {
                rows.push(Row::Insn { insn, in_current: true });
            }
            if !snap.listing_next.is_empty() {
                let title = if snap.listing_next_name.is_empty() {
                    "next"
                } else {
                    snap.listing_next_name.as_str()
                };
                rows.push(Row::Banner { title });
                for insn in &snap.listing_next {
                    rows.push(Row::Insn { insn, in_current: false });
                }
            }

            // Map VA -> row index for arrow endpoints.
            let mut addr_row: Vec<(u64, usize)> = Vec::new();
            for (i, row) in rows.iter().enumerate() {
                if let Row::Insn { insn, .. } = row {
                    addr_row.push((insn.addr, i));
                }
            }

            let mut scroll_row: Option<usize> = None;
            if let Some(target) = *scroll_to {
                let mut best: Option<(u64, usize)> = None;
                for &(addr, idx) in &addr_row {
                    if addr == target {
                        best = Some((addr, idx));
                        break;
                    }
                    if addr <= target {
                        best = Some((addr, idx));
                    } else {
                        break;
                    }
                }
                if let Some((addr, idx)) = best {
                    *scroll_to = Some(addr);
                    scroll_row = Some(idx);
                }
            }

            let arcs = collect_arcs(&rows, &addr_row);

            let font = FontId::monospace(12.0);
            ScrollArea::both()
                .id_salt("vect_ida_listing")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if let Some(idx) = scroll_row {
                        ui.scroll_to_rect(
                            Rect::from_min_size(
                                Pos2::new(ui.min_rect().left(), ui.min_rect().top() + idx as f32 * ROW_H),
                                Vec2::new(1.0, ROW_H),
                            ),
                            Some(egui::Align::Center),
                        );
                    }
                    let full_w = ui.available_width().max(GUTTER_W + ADDR_W + BYTES_W + 120.0);
                    let height = rows.len() as f32 * ROW_H;
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(full_w, height), Sense::click());
                    let painter = ui.painter_at(rect);

                    // Background
                    painter.rect_filled(rect, 0.0, surface());

                    // Flow arrows in gutter (under text).
                    paint_arcs(&painter, rect, &arcs, rows.len());

                    for (i, row) in rows.iter().enumerate() {
                        let y = rect.top() + i as f32 * ROW_H;
                        let row_rect = Rect::from_min_size(Pos2::new(rect.left(), y), Vec2::new(rect.width(), ROW_H));
                        match row {
                            Row::Banner { title } => {
                                painter.rect_filled(row_rect, 0.0, surface());
                                let line = format!(
                                    "; =============== S U B R O U T I N E === {title} ============================"
                                );
                                painter.text(
                                    Pos2::new(rect.left() + GUTTER_W + 4.0, y + 1.0),
                                    Align2::LEFT_TOP,
                                    line,
                                    font.clone(),
                                    warn(),
                                );
                            }
                            Row::Insn { insn, in_current } => {
                                let hl = highlighted.iter().any(|a| *a == insn.addr);
                                if hl {
                                    painter.rect_filled(row_rect, 0.0, selection());
                                }
                                let dim = !*in_current;
                                let addr_c = if dim { muted() } else { accent() };
                                let bytes_c = if dim { muted() } else { ink_dim() };
                                let text_c = if dim { muted() } else { ink() };

                                let addr_s = format_addr(insn.addr);
                                let x0 = rect.left() + GUTTER_W + 4.0;
                                painter.text(
                                    Pos2::new(x0, y + 1.0),
                                    Align2::LEFT_TOP,
                                    &addr_s,
                                    font.clone(),
                                    addr_c,
                                );
                                painter.text(
                                    Pos2::new(x0 + ADDR_W, y + 1.0),
                                    Align2::LEFT_TOP,
                                    &insn.bytes,
                                    font.clone(),
                                    bytes_c,
                                );
                                painter.text(
                                    Pos2::new(x0 + ADDR_W + BYTES_W, y + 1.0),
                                    Align2::LEFT_TOP,
                                    &insn.text,
                                    font.clone(),
                                    text_c,
                                );

                                // Per-row hit for click
                                let id = ui.id().with(("listing_row", insn.addr));
                                let r = ui.interact(row_rect, id, Sense::click());
                                if r.clicked() {
                                    *click = Some(insn.addr);
                                }
                                if r.hovered() && !hl {
                                    painter.rect_filled(
                                        row_rect,
                                        0.0,
                                        Color32::from_white_alpha(8),
                                    );
                                }
                            }
                        }
                    }
                    // Keep resp used
                    let _ = resp;
                });
        }
    }
}

fn format_addr(addr: u64) -> String {
    // Prefer full VA hex; segment name left for later when section map is wired in.
    format!("{addr:016X}")
}

#[derive(Clone, Copy)]
struct ArcEdge {
    from: usize,
    to: usize,
    kind: ArcKind,
    lane: u8,
}

#[derive(Clone, Copy)]
enum ArcKind {
    Uncond,
    Cond,
    Call,
}

fn collect_arcs(rows: &[Row<'_>], addr_row: &[(u64, usize)]) -> Vec<ArcEdge> {
    let mut out = Vec::new();
    let mut lane: u8 = 0;
    for (i, row) in rows.iter().enumerate() {
        let Row::Insn { insn, .. } = row else { continue };
        let Some((kind, target)) = parse_flow(&insn.text) else { continue };
        let Some(&(_, to)) = addr_row.iter().find(|(a, _)| *a == target) else { continue };
        if to == i {
            continue;
        }
        out.push(ArcEdge { from: i, to, kind, lane });
        lane = lane.wrapping_add(1) % 6;
    }
    out
}

fn parse_flow(text: &str) -> Option<(ArcKind, u64)> {
    let t = text.trim();
    let lower = t.to_ascii_lowercase();
    let kind = if lower.starts_with("call") {
        ArcKind::Call
    } else if lower.starts_with("jmp") {
        ArcKind::Uncond
    } else if lower.starts_with('j') {
        // jz/jnz/ja/...
        ArcKind::Cond
    } else {
        return None;
    };
    // Last 0x... hex token
    let mut last = None;
    for part in t.split(|c: char| !c.is_ascii_hexdigit() && c != 'x' && c != 'X') {
        let p = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")).unwrap_or(part);
        if p.len() >= 4 && p.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Ok(v) = u64::from_str_radix(p, 16) {
                last = Some(v);
            }
        }
    }
    last.map(|t| (kind, t))
}

fn paint_arcs(painter: &egui::Painter, rect: Rect, arcs: &[ArcEdge], _n_rows: usize) {
    for arc in arcs {
        let color = match arc.kind {
            ArcKind::Uncond => accent(),
            ArcKind::Cond => warn(),
            ArcKind::Call => ok(),
        };
        let x = rect.left() + 6.0 + arc.lane as f32 * 7.0;
        let y0 = rect.top() + arc.from as f32 * ROW_H + ROW_H * 0.5;
        let y1 = rect.top() + arc.to as f32 * ROW_H + ROW_H * 0.5;
        let stroke = Stroke::new(1.25, color);
        // Vertical run
        painter.line_segment([Pos2::new(x, y0), Pos2::new(x, y1)], stroke);
        // Stub to insn
        let x_stub = rect.left() + GUTTER_W - 2.0;
        painter.line_segment([Pos2::new(x, y0), Pos2::new(x_stub, y0)], stroke);
        painter.line_segment([Pos2::new(x, y1), Pos2::new(x_stub, y1)], stroke);
        // Arrow head at destination
        let dir = if y1 >= y0 { 1.0 } else { -1.0 };
        painter.line_segment(
            [Pos2::new(x_stub, y1), Pos2::new(x_stub - 4.0, y1 - 3.0 * dir)],
            stroke,
        );
        painter.line_segment(
            [Pos2::new(x_stub, y1), Pos2::new(x_stub - 4.0, y1 + 3.0 * dir)],
            stroke,
        );
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::{FunctionSnapshot, ImageTab, ViewState};
    use std::path::PathBuf;
    use vect_project::ImageKind;

    #[test]
    fn listing_with_banners_and_jumps_paints_without_panic() {
        let mut view = ViewState::new();
        view.set_scratch(ImageTab {
            image_id: 1,
            name: "t.exe".into(),
            path: PathBuf::from("t.exe"),
            kind: ImageKind::Pe,
            bits: 64,
            base: 0x140000000,
            sha256: [0u8; 32],
        });
        view.set_snapshot(
            1,
            0x1000,
            FunctionSnapshot {
                listing: String::new(),
                listing_insns: vec![
                    ListingInsn {
                        addr: 0x140001000,
                        bytes: "74 02".into(),
                        text: "jz 0x140001004".into(),
                    },
                    ListingInsn {
                        addr: 0x140001002,
                        bytes: "90".into(),
                        text: "nop".into(),
                    },
                    ListingInsn {
                        addr: 0x140001004,
                        bytes: "C3".into(),
                        text: "ret".into(),
                    },
                ],
                listing_prev: Vec::new(),
                listing_prev_name: String::new(),
                listing_next: Vec::new(),
                listing_next_name: String::new(),
                light: false,
                c: String::new(),
                c_header_lines: 0,
                spans: Vec::new(),
                hex_rows: Vec::new(),
                cfg: Vec::new(),
                cfg_entry: None,
                xrefs_from: Vec::new(),
                xrefs_to: Vec::new(),
            },
        );
        let ctx = egui::Context::default();
        let mut click = None;
        let mut scroll = None;
        ctx.run_ui(egui::RawInput::default(), |ui| {
            listing_pane(ui, &view, crate::i18n::Locale::Ru, &mut click, &mut scroll, true);
        })
        .drop_without_applying_deltas();
    }
}
