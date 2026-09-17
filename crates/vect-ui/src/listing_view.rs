//! IDA-like monospace listing: virtualized rows, no column grid, jump arrows.

use std::collections::HashSet;
use std::ops::Range;

use egui::scroll_area::ScrollArea;
use egui::{Align2, Color32, FontId, Pos2, Rect, Sense, Stroke, Ui, Vec2};

use crate::i18n::{Key, Locale};
use crate::theme::{accent, danger, ink, ink_dim, muted, ok, selection, surface, warn};
use crate::view::{ListingInsn, LoadState, ViewState};

const ROW_H: f32 = 18.0;
const GUTTER_W: f32 = 52.0;
const ADDR_W: f32 = 148.0;
/// Room for up to 15 x86 bytes as "XX XX ..." (~44 chars at mono 12).
const BYTES_W: f32 = 320.0;
const TEXT_GAP: f32 = 12.0;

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
            let highlighted: HashSet<u64> =
                view.highlighted_listing_addrs().iter().copied().collect();
            let mut rows: Vec<Row<'_>> = Vec::new();
            if !snap.listing_prev.is_empty() {
                let title = if snap.listing_prev_name.is_empty() {
                    "prev"
                } else {
                    snap.listing_prev_name.as_str()
                };
                rows.push(Row::Banner { title });
                for insn in &snap.listing_prev {
                    rows.push(Row::Insn {
                        insn,
                        in_current: false,
                    });
                }
            }
            if let Some(cur) = view.current_row() {
                rows.push(Row::Banner {
                    title: cur.name.as_str(),
                });
            }
            for insn in &snap.listing_insns {
                rows.push(Row::Insn {
                    insn,
                    in_current: true,
                });
            }
            if !snap.listing_next.is_empty() {
                let title = if snap.listing_next_name.is_empty() {
                    "next"
                } else {
                    snap.listing_next_name.as_str()
                };
                rows.push(Row::Banner { title });
                for insn in &snap.listing_next {
                    rows.push(Row::Insn {
                        insn,
                        in_current: false,
                    });
                }
            }

            let mut addr_row: Vec<(u64, usize)> = Vec::with_capacity(rows.len());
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
            let n = rows.len();

            // egui::show_rows lays out with ROW_H + item_spacing.y — paint with the same stride
            // or rows stack on top of each other while scrolling (ghosted overlapping text).
            let spacing_y = ui.spacing().item_spacing.y;
            let stride = ROW_H + spacing_y;

            let sa = ScrollArea::vertical()
                .id_salt("vect_ida_listing")
                .auto_shrink([false, false]);
            // One-shot scroll: consume the request so we do not fight the user every frame.
            let want_scroll = scroll_row.take();
            if want_scroll.is_some() {
                *scroll_to = None;
            }
            sa.show_rows(ui, ROW_H, n, |ui, row_range| {
                // Viewport is already positioned by show_rows; use its max_rect.
                let rect = ui.max_rect();
                let full_w = rect.width().max(GUTTER_W + ADDR_W + BYTES_W + 160.0);

                if let Some(idx) = want_scroll {
                    let y = rect.top()
                        + (idx.saturating_sub(row_range.start)) as f32 * stride;
                    ui.scroll_to_rect(
                        Rect::from_min_size(
                            Pos2::new(rect.left(), y),
                            Vec2::new(1.0, ROW_H),
                        ),
                        Some(egui::Align::Center),
                    );
                }

                let painter = ui.painter_at(rect);
                painter.rect_filled(rect, 0.0, surface());

                // Arrows that touch the visible window only (stride-aware).
                paint_arcs_visible(&painter, rect, &arcs, &row_range, stride);

                for (vis_i, row_i) in row_range.clone().enumerate() {
                    let Some(row) = rows.get(row_i) else { continue };
                    let y = rect.top() + vis_i as f32 * stride;
                    let row_rect = Rect::from_min_size(
                        Pos2::new(rect.left(), y),
                        Vec2::new(full_w, ROW_H),
                    );
                    match row {
                        Row::Banner { title } => {
                            let line = format!(
                                "; --------------- S U B R O U T I N E --- {title} ---------------"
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
                            let hl = highlighted.contains(&insn.addr);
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
                            // Clip bytes so long encodings never spill into the mnemonic column.
                            let bytes_origin = Pos2::new(x0 + ADDR_W, y + 1.0);
                            let bytes_clip = Rect::from_min_size(
                                Pos2::new(x0 + ADDR_W, y),
                                Vec2::new(BYTES_W - 4.0, ROW_H),
                            );
                            painter.with_clip_rect(bytes_clip).text(
                                bytes_origin,
                                Align2::LEFT_TOP,
                                &insn.bytes,
                                font.clone(),
                                bytes_c,
                            );
                            painter.text(
                                Pos2::new(x0 + ADDR_W + BYTES_W + TEXT_GAP, y + 1.0),
                                Align2::LEFT_TOP,
                                &insn.text,
                                font.clone(),
                                text_c,
                            );

                            let id = ui.id().with(("listing_row", insn.addr));
                            let r = ui.interact(row_rect, id, Sense::click());
                            if r.clicked() {
                                *click = Some(insn.addr);
                            }
                            if r.hovered() && !hl {
                                painter.rect_filled(row_rect, 0.0, Color32::from_white_alpha(8));
                            }
                        }
                    }
                }

                // Claim the viewport so egui keeps the scroll height consistent.
                ui.allocate_rect(rect, Sense::hover());
            });
        }
    }
}

fn format_addr(addr: u64) -> String {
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
    let mut index = std::collections::HashMap::with_capacity(addr_row.len());
    for &(addr, idx) in addr_row {
        index.insert(addr, idx);
    }
    let mut out = Vec::new();
    let mut lane: u8 = 0;
    for (i, row) in rows.iter().enumerate() {
        let Row::Insn { insn, .. } = row else { continue };
        let Some((kind, target)) = parse_flow(&insn.text) else { continue };
        let Some(&to) = index.get(&target) else { continue };
        if to == i {
            continue;
        }
        out.push(ArcEdge {
            from: i,
            to,
            kind,
            lane,
        });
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
        ArcKind::Cond
    } else {
        return None;
    };
    let mut last = None;
    for part in t.split(|c: char| !c.is_ascii_hexdigit() && c != 'x' && c != 'X') {
        let p = part
            .strip_prefix("0x")
            .or_else(|| part.strip_prefix("0X"))
            .unwrap_or(part);
        if p.len() >= 4 && p.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Ok(v) = u64::from_str_radix(p, 16) {
                last = Some(v);
            }
        }
    }
    last.map(|t| (kind, t))
}

fn paint_arcs_visible(
    painter: &egui::Painter,
    rect: Rect,
    arcs: &[ArcEdge],
    visible: &Range<usize>,
    stride: f32,
) {
    let start = visible.start;
    for arc in arcs {
        let lo = arc.from.min(arc.to);
        let hi = arc.from.max(arc.to);
        // Skip arcs completely outside the visible window.
        if hi < visible.start || lo >= visible.end {
            continue;
        }
        let color = match arc.kind {
            ArcKind::Uncond => accent(),
            ArcKind::Cond => warn(),
            ArcKind::Call => ok(),
        };
        let x = rect.left() + 6.0 + arc.lane as f32 * 7.0;
        let y0 = rect.top() + (arc.from.saturating_sub(start)) as f32 * stride + ROW_H * 0.5;
        let y1 = rect.top() + (arc.to.saturating_sub(start)) as f32 * stride + ROW_H * 0.5;
        // Clamp endpoints that leave the visible band to the edges.
        let top = rect.top();
        let bot = rect.bottom();
        let y0c = y0.clamp(top, bot);
        let y1c = y1.clamp(top, bot);
        let stroke = Stroke::new(1.25, color);
        painter.line_segment([Pos2::new(x, y0c), Pos2::new(x, y1c)], stroke);
        let x_stub = rect.left() + GUTTER_W - 2.0;
        if (visible.start..visible.end).contains(&arc.from) {
            painter.line_segment([Pos2::new(x, y0), Pos2::new(x_stub, y0)], stroke);
        }
        if (visible.start..visible.end).contains(&arc.to) {
            painter.line_segment([Pos2::new(x, y1), Pos2::new(x_stub, y1)], stroke);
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
            listing_pane(
                ui,
                &view,
                crate::i18n::Locale::Ru,
                &mut click,
                &mut scroll,
                true,
            );
        })
        .drop_without_applying_deltas();
    }
}
