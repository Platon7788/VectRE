//! Analysis activity: phases from the worker + IDA-like progress UX.
//!
//! Status bar shows a compact strip while work runs. A floating HUD
//! (tool window) lists the current phase and recent steps — toggle by
//! clicking the strip or with F9.

use std::collections::VecDeque;
use std::time::Instant;

use egui::{FontId, Sense, Ui};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::navmap::NavEntry;

const LOG_CAP: usize = 24;

/// What the worker is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnalysisTask {
    Open,
    Functions { image_id: u64 },
    Snapshot { image_id: u64 },
    Search { image_id: u64 },
}

/// Coarse phases inside a task (progress messages from the worker).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalysisPhase {
    Reading,
    Parsing,
    Functions,
    Symbols,
    Cfg,
    Listing,
    Decompile,
    Xrefs,
    Search,
    #[allow(dead_code)]
    Done,
}

impl AnalysisPhase {
    #[must_use]
    pub fn key(self) -> Key {
        match self {
            Self::Reading => Key::AnalysisPhaseReading,
            Self::Parsing => Key::AnalysisPhaseParsing,
            Self::Functions => Key::AnalysisPhaseFunctions,
            Self::Symbols => Key::AnalysisPhaseSymbols,
            Self::Cfg => Key::AnalysisPhaseCfg,
            Self::Listing => Key::AnalysisPhaseListing,
            Self::Decompile => Key::AnalysisPhaseDecompile,
            Self::Xrefs => Key::AnalysisPhaseXrefs,
            Self::Search => Key::AnalysisPhaseSearch,
            Self::Done => Key::AnalysisPhaseDone,
        }
    }

    /// Rough fraction for the bar when the worker has no finer number.
    #[must_use]
    pub fn hint_frac(self) -> f32 {
        match self {
            Self::Reading => 0.08,
            Self::Parsing => 0.18,
            Self::Functions => 0.40,
            Self::Symbols => 0.55,
            Self::Cfg => 0.70,
            Self::Listing => 0.78,
            Self::Decompile => 0.90,
            Self::Xrefs => 0.96,
            Self::Search => 0.50,
            Self::Done => 1.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActiveAnalysis {
    #[allow(dead_code)] // kept for future HUD task chip
    pub task: AnalysisTask,
    pub phase: AnalysisPhase,
    pub frac: f32,
    pub detail: String,
    pub started: Instant,
}

#[derive(Debug)]
pub struct AnalysisState {
    pub current: Option<ActiveAnalysis>,
    pub log: VecDeque<String>,
    /// Last worker detail string per busy-pipeline phase (for live hover tips).
    phase_last_detail: [Option<String>; PIPELINE_PHASES],
}

impl Default for AnalysisState {
    fn default() -> Self {
        Self {
            current: None,
            log: VecDeque::new(),
            phase_last_detail: std::array::from_fn(|_| None),
        }
    }
}

const PIPELINE_PHASES: usize = 8;

fn pipeline_phases() -> [AnalysisPhase; PIPELINE_PHASES] {
    [
        AnalysisPhase::Reading,
        AnalysisPhase::Parsing,
        AnalysisPhase::Functions,
        AnalysisPhase::Symbols,
        AnalysisPhase::Cfg,
        AnalysisPhase::Listing,
        AnalysisPhase::Decompile,
        AnalysisPhase::Xrefs,
    ]
}

fn pipeline_index(phase: AnalysisPhase) -> Option<usize> {
    pipeline_phases().iter().position(|&p| p == phase)
}

impl AnalysisState {
    pub fn begin(&mut self, task: AnalysisTask, phase: AnalysisPhase, detail: impl Into<String>) {
        let detail = detail.into();
        self.push_log(&detail);
        self.remember_phase_detail(phase, &detail);
        self.current = Some(ActiveAnalysis {
            task,
            phase,
            frac: phase.hint_frac(),
            detail,
            started: Instant::now(),
        });
        // Progress is shown on the IDA-like strip under sample tabs (no HUD).
    }

    pub fn update_phase(
        &mut self,
        phase: AnalysisPhase,
        frac: Option<f32>,
        detail: impl Into<String>,
    ) {
        let detail = detail.into();
        self.push_log(&detail);
        self.remember_phase_detail(phase, &detail);
        if let Some(cur) = &mut self.current {
            cur.phase = phase;
            cur.frac = frac.unwrap_or_else(|| phase.hint_frac()).clamp(0.0, 1.0);
            cur.detail = detail;
        } else {
            self.begin(AnalysisTask::Open, phase, detail);
        }
    }

    pub fn finish(&mut self) {
        if let Some(cur) = self.current.take() {
            let ms = cur.started.elapsed().as_millis();
            self.push_log(&format!("done - {ms} ms"));
        }
        self.phase_last_detail = std::array::from_fn(|_| None);
    }

    fn remember_phase_detail(&mut self, phase: AnalysisPhase, detail: &str) {
        if let Some(i) = pipeline_index(phase) {
            self.phase_last_detail[i] = Some(detail.to_string());
        }
    }

    pub fn is_busy(&self) -> bool {
        self.current.is_some()
    }

    fn push_log(&mut self, line: &str) {
        if line.is_empty() {
            return;
        }
        self.log.push_back(line.to_owned());
        while self.log.len() > LOG_CAP {
            self.log.pop_front();
        }
    }
}

/// One cell on the idle function status map (under sample tabs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapStatus {
    /// Never opened / no snapshot yet.
    Unknown,
    /// Snapshot job in flight.
    Loading,
    /// CFG/listing/C snapshot ready.
    Ready,
    /// Last snapshot failed (decomp / cfg / …).
    Failed,
    /// No function starts in this column at all (navigator only).
    Empty,
}

/// Drop filesystem paths from worker detail — the tab already shows name/path.
fn display_detail(detail: &str) -> String {
    let d = detail.trim();
    if d.is_empty() {
        return String::new();
    }
    if d.starts_with("autoanalyze") || d.starts_with("0x") || d.starts_with("0X") {
        return d.to_owned();
    }
    let bytes = d.as_bytes();
    let drive = bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/');
    if drive || d.starts_with('/') {
        return String::new();
    }
    // Truncate long paths that slipped through as relative segments.
    if d.contains("\\") || (d.contains('/') && d.contains('.')) {
        return String::new();
    }
    if d.chars().count() > 40 {
        let t: String = d.chars().take(39).collect();
        return format!("{t}…");
    }
    d.to_owned()
}

/// Ширина рабочей полосы навигатора при данной доступной ширине: внешний
/// отступ [`NAV_PAD`] с двух сторон и рамка в 1 px. Одна формула для
/// кэша (`App`) и для отрисовки, иначе они разъедутся на пиксель.
pub(crate) fn nav_inner_width(available: f32) -> u32 {
    (available - 2.0 * NAV_PAD - 2.0).max(0.0) as u32
}

const NAV_PAD: f32 = 4.0;

/// IDA-like strip under sample tabs: analysis progress while busy, else the
/// navigator — address space by section, one pixel column per address range,
/// the current function marked.
pub(crate) fn paint_ida_nav_bar(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    state: &AnalysisState,
    nav: Option<&NavEntry>,
    current_addr: Option<u64>,
    click_addr: &mut Option<u64>,
) {
    let height = 24.0;
    let (rect, _resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), height), Sense::hover());
    {
        let painter = ui.painter();
        painter.rect_filled(rect, 0.0, tokens.chrome.to_color32());
        painter.hline(
            rect.x_range(),
            rect.bottom() - 0.5,
            egui::Stroke::new(1.0, tokens.hair.to_color32()),
        );
    }

    let track = egui::Rect::from_min_max(
        egui::pos2(rect.left() + NAV_PAD, rect.top() + 4.0),
        egui::pos2(rect.right() - NAV_PAD, rect.bottom() - 4.0),
    );

    // Visible outer frame so the strip reads as a finite bar.
    {
        let painter = ui.painter();
        painter.rect_filled(track, 2.0, tokens.ground.to_color32());
        painter.rect_stroke(
            track,
            2.0,
            egui::Stroke::new(1.0, tokens.hair.to_color32()),
            egui::StrokeKind::Outside,
        );
    }
    let inner = track.shrink(1.0);

    if state.current.is_some() {
        // Busy: segmented pipeline (done / current / pending), not a flat fill.
        paint_busy_pipeline(ui, inner, tokens, locale, state);
        return;
    }

    let Some(nav) = nav.filter(|n| !n.map.bands().is_empty()) else {
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            locale.t(Key::AnalysisIdle),
            FontId::proportional(10.0),
            tokens.muted.to_color32(),
        );
        return;
    };

    // Одна колонка = один пиксель `inner`; прогоны одного статуса — одним
    // прямоугольником. Полосы секций разделены «делениями» цвета рамки.
    let col_x = |x: u32| inner.left() + x as f32;
    let painter = ui.painter();
    for band in nav.map.bands() {
        let mut run_start = band.x0;
        let mut run_status =
            nav.statuses.get(band.x0 as usize).copied().unwrap_or(MapStatus::Empty);
        for x in band.x0..=band.x1 {
            let status = if x < band.x1 {
                nav.statuses.get(x as usize).copied().unwrap_or(MapStatus::Empty)
            } else {
                run_status // sentinel: flush below
            };
            if x == band.x1 || status != run_status {
                if run_status != MapStatus::Empty {
                    let r = egui::Rect::from_min_max(
                        egui::pos2(col_x(run_start), inner.top()),
                        egui::pos2(col_x(x), inner.bottom()),
                    );
                    painter.rect_filled(r, 0.0, map_status_color(tokens, run_status, false));
                }
                run_start = x;
                run_status = status;
            }
        }
        if band.x1 < nav.map.width() {
            painter.vline(
                col_x(band.x1) + 0.5,
                inner.y_range(),
                egui::Stroke::new(1.0, tokens.hair.to_color32()),
            );
        }
    }

    let resp = ui.interact(inner, ui.id().with("ida_nav_map"), Sense::click());
    let column_at = |pos: egui::Pos2| -> Option<u32> {
        let x = pos.x - inner.left();
        (x >= 0.0).then_some(x as u32)
    };
    if let Some(pos) = resp.hover_pos()
        && let Some((name, addr)) = column_at(pos).and_then(|x| nav.map.addr_at(x))
    {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        let tip =
            if name.is_empty() { format!("{addr:#x}") } else { format!("{name} · {addr:#x}") };
        resp.clone().on_hover_text(tip);
    }
    if resp.clicked()
        && let Some(pos) = resp.interact_pointer_pos()
        && let Some((_, addr)) = column_at(pos).and_then(|x| nav.map.addr_at(x))
    {
        *click_addr = Some(addr);
    }

    if let Some(x) = current_addr.and_then(|a| nav.map.column_of(a)) {
        let cx = col_x(x) + 0.5;
        let tip = egui::pos2(cx, inner.top() - 1.0);
        ui.painter().add(egui::Shape::convex_polygon(
            vec![tip, egui::pos2(cx - 4.0, tip.y - 5.0), egui::pos2(cx + 4.0, tip.y - 5.0)],
            tokens.warn.to_color32(),
            egui::Stroke::NONE,
        ));
    }
}

fn map_status_color(tokens: &Tokens, status: MapStatus, is_current: bool) -> egui::Color32 {
    let base = match status {
        MapStatus::Unknown => tokens.hair.to_color32(),
        MapStatus::Loading => tokens.accent.to_color32(),
        MapStatus::Ready => tokens.ok.to_color32(),
        MapStatus::Failed => tokens.warn.to_color32(),
        MapStatus::Empty => tokens.ground.to_color32(),
    };
    if is_current { tokens.hero_crest.to_color32() } else { base }
}

fn paint_busy_pipeline(
    ui: &mut Ui,
    track: egui::Rect,
    tokens: &Tokens,
    locale: Locale,
    state: &AnalysisState,
) {
    let Some(cur) = state.current.as_ref() else {
        return;
    };
    // Pulse at ~10 Hz — unrestricted request_repaint() held ~30 FPS for the whole AA run.
    ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
    let painter = ui.painter();

    // Autoanalyze is "N light snapshots", not the open/decompile pipeline.
    // Drawing phase cells here looked stuck at ~Listing forever even when the
    // queue was nearly empty — show a real fraction instead.
    if matches!(cur.task, AnalysisTask::Snapshot { .. }) {
        let fill = track.width() * cur.frac.clamp(0.0, 1.0);
        painter.rect_filled(track, 1.0, tokens.hair.to_color32());
        if fill > 0.0 {
            let filled = egui::Rect::from_min_size(track.min, egui::vec2(fill, track.height()));
            painter.rect_filled(filled, 1.0, tokens.ok.to_color32());
        }
        let secs = cur.started.elapsed().as_secs();
        let shown = display_detail(&cur.detail);
        let detail_bit = if shown.is_empty() { String::new() } else { format!(" · {shown}") };
        let label = if secs < 1 {
            format!("{} · {}{detail_bit}", locale.t(Key::AnalysisBusy), locale.t(cur.phase.key()))
        } else {
            format!(
                "{} · {}{detail_bit} · {secs}s",
                locale.t(Key::AnalysisBusy),
                locale.t(cur.phase.key())
            )
        };
        painter.text(
            egui::pos2(track.left() + 4.0, track.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            FontId::proportional(9.0),
            tokens.ink.to_color32(),
        );
        let resp = ui.interact(track, ui.id().with("aa_frac"), Sense::hover());
        if resp.hovered() {
            let tip = {
                let shown = display_detail(&cur.detail);
                if shown.is_empty() {
                    locale.t(cur.phase.key()).to_string()
                } else {
                    format!("{} · {}", locale.t(cur.phase.key()), shown)
                }
            };
            resp.on_hover_text(tip);
        }
        return;
    }

    let phases = pipeline_phases();
    let cur_idx = phases.iter().position(|&p| p == cur.phase).unwrap_or(0);
    let n = phases.len() as f32;
    let gap = 1.0;
    let cell_w = ((track.width() - gap * (n - 1.0)) / n).max(4.0);
    let elapsed = cur.started.elapsed().as_secs_f32();
    // Soft pulse so a long single phase still feels alive.
    let pulse = 0.55 + 0.45 * (elapsed * 3.5).sin().abs();
    for (i, phase) in phases.iter().enumerate() {
        let x = track.left() + i as f32 * (cell_w + gap);
        let cell = egui::Rect::from_min_size(
            egui::pos2(x, track.top()),
            egui::vec2(cell_w, track.height()),
        );
        if i < cur_idx {
            painter.rect_filled(cell, 1.0, tokens.ok.to_color32());
        } else if i == cur_idx {
            painter.rect_filled(cell, 1.0, tokens.hair.to_color32());
            // Intra-phase fill from worker frac, with a small time creep so it never looks frozen.
            let creep = elapsed * 0.04 % 0.25;
            let fill_t = (cur.frac + creep).clamp(0.08, 0.98);
            let fill = egui::Rect::from_min_size(
                cell.min,
                egui::vec2((cell.width() * fill_t).max(2.0), cell.height()),
            );
            let mut color = tokens.hero_crest.to_color32();
            color = egui::Color32::from_rgba_unmultiplied(
                color.r(),
                color.g(),
                color.b(),
                (220.0 * pulse) as u8,
            );
            painter.rect_filled(fill, 1.0, color);
        } else {
            painter.rect_filled(cell, 1.0, tokens.hair.to_color32());
        }
        let resp = ui.interact(cell, ui.id().with(("ida_busy", i)), Sense::hover());
        if resp.hovered() {
            let phase_name = locale.t(phase.key());
            let tip = if i == cur_idx {
                if cur.detail.is_empty() {
                    phase_name.to_string()
                } else {
                    format!("{phase_name} · {}", display_detail(&cur.detail))
                }
            } else if i < cur_idx {
                match state.phase_last_detail.get(i).and_then(|d| d.as_ref()) {
                    Some(d) if !d.is_empty() => format!("{phase_name} · {d}"),
                    _ => phase_name.to_string(),
                }
            } else {
                format!("{phase_name} · {}", locale.t(Key::AnalysisPhasePending))
            };
            resp.on_hover_text(tip);
        }
    }
    let secs = cur.started.elapsed().as_secs();
    let shown = display_detail(&cur.detail);
    let detail_bit = if shown.is_empty() { String::new() } else { format!(" · {shown}") };
    let label = if secs < 1 {
        format!("{} · {}{detail_bit}", locale.t(Key::AnalysisBusy), locale.t(cur.phase.key()))
    } else {
        format!(
            "{} · {}{detail_bit} · {secs}s",
            locale.t(Key::AnalysisBusy),
            locale.t(cur.phase.key())
        )
    };
    painter.text(
        egui::pos2(track.left() + 4.0, track.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::proportional(9.0),
        tokens.ink.to_color32(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn begin_and_finish_clears() {
        let mut s = AnalysisState::default();
        s.begin(AnalysisTask::Open, AnalysisPhase::Reading, "a.exe");
        assert!(s.is_busy());
        s.update_phase(AnalysisPhase::Functions, Some(0.4), "funcs");
        assert_eq!(s.current.as_ref().unwrap().frac, 0.4);
        s.finish();
        assert!(!s.is_busy());
        assert!(!s.log.is_empty());
    }
}
