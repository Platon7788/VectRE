//! Analysis activity: phases from the worker + IDA-like progress UX.
//!
//! Status bar shows a compact strip while work runs. A floating HUD
//! (tool window) lists the current phase and recent steps — toggle by
//! clicking the strip or with F9.

use std::collections::VecDeque;
use std::time::Instant;

use egui::{FontId, Frame, Margin, RichText, Sense, Ui};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};

pub(crate) const HUD_SIZE: [f32; 2] = [360.0, 220.0];
pub(crate) const HUD_POS: [f32; 2] = [40.0, 80.0];
pub(crate) const HUD_MIN: [f32; 2] = [280.0, 160.0];
pub(crate) const HUD_MAX: [f32; 2] = [520.0, 400.0];

const LOG_CAP: usize = 24;

/// What the worker is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub hud_open: bool,
    pub current: Option<ActiveAnalysis>,
    pub log: VecDeque<String>,
}

impl Default for AnalysisState {
    fn default() -> Self {
        Self { hud_open: false, current: None, log: VecDeque::new() }
    }
}

impl AnalysisState {
    pub fn begin(&mut self, task: AnalysisTask, phase: AnalysisPhase, detail: impl Into<String>) {
        let detail = detail.into();
        self.push_log(&detail);
        self.current = Some(ActiveAnalysis {
            task,
            phase,
            frac: phase.hint_frac(),
            detail,
            started: Instant::now(),
        });
        // Auto-show HUD for open/functions; Snapshot/Search stay quiet unless F9.
        if matches!(task, AnalysisTask::Open | AnalysisTask::Functions { .. }) {
            self.hud_open = true;
        }
    }

    pub fn update_phase(&mut self, phase: AnalysisPhase, frac: Option<f32>, detail: impl Into<String>) {
        let detail = detail.into();
        self.push_log(&detail);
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

/// Compact strip for the status bar: bar + phase label. Click toggles HUD.
/// Returns `true` when the strip was clicked.
pub(crate) fn paint_status_strip(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    state: &AnalysisState,
    bar_rect: egui::Rect,
) -> bool {
    let Some(cur) = &state.current else {
        return false;
    };
    let painter = ui.painter();
    let track = egui::Rect::from_min_size(
        egui::pos2(bar_rect.left(), bar_rect.center().y - 3.0),
        egui::vec2(bar_rect.width().min(140.0), 6.0),
    );
    painter.rect_filled(track, 3.0, tokens.hair.to_color32());
    let fill_w = (track.width() * cur.frac).max(4.0);
    let fill = egui::Rect::from_min_size(track.min, egui::vec2(fill_w, track.height()));
    painter.rect_filled(fill, 3.0, tokens.hero_crest.to_color32());

    let phase = locale.t(cur.phase.key());
    let label = if cur.detail.is_empty() {
        format!("{} · {}", locale.t(Key::AnalysisBusy), phase)
    } else {
        let detail = if cur.detail.len() > 28 {
            format!("{}…", &cur.detail.chars().take(27).collect::<String>())
        } else {
            cur.detail.clone()
        };
        format!("{} · {} · {}", locale.t(Key::AnalysisBusy), phase, detail)
    };
    let text_pos = egui::pos2(track.right() + 8.0, bar_rect.center().y);
    painter.text(
        text_pos,
        egui::Align2::LEFT_CENTER,
        label,
        FontId::proportional(11.0),
        tokens.ink_dim.to_color32(),
    );

    let hit = egui::Rect::from_min_max(
        egui::pos2(track.left(), bar_rect.top()),
        egui::pos2(bar_rect.right().min(track.right() + 200.0), bar_rect.bottom()),
    );
    let resp = ui
        .interact(hit, ui.id().with("vect_analysis_strip"), Sense::click())
        .on_hover_text(locale.t(Key::AnalysisHudHint));
    resp.clicked()
}

/// Body of the floating Analysis HUD (title painted by caller).
pub(crate) fn show_hud(ui: &mut Ui, tokens: &Tokens, locale: Locale, state: &AnalysisState) {
    Frame::NONE.inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
        if let Some(cur) = &state.current {
            ui.label(
                RichText::new(locale.t(Key::AnalysisBusy))
                    .size(12.0)
                    .color(tokens.ink_dim.to_color32())
                    .strong(),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(locale.t(cur.phase.key()))
                    .size(14.0)
                    .color(tokens.ink.to_color32()),
            );
            if !cur.detail.is_empty() {
                ui.label(
                    RichText::new(&cur.detail)
                        .size(11.0)
                        .color(tokens.muted.to_color32()),
                );
            }
            ui.add_space(8.0);
            let (rect, _) = ui.allocate_exact_size(
                egui::vec2(ui.available_width(), 8.0),
                Sense::hover(),
            );
            ui.painter().rect_filled(rect, 4.0, tokens.hair.to_color32());
            let fw = (rect.width() * cur.frac).max(4.0);
            ui.painter().rect_filled(
                egui::Rect::from_min_size(rect.min, egui::vec2(fw, rect.height())),
                4.0,
                tokens.hero_crest.to_color32(),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("{:.0}% - {} ms", cur.frac * 100.0, cur.started.elapsed().as_millis()))
                    .size(11.0)
                    .color(tokens.muted.to_color32()),
            );
        } else {
            ui.label(
                RichText::new(locale.t(Key::AnalysisIdle))
                    .size(13.0)
                    .color(tokens.muted.to_color32()),
            );
        }
        ui.add_space(10.0);
        ui.label(
            RichText::new(locale.t(Key::AnalysisLog))
                .size(11.0)
                .color(tokens.muted.to_color32())
                .strong(),
        );
        ui.add_space(4.0);
        egui::ScrollArea::vertical().max_height(90.0).show(ui, |ui| {
            for line in state.log.iter().rev() {
                ui.label(RichText::new(line).size(11.0).monospace().color(tokens.ink_dim.to_color32()));
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn begin_opens_hud_and_finish_clears() {
        let mut s = AnalysisState::default();
        s.begin(AnalysisTask::Open, AnalysisPhase::Reading, "a.exe");
        assert!(s.is_busy());
        assert!(s.hud_open);
        s.update_phase(AnalysisPhase::Functions, Some(0.4), "funcs");
        assert_eq!(s.current.as_ref().unwrap().frac, 0.4);
        s.finish();
        assert!(!s.is_busy());
        assert!(!s.log.is_empty());
    }
}
