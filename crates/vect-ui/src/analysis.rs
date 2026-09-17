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
    pub current: Option<ActiveAnalysis>,
    pub log: VecDeque<String>,
}

impl Default for AnalysisState {
    fn default() -> Self {
        Self { current: None, log: VecDeque::new() }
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
        // Progress is shown on the IDA-like strip under sample tabs (no HUD).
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



/// IDA-like strip under sample tabs: analysis progress while busy, else a
/// coarse function map with the current RVA marked.
pub(crate) fn paint_ida_nav_bar(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    state: &AnalysisState,
    function_spans: &[(u64, f32)],
    current_rva: Option<u64>,
) {
    let height = 14.0;
    let (rect, _resp) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), height),
        Sense::hover(),
    );
    let painter = ui.painter();
    painter.rect_filled(rect, 0.0, tokens.chrome.to_color32());
    painter.hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        egui::Stroke::new(1.0, tokens.hair.to_color32()),
    );

    if let Some(cur) = &state.current {
        // Busy: solid track + crest fill + phase label.
        let pad = 4.0;
        let track = egui::Rect::from_min_max(
            egui::pos2(rect.left() + pad, rect.center().y - 3.0),
            egui::pos2(rect.right() - pad, rect.center().y + 3.0),
        );
        painter.rect_filled(track, 2.0, tokens.hair.to_color32());
        let fw = (track.width() * cur.frac).max(3.0);
        painter.rect_filled(
            egui::Rect::from_min_size(track.min, egui::vec2(fw, track.height())),
            2.0,
            tokens.hero_crest.to_color32(),
        );
        let label = format!(
            "{} · {}",
            locale.t(Key::AnalysisBusy),
            locale.t(cur.phase.key())
        );
        painter.text(
            egui::pos2(track.left() + 6.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            FontId::proportional(10.0),
            tokens.ink.to_color32(),
        );
        return;
    }

    if function_spans.is_empty() {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            locale.t(Key::AnalysisIdle),
            FontId::proportional(10.0),
            tokens.muted.to_color32(),
        );
        return;
    }

    let total: f32 = function_spans.iter().map(|(_, w)| *w).sum::<f32>().max(1.0);
    let mut x = rect.left();
    for &(rva, w) in function_spans {
        let ww = (rect.width() * (w / total)).max(1.0);
        let seg = egui::Rect::from_min_size(egui::pos2(x, rect.top() + 2.0), egui::vec2(ww, height - 4.0));
        let color = if Some(rva) == current_rva {
            tokens.hero_crest.to_color32()
        } else {
            tokens.accent.alpha(140).to_color32()
        };
        painter.rect_filled(seg, 0.0, color);
        x += ww;
    }
    if let Some(rva) = current_rva {
        // caret at current function start
        let mut x = rect.left();
        for &(frva, w) in function_spans {
            let ww = (rect.width() * (w / total)).max(1.0);
            if frva == rva {
                let cx = x + ww * 0.5;
                painter.line_segment(
                    [egui::pos2(cx, rect.top()), egui::pos2(cx, rect.bottom())],
                    egui::Stroke::new(1.5, tokens.warn.to_color32()),
                );
                break;
            }
            x += ww;
        }
    }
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
