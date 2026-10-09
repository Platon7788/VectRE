//! MEM-1a: прогрев сигнатур образа после автоанализа — задания пула
//! `Job::WarmSignatures` порциями снизу вверх по графу вызовов, полоса
//! «сигнатуры i / N», перерисовка заголовков листинга прогретых функций
//! (до прогрева листинг показывает локальную сигнатуру с пометкой `local`).

use std::collections::BTreeSet;

use super::App;
use crate::analysis::{AnalysisPhase, AnalysisTask};
use crate::listing_doc::ListingDoc;
use crate::worker::Job;

/// Прогрев образа: задание в полёте или кончился.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WarmState {
    Running,
    Done,
    /// MEM-1b: идёт, и по окончании — заново с начала (решение об области
    /// сменилось посреди прогрева: прогретое до него устарело).
    Again,
}

impl App {
    /// Начать прогрев образа (после автоанализа). Уже идёт — ничего;
    /// кончился — заново: сигнатуры в мемо, повтор — проход по готовому.
    pub(super) fn start_warm(&mut self, image_id: u64) {
        if matches!(self.warm.get(&image_id), Some(WarmState::Running | WarmState::Again)) {
            return;
        }
        self.warm.insert(image_id, WarmState::Running);
        self.image_state_mut(image_id).begin(
            AnalysisTask::Signatures { image_id },
            AnalysisPhase::Signatures,
            warm_detail(0, 0),
        );
        self.send_job(Job::WarmSignatures { image_id, from: 0 });
    }

    /// Порция прогрева вернулась: чанки листинга с заголовками прогретых
    /// функций перезапрошены (старые видны, пока не придут новые), полоса
    /// сдвинута, следующая порция послана.
    pub(super) fn on_signatures_warmed(
        &mut self,
        image_id: u64,
        warmed: &[u64],
        next: Option<u32>,
        done: usize,
        total: usize,
    ) {
        if !matches!(self.warm.get(&image_id), Some(WarmState::Running | WarmState::Again)) {
            return;
        }
        // MCP-2: прогрев сигнатур вкладки — агенту (`analysis_status`).
        self.agent.mcp2.warm.insert(image_id, (done, total));
        if let Some(doc) = self.docs.get(&image_id) {
            let keys: BTreeSet<u64> = warmed
                .iter()
                .map(|&f| ListingDoc::chunk_key(f))
                .filter(|&k| doc.has_chunk(k))
                .collect();
            if !keys.is_empty() {
                let keys: Vec<u64> = keys.into_iter().collect();
                self.request_chunks(image_id, &keys);
            }
        }
        let on_strip = matches!(
            self.image_analysis.get(&image_id).and_then(|s| s.current.as_ref()).map(|c| c.task),
            Some(AnalysisTask::Signatures { .. })
        );
        match next {
            Some(from) => {
                if on_strip {
                    let frac = if total == 0 { 1.0 } else { done as f32 / total as f32 };
                    self.image_state_mut(image_id).update_phase(
                        AnalysisPhase::Signatures,
                        Some(frac),
                        warm_detail(done, total),
                    );
                }
                // MEM-2: под давлением памяти прогрев ждёт (`app::memory`).
                if !self.hold_warm(image_id, from) {
                    self.send_job(Job::WarmSignatures { image_id, from });
                }
            }
            None => {
                let again = self.warm.insert(image_id, WarmState::Done) == Some(WarmState::Again);
                if on_strip {
                    self.image_state_mut(image_id).finish();
                }
                if again {
                    self.start_warm(image_id);
                }
            }
        }
    }
}

/// Текст полосы прогрева: «signatures done / total».
fn warm_detail(done: usize, total: usize) -> String {
    format!("signatures {done} / {total}")
}

/// Харнесс (MEM-1a, приёмка L2Reborn): запустить автоанализ, спросить, идёт
/// ли он (снимки или прогрев), и запросить чанк листинга с адресом.
#[cfg(any(test, feature = "test-harness"))]
impl App {
    pub(crate) fn harness_start_autoanalysis(&mut self, image_id: u64) {
        self.start_autoanalyze_now(image_id);
    }

    /// `(снимки идут, прогрев идёт, (снимков сделано, всего))`.
    pub(crate) fn harness_analysis_busy(&self, image_id: u64) -> (bool, bool, (usize, usize)) {
        (
            self.aa_active(image_id),
            matches!(self.warm.get(&image_id), Some(WarmState::Running | WarmState::Again)),
            self.autoanalyze.get(&image_id).map_or((0, 0), |s| (s.done, s.total)),
        )
    }

    /// MEM-1b: чанк с `addr` в документе и он полный (не первый показ до
    /// фактов образа, `worker::facts`); нет — запросить.
    pub(crate) fn harness_full_listing_chunk(&mut self, image_id: u64, addr: u64) -> bool {
        let key = ListingDoc::chunk_key(addr);
        let first_show = self.docs.get(&image_id).and_then(|d| d.chunk_lines(key)).map(|lines| {
            lines.iter().any(|l| {
                l.comment.as_ref().is_some_and(|c| c.text.contains(crate::worker::FIRST_SHOW_NOTE))
            })
        });
        match first_show {
            Some(first) => !first,
            None => self.harness_listing_chunk(image_id, addr),
        }
    }

    /// Запросить чанк листинга с `addr`; `true` — он уже в документе.
    pub(crate) fn harness_listing_chunk(&mut self, image_id: u64, addr: u64) -> bool {
        self.ensure_doc(image_id);
        let key = ListingDoc::chunk_key(addr);
        if self.docs.get(&image_id).is_some_and(|d| d.has_chunk(key)) {
            return true;
        }
        self.request_chunks(image_id, &[key]);
        false
    }
}
