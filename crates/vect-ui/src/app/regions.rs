//! MEM-1b: области кода вкладки (дизайн 2026-10-05 §2.7e) — что
//! классификатор правдоподобия исключил из межпроцедурного анализа и почему
//! (окно «Диагностики», полоса листинга), и решение пользователя
//! (`auto | include | exclude`): во вход базы слота и в проект (до SCR-1).

use std::sync::Arc;

use vect_db::{RegionPolicy, RegionVerdict};

use super::App;
use super::warm::WarmState;
use crate::i18n::Key;
use crate::worker::Job;

/// Области образа: ответ воркера и объявлено ли уже исключение тостом.
#[derive(Default)]
pub(crate) struct Regions {
    pub(crate) verdicts: Option<Result<Arc<[RegionVerdict]>, String>>,
    announced: bool,
}

impl App {
    /// Спросить области образа (после фактов образа и смены решения).
    pub(super) fn request_regions(&mut self, image_id: u64) {
        self.send_job(Job::Regions { image_id });
    }

    /// Ответ воркера: запомнить; первое автоматическое исключение — тостом
    /// с доказательством (дальше — окно «Диагностики», полоса листинга).
    pub(super) fn on_regions(
        &mut self,
        image_id: u64,
        regions: Result<Arc<[RegionVerdict]>, String>,
    ) {
        let loc = self.locale();
        let entry = self.regions.entry(image_id).or_default();
        if let Ok(all) = &regions
            && !entry.announced
            && let Some(r) = all.iter().find(|r| r.excluded && r.auto_excluded)
        {
            entry.announced = true;
            let text = loc
                .t(Key::RegionExcludedToast)
                .replace("{region}", &r.name)
                .replace("{evidence}", &r.evidence.to_string());
            tracing::warn!("{}", r.proof());
            self.toasts.push_warn(text);
        }
        self.regions.entry(image_id).or_default().verdicts = Some(regions);
    }

    /// Пользователь решил об области `start`: в слот и в файл знаний
    /// вкладки (проект или хранилище образца).
    pub(crate) fn set_region_policy(&mut self, image_id: u64, start: u64, policy: RegionPolicy) {
        // MP-1: решение — в проект самой вкладки; SCR-2: вкладка без
        // проекта — в её хранилище образца (создаётся этой правкой).
        let project = self.annotation_target(image_id);
        self.send_job(Job::SetRegionPolicy { image_id, start, policy, project });
    }

    /// Решение записано: области, листинг и прогрев — заново (сигнатуры
    /// зависят от решения).
    pub(super) fn on_region_policy_set(&mut self, image_id: u64, result: Result<(), String>) {
        if let Err(err) = result {
            tracing::warn!(image_id, %err, "region policy not written");
            self.toasts.push_warn(format!("{}: {err}", self.locale().t(Key::RegionPolicyFailed)));
            return;
        }
        self.request_regions(image_id);
        self.names_changed(image_id);
        match self.warm.get(&image_id) {
            Some(WarmState::Done) => self.start_warm(image_id),
            Some(WarmState::Running) => {
                self.warm.insert(image_id, WarmState::Again);
            }
            _ => {}
        }
    }
}
