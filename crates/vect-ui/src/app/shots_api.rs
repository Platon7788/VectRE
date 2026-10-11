//! Ручки App для сцен снимков экрана (`crate::shots`, фича
//! `test-harness`): то, что пользователь сделал бы мышью, — без окна.

use std::path::PathBuf;

use super::App;

impl App {
    /// «Пользователь» соглашается на анализ предложенного образа (как
    /// харнесс): без этого вкладка ждёт решения и слота нет.
    pub(crate) fn shots_tick(&mut self) {
        if self.sample_offer.is_some() {
            self.dismiss_sample_offer(false);
        }
    }

    /// Хаб: открыть проект `project` и в нём образ `image_id`.
    pub(crate) fn shots_open_project(&mut self, project: PathBuf, image_id: u64) {
        self.harness_prepare();
        self.harness_open_project(project, image_id);
    }

    /// Хаб: открыть ещё один образ уже открытого проекта.
    pub(crate) fn shots_open_sample(&mut self, image_id: u64) {
        self.open_project_sample(image_id);
    }

    /// Вкладка образа есть, её слот открыт и список функций окончательный.
    pub(crate) fn shots_tab_ready(&self, image_id: u64) -> bool {
        self.tab_open(image_id)
            && self.view.is_slot_open(image_id)
            && self.view.functions_final(image_id)
    }

    /// У вкладки есть несохранённое («Сохранить» зелёная).
    pub(crate) fn shots_unsaved(&self, image_id: u64) -> bool {
        self.has_unsaved(image_id)
    }

    /// Записать индекс функций образа (как «Сохранить» на вкладке).
    pub(crate) fn shots_save(&mut self, image_id: u64) {
        let _ = self.persist_function_index(image_id);
    }

    /// Щёлкнуть вкладку образа.
    pub(crate) fn shots_activate(&mut self, image_id: u64) {
        self.activate_sample(image_id);
    }

    /// Точка входа образа (для выбора функции в Функциях).
    pub(crate) fn shots_entry(&self, image_id: u64) -> Option<u64> {
        self.view.images().iter().find(|i| i.image_id == image_id)?.entry
    }

    /// База образа (начало листинга: баннер — сцена `banner`).
    pub(crate) fn shots_base(&self, image_id: u64) -> u64 {
        self.view.images().iter().find(|i| i.image_id == image_id).map_or(0, |i| i.base)
    }

    /// Закрыть все инструментальные окна и окна вкладок — сцена начинает с
    /// чистого главного окна.
    pub(crate) fn shots_close_windows(&mut self) {
        self.settings_open = false;
        self.console_open = false;
        self.graph_open = false;
        self.c_open = false;
        self.hex_open = false;
        self.xrefs_open = false;
        self.imports_open = false;
        self.exports_open = false;
        self.types_open = false;
        self.search_open = false;
        self.rename = None;
        for t in self.tables.values_mut() {
            t.strings.open = false;
            t.diagnostics.open = false;
        }
    }

    /// Открыть «Настройки».
    pub(crate) fn shots_open_settings(&mut self) {
        self.settings_open = true;
    }

    /// Строки окна строк вкладки загружены.
    pub(crate) fn shots_strings_ready(&self, image_id: u64) -> bool {
        matches!(self.view.strings_of(image_id), Some(crate::view::LoadState::Ready(_)))
    }

    /// Воркер ответил группами диагностик вкладки.
    pub(crate) fn shots_diagnostics_ready(&self, image_id: u64) -> bool {
        self.harness_diagnostics(image_id).is_some_and(|p| p.groups.is_some())
    }

    /// Прерванный редактор листинга оставил черновик (окно «Восстановление
    /// листинга»).
    pub(crate) fn shots_recovery_draft(&mut self, image_id: u64, address: u64, text: &str) {
        let events = egui_listing::ListingEvents {
            edit_interrupted: Some(egui_listing::EditInterrupted {
                reason: egui_listing::EditInterruptionReason::Offscreen,
                draft: egui_listing::EditContext {
                    line: 0,
                    address: Some(address),
                    role: egui_listing::EditableRole::Comment,
                    symbol: None,
                    token: None,
                    old: Default::default(),
                    buffer: text.into(),
                    focus_pending: false,
                },
            }),
            ..Default::default()
        };
        self.on_listing_frame(
            image_id,
            crate::listing_pane::PaneOutput { events, ..Default::default() },
        );
    }

    /// Черновики восстановления — убрать все.
    pub(crate) fn shots_clear_recovery(&mut self) {
        self.listing_recovery = super::listing_recovery::ListingRecovery::default();
    }
}
