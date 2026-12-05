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
        self.vftables_open = false;
        self.classes_open = false;
        self.types_open = false;
        self.search_open = false;
        self.rename = None;
        self.comment = None;
        for t in self.tables.values_mut() {
            t.strings.open = false;
            t.strings.copy_limits = egui_vtable::CopyLimits::default();
            // UI-6: выделение прошлой сцены (Ctrl+A) не переходит в следующую.
            t.strings.table.clear_selection();
            t.functions.clear_selection();
            t.synced_rva = None;
            t.diagnostics.open = false;
            t.heaps.open = false;
        }
        // UI-4: окна сцен «Конфликты», «Сессии», «Отладка» и их данные.
        self.debug_open = false;
        self.agent.lane.panel_open = false;
        self.agent.mcp2.touched.clear();
        self.agent.shots_sessions = None;
        self.agent.journal.clear();
        self.console_state.mcp_channel = false;
    }

    /// Открыть «Настройки».
    pub(crate) fn shots_open_settings(&mut self) {
        self.settings_open = true;
    }

    /// Вкладка окна Настроек.
    pub(crate) fn shots_settings_tab(&mut self, tab: crate::settings::SettingsTab) {
        self.settings_tab = tab;
    }

    /// Строки окна строк вкладки загружены.
    pub(crate) fn shots_strings_ready(&self, image_id: u64) -> bool {
        matches!(self.view.strings_of(image_id), Some(crate::view::LoadState::Ready(_)))
    }

    /// STR-2: у окна строк — строки после анализа (и найденные ссылкой) со
    /// счётом ссылок.
    pub(crate) fn shots_strings_with_refs(&self, image_id: u64) -> bool {
        self.view.string_xrefs_of(image_id).is_some()
            && matches!(self.view.strings_of(image_id),
                Some(crate::view::LoadState::Ready(rows)) if rows.iter().any(|r| r.by_ref))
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

    /// UI-3: открыть окна Hex и Граф.
    pub(crate) fn shots_open_hex(&mut self) {
        self.hex_open = true;
    }

    pub(crate) fn shots_open_graph(&mut self) {
        self.graph_open = true;
    }

    /// Открыть окно C текущей функции.
    pub(crate) fn shots_open_c(&mut self) {
        self.c_open = true;
    }

    /// UI-3: переход hex за конец байт образа (как `Ctrl+G` на такой
    /// адрес) — отказ крейта `goto_out_of_range`. `false` — hex ещё без
    /// источника.
    pub(crate) fn shots_hex_goto_past_end(&mut self, image_id: u64) -> bool {
        let Some(pane) = self.tables.get_mut(&image_id).map(|t| &mut t.hex) else {
            return false;
        };
        let Some(len) = pane.source.as_ref().map(egui_hex::HexSource::len) else {
            return false;
        };
        pane.state.goto_offset(len + 0x100);
        true
    }

    /// Адрес функции образа по имени (как её выбрал бы пользователь).
    pub(crate) fn shots_function_named(&self, image_id: u64, name: &str) -> Option<u64> {
        match self.view.functions_of(image_id)? {
            crate::view::LoadState::Ready(rows) => {
                rows.iter().find(|r| r.name == name).map(|r| r.addr)
            }
            _ => None,
        }
    }

    /// Строка hex с адресом курсора — для щелчка по байтам.
    pub(crate) fn shots_hex_row_text(&self, image_id: u64) -> Option<String> {
        let pane = &self.tables.get(&image_id)?.hex;
        let src = pane.source.as_ref()?;
        let addr = egui_hex::HexSource::base(src) + pane.state.cursor_offset();
        Some(format!("{:016X}", addr & !0xF))
    }

    /// Точка у верха входного блока CFG вкладки на экране (последний кадр).
    pub(crate) fn shots_graph_entry_at(&self, image_id: u64) -> Option<egui::Pos2> {
        let t = self.tables.get(&image_id)?;
        let (_, g) = t.cfg_graph_cache.as_ref()?;
        let id = g.entry().or_else(|| g.nodes().next().map(|(id, _)| id))?;
        let r = t.cfg_graph.position(id)?;
        Some(t.cfg_graph.graph_to_screen(egui::pos2(r.center().x, r.top() + 40.0)))
    }

    /// Тосты — убрать (сцена начинает без тостов прошлой).
    pub(crate) fn shots_clear_toasts(&mut self) {
        self.toasts = crate::toast::ToastState::for_shots();
    }

    /// MP-1: id вкладки записи `record` открытого проекта `project`.
    pub(crate) fn shots_project_tab(&self, project: &std::path::Path, record: u64) -> Option<u64> {
        self.view.tab_id_in(project, record)
    }

    /// MP-1: закрыть все открытые проекты, кроме `keep` (вкладки — с ними).
    pub(crate) fn shots_keep_only_project(&mut self, keep: &std::path::Path) {
        let others: Vec<PathBuf> = self
            .view
            .project_paths()
            .into_iter()
            .filter(|p| !crate::project_hub::same_path(p, keep))
            .collect();
        for path in others {
            self.close_project(&path);
        }
    }

    /// MP-2: бросить файл в окно, как из проводника (`handle_dropped_path`).
    pub(crate) fn shots_drop_file(&mut self, path: PathBuf) {
        self.handle_dropped_path(path);
    }

    /// MP-2: «Сохранить» (Ctrl+S) — проект текущей вкладки.
    pub(crate) fn shots_save_now(&mut self) {
        self.save_now();
    }

    /// DUP-1: открыть файл без проекта, как «Файл → Открыть».
    pub(crate) fn shots_open_loose(&mut self, path: PathBuf) {
        self.queue_open(path);
    }

    /// Сколько тостов на экране.
    pub(crate) fn shots_toast_count(&self) -> usize {
        self.toasts.queued()
    }

    /// RGN-1: вкладка образца с путём `path` (папка дампа — её каталог).
    pub(crate) fn shots_tab_of(&self, path: &std::path::Path) -> Option<u64> {
        self.view.images().iter().find(|t| t.path == path).map(|t| t.image_id)
    }

    /// RGN-1: «Не сейчас» в окне «Образ открыт», если оно открыто.
    pub(crate) fn shots_offer_later(&mut self) {
        if self.sample_offer.is_some() {
            self.dismiss_sample_offer(false);
        }
    }

    /// RGN-1: окно «Образ открыт» — об образе `image_id` (проба пришла).
    pub(crate) fn shots_offer_of(&self, image_id: u64) -> bool {
        self.sample_offer.as_ref().is_some_and(|o| o.image_id == image_id)
    }

    /// RGN-1: контекст дампа вкладки `image_id` у App (пришёл с `Msg::Opened`).
    pub(crate) fn shots_has_dump_meta(&self, image_id: u64) -> bool {
        self.dump_meta.contains_key(&image_id)
    }

    /// RGN-1: окно «Отладка» вкладки `image_id` на разделе `section`
    /// (6 — регионы папки дампа) — с её настоящим контекстом дампа.
    pub(crate) fn shots_debug_section(&mut self, image_id: u64, section: usize) {
        self.tables.entry(image_id).or_default().debug.select_for_shots(section);
        self.debug_open = true;
    }

    /// Сколько вкладок образцов.
    pub(crate) fn shots_tab_count(&self) -> usize {
        self.view.images().len()
    }

    /// Закрыть модальные окна (подтверждение, хаб, переименование) —
    /// сцена начинает без модалки прошлой.
    pub(crate) fn shots_close_modals(&mut self) {
        self.confirm.close();
        self.emulation.close_dialog();
        self.project_open = false;
        self.rename = None;
        self.comment = None;
        self.drop_choice = None;
        self.region_asks.clear();
    }

    /// «Пользователь» открыл в хабе свободный образец.
    pub(crate) fn shots_open_free(&mut self, path: PathBuf) {
        self.open_free_sample(path);
    }

    /// RGN-3: открыт вопрос «база и разрядность».
    pub(crate) fn shots_region_asked(&self) -> bool {
        !self.region_asks.is_empty()
    }

    /// RGN-3: «пользователь» набрал базу в вопросе.
    pub(crate) fn shots_region_type_base(&mut self, base: &str) {
        if let Some(ask) = self.region_asks.first_mut() {
            ask.base = base.to_owned();
        }
    }

    /// RGN-3: «Открыть» в вопросе (с набранным ответом).
    pub(crate) fn shots_region_answer(&mut self) {
        let answer = self.region_asks.first().and_then(|a| a.answer().ok());
        self.answer_region(answer);
    }

    /// Открытое модальное окно, если есть (имя для отказа сцены).
    pub(crate) fn shots_open_modal(&self) -> Option<&'static str> {
        if self.confirm.open {
            Some("confirm")
        } else if self.project_open {
            Some("project hub")
        } else if self.rename.is_some() {
            Some("rename")
        } else if self.comment.is_some() {
            Some("comment")
        } else if self.sample_offer.is_some() {
            Some("sample offer")
        } else if self.drop_choice.is_some() {
            Some("drop target")
        } else if !self.region_asks.is_empty() {
            Some("region question")
        } else {
            None
        }
    }

    /// CFG вкладки: масштаб 1 с центром на входном блоке — текст блока
    /// читается (вписанный большой граф мелок).
    pub(crate) fn shots_graph_zoom_entry(&mut self, image_id: u64) -> bool {
        let Some(t) = self.tables.get_mut(&image_id) else {
            return false;
        };
        let Some((_, g)) = t.cfg_graph_cache.as_ref() else {
            return false;
        };
        let Some(id) = g.entry().or_else(|| g.nodes().next().map(|(id, _)| id)) else {
            return false;
        };
        let Some(r) = t.cfg_graph.position(id) else {
            return false;
        };
        let size = t.cfg_graph.canvas().size();
        let top = egui::pos2(r.center().x, r.top() + size.y * 0.4);
        t.cfg_graph.camera_mut().center_on(top, size, Some(1.0), false, 0.0);
        true
    }

    /// SET-1: открыть хаб «Проект» со сплиттером в умолчании (доля в
    /// настройках и в хабе забыта — сцена не зависит от прошлых).
    pub(crate) fn shots_open_hub(&mut self) {
        self.settings.layout.hub_split = 0;
        self.project_modal.forget_split();
        self.project_open = true;
    }

    /// SET-1: доля дерева хаба в настройках (`[layout] hub_split`).
    pub(crate) fn shots_hub_split(&self) -> u16 {
        self.settings.layout.hub_split
    }
}
