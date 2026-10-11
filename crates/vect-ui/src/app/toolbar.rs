//! Полосы инструментов вкладки и навигатора, горячие клавиши, пауза, «несохранённое».

use egui::Ui;
use egui_material_icons::icons::ICON_SEARCH;

use super::App;
use super::autoanalyze::strip_analysis_of;
use crate::confirm::ConfirmKind;
use crate::i18n::Key;
use crate::navmap::{NavKey, NavSection};
use crate::view::{LoadState, is_scratch};

impl App {
    pub(super) fn consume_tool_hotkeys(&mut self, ui: &Ui) {
        if ui.ctx().text_edit_focused() {
            return;
        }
        // F3 под указателем над окном профайлера — поиск зоны egui-prof, не
        // окно графа (EXT-1).
        let over_profiler = crate::profiling::pointer_over_window(ui.ctx());
        let (f2, f3, f4, f5, f6, ctrl_f, ctrl_s, ctrl_r) = ui.ctx().input(|i| {
            (
                i.key_pressed(egui::Key::F2),
                i.key_pressed(egui::Key::F3) && !over_profiler,
                i.key_pressed(egui::Key::F4),
                i.key_pressed(egui::Key::F5),
                i.key_pressed(egui::Key::F6),
                i.key_pressed(egui::Key::F) && i.modifiers.command,
                i.key_pressed(egui::Key::S) && i.modifiers.command,
                i.key_pressed(egui::Key::R) && i.modifiers.command,
            )
        });
        if self.view.current_tab().is_some() {
            if f2 {
                self.begin_rename();
            }
            if f3 {
                self.graph_open = !self.graph_open;
            }
            if f4 {
                self.hex_open = !self.hex_open;
            }
            if f5 {
                self.xrefs_open = !self.xrefs_open;
            }
            if f6 {
                self.c_open = !self.c_open;
            }
            if ctrl_s {
                self.save_now();
            }
        }
        if ctrl_f {
            self.search_open = true;
        }
        if ctrl_r {
            self.reload_project_overlay();
        }
        // UI-5: Ctrl+Shift+H — «Кучи» (только дамп), Ctrl+Shift+W — «где
        // этот адрес» для курсора листинга.
        let ctrl_shift = egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT);
        let heaps = egui::KeyboardShortcut::new(ctrl_shift, egui::Key::H);
        let where_ = egui::KeyboardShortcut::new(ctrl_shift, egui::Key::W);
        if self.view.current_tab().is_some_and(|id| self.is_dump_tab(id))
            && ui.ctx().input_mut(|i| i.consume_shortcut(&heaps))
        {
            self.open_heaps_window();
        }
        if self.view.current_tab().is_some() && ui.ctx().input_mut(|i| i.consume_shortcut(&where_))
        {
            self.where_listing_cursor(ui.ctx());
        }
        self.consume_window_hotkeys(ui);
    }

    /// «Пауза» на панели инструментов: идущий автоанализ — только после
    /// подтверждения (`ConfirmKind::PauseAutoanalyze`); стоящий на паузе —
    /// продолжается сразу, как и раньше.
    pub(crate) fn on_pause_chip(&mut self, image_id: u64) {
        let paused = self.autoanalyze.get(&image_id).is_some_and(|s| s.paused);
        if paused {
            self.set_autoanalyze_paused(image_id, false);
        } else if self.aa_active(image_id) {
            self.confirm.open(ConfirmKind::PauseAutoanalyze { image_id });
        }
    }

    /// «Да» в подтверждении паузы. Пока диалог был открыт, автоанализ мог
    /// кончиться — тогда ставить нечего.
    pub(crate) fn confirm_pause(&mut self, image_id: u64) {
        if self.aa_running(image_id) {
            self.set_autoanalyze_paused(image_id, true);
        }
    }

    /// Автоанализ образа идёт: есть работа и он не на паузе. Это то, что
    /// «Пауза» останавливает, — и то, когда она горит жёлтым.
    pub(crate) fn aa_running(&self, image_id: u64) -> bool {
        self.aa_active(image_id) && !self.autoanalyze.get(&image_id).is_some_and(|s| s.paused)
    }

    /// STR-UI: есть ли у образа то, что запишет «Сохранить» (Ctrl+S), — от
    /// этого кнопка зелёная.
    ///
    /// Записи проекта в VectRE почти все немедленные: переименование,
    /// комментарий, «Сделать функцией» уходят писателю сразу. Пока писатель
    /// не ответил, они «неподтверждённые» (`unacked_*`), но не
    /// «несохранённые»: «Сохранить» их не пишет и не ускоряет, а ошибка их
    /// записи приходит тостом. Копится и пишется по «Сохранить» (а также
    /// автосохранением, при закрытии вкладки и на выходе) одно — индекс
    /// функций образа (`Job::PersistFunctionIndex`): он «грязный»
    /// (`dirty_tabs`) с прихода нового списка функций в открытом проекте до
    /// ответа писателя `Ok`, и снова — после ошибки записи.
    ///
    /// Итого `true` ⇔ открыт проект, образ не scratch, его индекс в
    /// `dirty_tabs` и сохранить его можно: пользовательские функции образа
    /// прочитаны (`index_incomplete` — индекс без них не пишется, о чём уже
    /// сказал тост `SeedsUnreadable`). Вкладка без проекта (scratch) —
    /// всегда `false`: сохранять некуда, кнопка там выключена.
    pub(crate) fn has_unsaved(&self, image_id: u64) -> bool {
        self.view.project_path().is_some()
            && !is_scratch(image_id)
            && self.dirty_tabs.contains(&image_id)
            && !self.index_incomplete.contains(&image_id)
    }

    /// Полоска инструментов по макету: под навигатором, на всю ширину,
    /// текстовые чипы. Сначала стрелки навигации, в конце — пауза автоанализа.
    pub(super) fn paint_tools_strip(&mut self, ui: &mut Ui) {
        // Enable whenever a sample tab is open — not only when a .vectre project
        // path exists (scratch / single-file sessions still need Graph/Hex/Xrefs).
        let enabled = self.view.current_tab().is_some();
        let loc = self.locale();
        crate::shell::chrome_row(ui, |ui| {
            // Ряд ровно в высоту чипа: над и под ним — поля `chrome_row` (по
            // 4 px), все чипы и иконки одной высоты стоят по его центру.
            let row = egui::vec2(ui.available_width(), crate::shell::CHIP_H);
            let layout = egui::Layout::left_to_right(egui::Align::Center);
            ui.allocate_ui_with_layout(row, layout, |ui| {
                ui.set_height(crate::shell::CHIP_H);
                ui.spacing_mut().item_spacing.x = 6.0;
                if crate::shell::tool_chip_icon(
                    ui,
                    egui_material_icons::icons::ICON_ARROW_BACK,
                    false,
                    enabled && self.view.can_nav_back(),
                    &format!("{} (Alt+←)", loc.t(Key::NavBack)),
                ) && self.view.nav_back()
                {
                    self.focus_current_function();
                }
                if crate::shell::tool_chip_icon(
                    ui,
                    egui_material_icons::icons::ICON_ARROW_FORWARD,
                    false,
                    enabled && self.view.can_nav_forward(),
                    &format!("{} (Alt+→)", loc.t(Key::NavForward)),
                ) && self.view.nav_forward()
                {
                    self.focus_current_function();
                }
                ui.add_space(6.0);

                if crate::shell::tool_chip(
                    ui,
                    loc.t(Key::PaneGraph),
                    self.graph_open,
                    enabled,
                    "F3",
                ) {
                    self.graph_open = !self.graph_open;
                }
                if crate::shell::tool_chip(ui, loc.t(Key::PaneC), self.c_open, enabled, "F6") {
                    self.c_open = !self.c_open;
                }
                if crate::shell::tool_chip(ui, loc.t(Key::PaneHex), self.hex_open, enabled, "F4") {
                    self.hex_open = !self.hex_open;
                }
                if crate::shell::tool_chip(
                    ui,
                    loc.t(Key::AnalysisPhaseXrefs),
                    self.xrefs_open,
                    enabled,
                    "F5",
                ) {
                    self.xrefs_open = !self.xrefs_open;
                }
                // STR-UI: окно строк текущего образца (своё у каждой вкладки).
                let strings_open =
                    self.view.current_tab().is_some_and(|id| self.strings_window_open(id));
                if crate::shell::tool_chip(
                    ui,
                    loc.t(Key::PaneStrings),
                    strings_open,
                    enabled,
                    loc.t(Key::StringsToolTip),
                ) {
                    self.open_strings_window();
                }
                // UI-5 (UI-TB): «Кучи» — только у вкладки минидампа; у PE
                // кнопки нет (не серая).
                if let Some(id) = self.view.current_tab().filter(|&id| self.is_dump_tab(id)) {
                    let heaps_open = self.heaps_window_open(id);
                    if crate::shell::tool_chip(
                        ui,
                        loc.t(Key::PaneHeaps),
                        heaps_open,
                        enabled,
                        loc.t(Key::HeapsToolTip),
                    ) {
                        self.open_heaps_window();
                    }
                }
                if crate::shell::tool_chip(ui, loc.t(Key::PaneTypes), self.types_open, enabled, "")
                {
                    self.types_open = !self.types_open;
                }
                // UI-2 (UI-TB): Импорты, Экспорты, Диагностики, Отладка (только
                // минидамп), Поиск и Консоль — в меню «Окна ▾» с клавишами.
                self.windows_menu_chip(ui, enabled);

                // Пауза/продолжить автоанализ текущей вкладки — справа,
                // только пока он идёт; у других вкладок — своя пауза.
                // STR-UI: идущий — кнопка жёлтая, пауза — по подтверждению;
                // на паузе — «включена» (акцент), продолжить — сразу.
                // Рядом с ней — явная кнопка "Сохранить" (и Ctrl+S), чтобы
                // журнал переименований/комментариев принудительно ушёл в
                // `.vectre` даже если автосохранение выключено или мы ещё
                // не дошли до конца autoanalyze.
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let current = self.view.current_tab();
                    let aa_active = current.is_some_and(|id| self.aa_active(id));
                    let paused =
                        current.and_then(|id| self.autoanalyze.get(&id)).is_some_and(|s| s.paused);
                    let (icon, tip) = if paused {
                        (egui_material_icons::icons::ICON_PLAY_ARROW, loc.t(Key::AutoanalyzeResume))
                    } else {
                        (egui_material_icons::icons::ICON_PAUSE, loc.t(Key::AutoanalyzePause))
                    };
                    let tone = if paused {
                        crate::shell::ChipTone::On
                    } else if aa_active {
                        crate::shell::ChipTone::Warning
                    } else {
                        crate::shell::ChipTone::Plain
                    };
                    if crate::shell::tool_chip_icon_tone(ui, icon, tone, enabled && aa_active, tip)
                        .clicked()
                        && let Some(id) = current
                    {
                        self.on_pause_chip(id);
                    }
                    // UIFIX-1: автоанализ, который ещё не запускался, —
                    // рядом с «Паузой» (та работает, пока он идёт).
                    self.paint_aa_start_chip(ui, loc);
                    // Explicit Save — active whenever a project is open;
                    // green while the current tab has something it writes.
                    let save_active =
                        enabled && self.view.project_path().is_some() && current.is_some();
                    let dirty = current.is_some_and(|id| self.has_unsaved(id));
                    let save_tip = if self.view.project_path().is_none() {
                        loc.t(Key::SaveNoProject)
                    } else if dirty {
                        loc.t(Key::SaveHasUnsaved)
                    } else {
                        loc.t(Key::SaveNow)
                    };
                    let save_tone = if dirty {
                        crate::shell::ChipTone::Success
                    } else {
                        crate::shell::ChipTone::Plain
                    };
                    if crate::shell::tool_chip_icon_tone(
                        ui,
                        egui_material_icons::icons::ICON_SAVE,
                        save_tone,
                        save_active,
                        save_tip,
                    )
                    .clicked()
                    {
                        self.save_now();
                    }
                    // Explicit Reload — picks up changes another writer
                    // (an MCP tool in a separate process) made to the
                    // project's names and comments while this UI was open.
                    let reload_active = enabled && self.view.project_path().is_some();
                    let reload_tip = if self.view.project_path().is_some() {
                        loc.t(Key::ReloadFromDisk)
                    } else {
                        loc.t(Key::ReloadNoProject)
                    };
                    if crate::shell::tool_chip_icon(
                        ui,
                        egui_material_icons::icons::ICON_REFRESH,
                        false,
                        reload_active,
                        reload_tip,
                    ) {
                        self.reload_project_overlay();
                    }
                    // Поиск — то же, что Ctrl+F: открыть окно поиска.
                    if crate::shell::tool_chip_icon(
                        ui,
                        ICON_SEARCH,
                        self.search_open,
                        true,
                        loc.t(Key::SearchButtonTip),
                    ) {
                        self.search_open = true;
                    }
                });
            });
        });
    }

    pub(super) fn paint_ida_strip(&mut self, ui: &mut Ui) {
        let tokens = crate::theme::tokens();
        let locale = self.locale();
        let mut click_addr: Option<u64> = None;
        let width = crate::analysis::nav_inner_width(ui.available_width());
        // Отметка навигатора — верхняя видимая строка листинга; пока листинга
        // нет — начало текущей функции.
        let current = self
            .view
            .current_tab()
            .and_then(|id| self.listing_top_addr(id))
            .or_else(|| self.view.current_row().map(|r| r.addr));
        let nav = match (self.view.current_tab(), self.view.current_functions()) {
            (Some(image_id), Some(LoadState::Ready(rows))) if !rows.is_empty() => {
                // Секции — из пробы образа; без неё одна полоса по диапазону
                // функций (строки отсортированы по адресу). RV-H H4 (13):
                // копируются только при пересборке — ключ несёт их отпечаток.
                let probed = self.sample_sections.get(&image_id).filter(|l| !l.is_empty());
                let (lo, hi) = (
                    rows.first().map_or(0, |r| r.addr),
                    rows.last().map_or(0, |r| r.addr.saturating_add(16)),
                );
                let fingerprint = match probed {
                    Some(list) => crate::navmap::sections_fingerprint(
                        list.len(),
                        list[0].start,
                        list[list.len() - 1].end,
                    ),
                    None => crate::navmap::sections_fingerprint(0, lo, hi),
                };
                let sections = || -> Vec<NavSection> {
                    match probed {
                        Some(list) => list
                            .iter()
                            .map(|s| NavSection {
                                name: s.name.clone(),
                                start: s.start,
                                end: s.end,
                            })
                            .collect(),
                        None => vec![NavSection { name: String::new(), start: lo, end: hi }],
                    }
                };
                // UI-V-7: версия карты **этого** образа (автоанализ фоновой
                // вкладки навигатор не трогает), пересборка — не чаще 4 Гц.
                let key = NavKey {
                    image_id,
                    width,
                    version: self.view.image_map_version(image_id),
                    sections: fingerprint,
                };
                let view = &self.view;
                let (entry, retry) = self.nav_cache.get_or_build_throttled(
                    key,
                    &sections,
                    crate::navmap::NAV_REBUILD_MIN,
                    &mut |map| {
                        // Base pass: worst function status per column. Читаем
                        // nav_status_of (D2-B4, LRU 2026-09-23), а не сам
                        // snapshot — тот может быть эвиктнут; nav_status
                        // переживает LRU и хранит `suspicious_kinds`
                        // (маска Stage G: OpaquePredicate / Flattening /
                        // VmDispatcher / IndirectUnresolved / Overlapping /
                        // SelfModifying — навигатор красит Suspicious при
                        // любом ненулевом бите).
                        let statuses = map.column_statuses(rows.iter().map(|r| {
                            let status = match view.nav_status_of(image_id, r.rva) {
                                None => crate::analysis::MapStatus::Unknown,
                                Some(bits) => match bits.kind {
                                    crate::view::NavStatusKind::Loading => {
                                        crate::analysis::MapStatus::Loading
                                    }
                                    crate::view::NavStatusKind::Failed => {
                                        crate::analysis::MapStatus::Failed
                                    }
                                    crate::view::NavStatusKind::Ready => {
                                        if bits.suspicious_kinds != 0 {
                                            crate::analysis::MapStatus::Suspicious
                                        } else {
                                            crate::analysis::MapStatus::Ready
                                        }
                                    }
                                },
                            };
                            (r.addr, status)
                        }));
                        // Параллельный пас: OR масок suspicious_kinds по каждой
                        // колонке. Только Ready-nav_status → накапливаем;
                        // статусы других родов маску не читают (Failed / Loading
                        // говорят сами за себя).
                        let mut suspicious_kinds: Vec<u8> = vec![0; statuses.len()];
                        for r in rows {
                            if let Some(bits) = view.nav_status_of(image_id, r.rva)
                                && matches!(bits.kind, crate::view::NavStatusKind::Ready)
                                && bits.suspicious_kinds != 0
                                && let Some(col) = map.column_of(r.addr)
                                && let Some(slot) = suspicious_kinds.get_mut(col as usize)
                            {
                                *slot |= bits.suspicious_kinds;
                            }
                        }
                        // Packer / protector overlay больше не встраивается в
                        // `statuses`: navigator paint красит magenta band как
                        // независимый background-слой, чтобы Loading во время
                        // autoanalyze не перекрывал сигнал packed-секции (см.
                        // отчёт Grok 2026-09-22, `nav-r-clmods-auto.png`).
                        (statuses, suspicious_kinds)
                    },
                );
                if let Some(after) = retry {
                    ui.ctx().request_repaint_after(after);
                }
                Some(entry)
            }
            _ => None,
        };
        // Полоса — про текущую вкладку; `nav` держит `nav_cache`, поэтому
        // состояние берём по полям, не через `&self`.
        let strip =
            strip_analysis_of(&self.analysis, &self.image_analysis, self.view.current_tab());
        crate::analysis::paint_ida_nav_bar(
            ui,
            tokens,
            locale,
            strip,
            nav,
            current,
            &mut click_addr,
        );
        if let Some(addr) = click_addr {
            if let Some(rva) = self.view.function_row_for_addr(addr).map(|r| r.rva) {
                let _ = self.view.select_function(rva);
            }
            self.listing_goto(addr);
        }
    }
}
