//! Кадр и раскладка оболочки: сплэш, главный экран, колонки, рабочая область, строка состояния.

use std::path::PathBuf;
use std::time::Instant;

use egui::{Frame, Margin, RichText, Ui};

use super::drop::{sample_dialog, vectre_dialog};
use super::main_menu::MenuAction;
use super::{App, DLG_OPEN, LEFT_GAP, LEFT_PAD, Phase, SETTINGS_SAVE_DEBOUNCE, SPLASH_HOLD};
use crate::chrome;
use crate::confirm::{self, ConfirmChoice, ConfirmKind};
use crate::i18n::Key;
use crate::listing_source::{DocSource, XrefCache};
use crate::mcp_host::HostStatus;
use crate::nav::{NavAction, NavItem};
use crate::status_bar::{self, StatusBar};
use crate::theme::{ground, hero_crest, ink, ink_dim, muted};
use crate::view::{FunctionRow, LoadState};

impl App {
    /// One egui frame on the root `Ui`. Window commands of the frame (the
    /// titlebar and resize zones of `egui_host::chrome`, a confirmed exit)
    /// go to `frame`: the host's in the window, `Frame::detached` in tests
    /// and offline shots.
    pub fn ui(&mut self, ui: &mut Ui, frame: &mut egui_host::Frame) {
        {
            let _prof = prof_core::profile_scope!("app::poll_worker", category = "ui");
            self.poll_worker();
        }
        self.window_layout_begin(ui.ctx());
        // MG-3: команды и контекст GUI-хоста MCP — сразу после ответов пула
        // (слот, открытый этим кадром, уже виден агенту).
        self.agent_tick();
        // MEM-2: ступени сторожа памяти — снимки, прогрев, фон.
        self.memory_tick();
        // LOG-1: строка отчёта о времени — на языке интерфейса.
        crate::perf_log::set_locale(self.locale());
        self.console_state
            .autosave_tick(self.settings.application.autosave_logs, Some(&self.agent.journal));
        self.poll_dialogs();
        self.flush_settings(false);
        if self.settings_dirty_at.is_some() {
            ui.ctx().request_repaint_after(SETTINGS_SAVE_DEBOUNCE);
        }
        {
            let _prof = prof_core::profile_scope!("app::request_missing", category = "ui");
            self.request_missing();
        }
        self.paint_backdrop(ui);
        match self.phase {
            Phase::Splash => self.splash(ui),
            Phase::Main => self.main(ui, frame),
        }
        self.show_listing_recovery(ui.ctx());
        self.window_layout_end(ui.ctx());
        self.request_open_xrefs();
        // MG-4 (спек MG §6.3): правки пользователя этого кадра (имя,
        // комментарий, «Сделать функцией») — агенту сразу, а не со следующим
        // кадром, которого у неподвижного окна может долго не быть.
        self.publish_agent_frame();
    }

    /// Тайлинговый фон-канвас пака под всем окном. Загружается лениво в
    /// первом кадре из [`egui_theme_kit::default_pack`] (в реестре у нас
    /// один пак — Night Rider) и рисуется поверх wgpu-clear в собственном
    /// фоновом слое. Панели c прозрачным Frame показывают его; панели c
    /// сплошным `ground()` — закрывают: там канвас не нужен (карточка).
    fn paint_backdrop(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx();
        if self.canvas.is_none() {
            self.canvas = egui_theme_kit::Canvas::from_pack(ctx, egui_theme_kit::default_pack());
            match &self.canvas {
                Some(Ok(c)) => tracing::info!("canvas loaded, size {:?}", c.size()),
                Some(Err(e)) => tracing::warn!("canvas load failed: {e}"),
                None => tracing::warn!("pack has no canvas_png"),
            }
        }
        let Some(Ok(canvas)) = &self.canvas else {
            return;
        };
        // Рисуем в painter корневого Ui: он попадает в основной frame-list
        // раньше, чем панели вызывают свой show. Панели с прозрачным Frame
        // (`Frame::NONE`) не рисуют фон и оставляют канвас видимым; панели
        // с `ground()` заливкой закрывают его.
        canvas.paint(ui.painter(), ui.max_rect());
    }

    fn splash(&mut self, ui: &mut Ui) {
        Frame::new().fill(ground()).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(120.0);
                let loc = self.locale();
                ui.label(RichText::new("VectRE").size(28.0).color(ink()));
                ui.label(RichText::new(loc.t(Key::SplashTagline)).size(11.0).color(muted()));
                ui.add_space(16.0);
                let status = if self.view.images().is_empty() {
                    loc.t(Key::SplashIdle)
                } else {
                    loc.t(Key::SplashLoading)
                };
                ui.label(RichText::new(status).color(hero_crest()));
            });
        });
        if self.splash_at.elapsed() >= SPLASH_HOLD {
            self.phase = Phase::Main;
            self.entered_main = true;
        }
    }

    fn main(&mut self, ui: &mut Ui, frame: &mut egui_host::Frame) {
        // Capture the full window rect before any panel shrinks it, so
        // edge-resize hit zones span the whole window (drawn last: the
        // resize cursor wins over the content's).
        let tokens = crate::theme::tokens();
        self.consume_file_drops(ui);
        let window_rect = ui.max_rect();
        let chrome_style = chrome::style(tokens);
        // UI-M1: главное меню в заголовке — единственный владелец глобальных
        // горячих клавиш; рисуется первым, раньше панелей и окон кадра.
        let menus = self.main_menu(ui.ctx());
        let trailing = [
            chrome::Trailing {
                glyph: egui_icons::icons::ICON_SETTINGS.codepoint,
                label: self.locale().t(Key::NavSettings),
                action: MenuAction::Settings,
            },
            chrome::Trailing {
                glyph: egui_icons::icons::ICON_MONITORING.codepoint,
                label: self.locale().t(Key::ProfilerTitle),
                action: MenuAction::Profiler,
            },
        ];
        let picked = chrome::titlebar(ui, frame, &chrome_style, self.locale(), &menus, &trailing);
        if let Some(action) = picked {
            self.run_menu_action(action, &ui.ctx().clone());
        }
        // Ctrl+K — палитра команд: после меню (его сочетания разобраны).
        self.palette(&ui.ctx().clone());

        // Bottom bar before the left rail, otherwise the rail eats the
        // strip the status bar owns (same order as E-NxT MainShell).
        let status_line = self.status_line();
        let locale = self.locale();
        // MG-6: точка «MCP» — пока GUI-хост слушает; число — вызовов за 60 с.
        let mcp = matches!(self.agent.status(), HostStatus::Running { .. })
            .then(|| self.agent.journal.last_minute());
        let mut open_mcp = false;
        // MCP-1: «Агенты» — следование и отмена по агенту, пока хост слушает.
        let agents = mcp.and_then(|_| self.agents_chip());
        let mut toggle_agents = false;
        StatusBar {
            version: status_bar::crate_version(),
            status_text: (!status_line.is_empty()).then_some(status_line.as_str()),
            console_open: &mut self.console_open,
            mcp,
            open_mcp: &mut open_mcp,
            agents: agents.as_deref(),
            toggle_agents: &mut toggle_agents,
            locale,
        }
        .show(ui, tokens);
        if toggle_agents {
            self.agent.lane.panel_open = !self.agent.lane.panel_open;
        }
        if open_mcp {
            self.console_open = true;
            self.console_state.mcp_channel = true;
        }

        let vis = self.settings.application.nav_visibility;
        crate::nav::apply_visibility_mode(&mut self.nav, vis, ui);
        if let Some(action) = crate::nav::show(ui, &mut self.nav, vis, locale) {
            match action {
                NavAction::Section(NavItem::Settings) => {
                    self.settings_open = !self.settings_open;
                }
                NavAction::Section(NavItem::Project) => {
                    self.project_open = !self.project_open;
                }
                NavAction::Section(item) => {
                    self.nav.selected = item;
                }
            }
        }

        {
            let _prof = prof_core::profile_scope!("app::section", category = "ui");
            match self.nav.selected {
                NavItem::Workspace => self.analysis_shell(ui),
                item => self.nav_placeholder(ui, item),
            }
        }
        let tool_windows = prof_core::profile_scope!("app::tool_windows", category = "ui");
        self.show_settings(ui, tokens);
        self.show_project(ui, tokens);
        self.show_drop_target(ui.ctx());
        self.show_region_ask(ui.ctx());
        self.show_console(ui, tokens);
        self.show_graph(ui, tokens);
        self.show_c(ui, tokens);
        self.show_hex(ui, tokens);
        self.show_xrefs(ui, tokens);
        self.show_debug(ui, tokens);
        self.show_imports(ui, tokens);
        self.show_exports(ui, tokens);
        self.show_vftables(ui);
        self.show_classes(ui);
        self.show_types(ui, tokens);
        self.show_strings(ui);
        self.show_heaps(ui);
        self.show_diagnostics(ui);
        self.show_file_window(ui);
        self.show_search(ui, tokens);
        self.show_sample_offer(ui, tokens);
        self.show_rename(ui);
        self.show_emulation_banner(ui);
        self.show_emulation(ui.ctx());
        drop(tool_windows);
        {
            let ctx = ui.ctx().clone();
            self.export_frame(&ctx);
            self.deliver_notices(&ctx);
            for action in self.toasts.show(&ctx, locale) {
                self.notice_action(action);
            }
            self.show_agent_lane(&ctx, tokens);
            if let Some((kind, choice)) = confirm::show(&ctx, &mut self.confirm, locale) {
                match (kind, choice) {
                    (ConfirmKind::ExitApp, ConfirmChoice::Confirm) => {
                        self.exit_confirmed = true;
                    }
                    (ConfirmKind::CloseTab { image_id }, ConfirmChoice::Confirm)
                    | (ConfirmKind::CloseTabDirty { image_id }, ConfirmChoice::Discard) => {
                        self.close_sample_tab(image_id);
                    }
                    (ConfirmKind::CloseTabDirty { image_id }, ConfirmChoice::Confirm) => {
                        // Запись уходит писателю до закрытия; её ошибка
                        // придёт тостом и после закрытия вкладки.
                        let _ = self.persist_function_index(image_id);
                        self.close_sample_tab(image_id);
                    }
                    (ConfirmKind::CloseTabs { image_ids, .. }, choice) => {
                        // «Сохранить»: грязные индексы — писателю до закрытия
                        // (ошибка придёт тостом и после); «Закрыть» / «Не
                        // сохранять» — просто закрыть.
                        for image_id in image_ids {
                            if choice == ConfirmChoice::Confirm
                                && self.dirty_tabs.contains(&image_id)
                            {
                                let _ = self.persist_function_index(image_id);
                            }
                            self.close_sample_tab(image_id);
                        }
                    }
                    (ConfirmKind::PauseAutoanalyze { image_id }, ConfirmChoice::Confirm) => {
                        self.confirm_pause(image_id);
                    }
                    (
                        ConfirmKind::LooseToProject {
                            loose_id,
                            project_image_id,
                            project,
                            store,
                            ..
                        },
                        ConfirmChoice::Confirm,
                    ) => {
                        self.loose_to_project(
                            loose_id,
                            project_image_id,
                            &project,
                            store.as_deref(),
                        );
                    }
                    (ConfirmKind::RecordedPath { sample, path, .. }, choice) => {
                        self.recorded_choice(&ctx, sample, path, choice);
                    }
                    _ => {}
                }
            }
        }
        if self.take_confirmed_exit() {
            self.save_settings();
            self.flush_settings(true);
            // Выход, а не `close()`: тот снова спросил бы подтверждение.
            frame.exit();
        }
        egui_host::chrome::resize_zones(ui, frame, window_rect, &chrome_style);
    }

    /// Current analysis: Functions + image tabs + listing/graph/C/hex + xrefs.
    fn analysis_shell(&mut self, ui: &mut Ui) {
        // Sample tabs only appear once an image/project is open. Until then
        // show a quiet home — not empty Listing/Graph/C/Hex with "computing".
        if self.view.images().is_empty() {
            egui::CentralPanel::default().frame(Frame::NONE).show(ui, |ui| self.empty_home(ui));
            return;
        }
        // Раскладка по макету владельца (2026-09-18): верхние ряды — вкладки,
        // навигатор, чипы инструментов — идут ДО левой колонки, поэтому
        // занимают всю ширину; колонка Секции/Функции начинается под ними.
        // Верхние ряды тулбаров/вкладок/навигатора — прозрачные (`Frame::NONE`),
        // чтобы под ними был виден фон-канвас пака (`paint_backdrop`). Их
        // собственная графика (чипы, вкладки, кнопки) — сама себя рисует.
        egui::Panel::top("tabs_row")
            .show_separator_line(false)
            .frame(Frame::NONE)
            .show(ui, |ui| self.image_tabs(ui));
        egui::Panel::top("nav_row")
            .show_separator_line(false)
            .frame(Frame::NONE)
            .show(ui, |ui| self.paint_ida_strip(ui));
        egui::Panel::top("tools_row")
            .show_separator_line(false)
            .frame(Frame::NONE)
            .show(ui, |ui| self.paint_tools_strip(ui));

        // Колонка без собственной рамки: рамки — у двух её блоков (Сегменты,
        // Функции). Между колонкой и контентом — зазор `LEFT_GAP`, такой же,
        // как между блоками; в нём линия сплиттера (DOCK-1, `crate::splitter`):
        // поле панели `near` и линия до ребра, `far` до рамки контента. Размер
        // панели — внешний (блоки + `LEFT_PAD` слева + `near` + линия): по
        // умолчанию блоки 394 px, не уже 314 — три колонки Функций с именем
        // не уже 140 px; контенту остаётся не меньше `CONTENT_MIN`.
        // Перетащенный размер — из `VectRE.app` `[layout]`.
        let gap = f32::from(LEFT_GAP);
        let far = crate::splitter::far(LEFT_GAP);
        let (left_default, left_min) = (400.0 + gap - far, 320.0 + gap - far);
        let area = ui.available_rect_before_wrap();
        let left_max = (area.width() - CONTENT_MIN).max(left_min);
        let stored = self.settings.layout.left_width;
        let label = self.locale().t(Key::ColumnSplitter);
        let (left_size, commit) = crate::splitter::main(
            ui,
            crate::splitter::Main {
                id: egui::Id::unique("vect_column_split"),
                axis: egui_docking::SplitAxis::Horizontal,
                area,
                limits: (left_min, left_max),
                default: left_default,
                stored,
                gap: LEFT_GAP,
                label,
            },
        );
        if let Some(px) = commit {
            self.settings.layout.left_width = px;
            self.save_settings();
        }
        let left = egui::Panel::left("left_stack")
            .resizable(false)
            .exact_size(left_size)
            .show_separator_line(false)
            .frame(
                // Прозрачно: сами блоки Сегменты/Функции внутри — с рамкой и
                // своим фоном (`pane_box` + `TableTheme.bg`). Фон-канвас пака
                // виден в промежутках между блоками и между колонкой и
                // контентом (`LEFT_GAP`). Справа — `near` и место линии.
                Frame::NONE.inner_margin(Margin {
                    left: LEFT_PAD,
                    right: crate::splitter::edge(LEFT_GAP),
                    top: LEFT_PAD,
                    bottom: LEFT_PAD,
                }),
            )
            .show(ui, |ui| self.left_stack(ui));
        // Грип «⋮» — по центру линии, посередине высоты.
        let r = left.response.rect;
        let line_x = r.right() - crate::splitter::line_center_inset();
        crate::shell::grip_dots(ui, egui::pos2(line_x, r.center().y), false);

        // Контент — такой же блок в рамке, как два левых: те же 6 px до ряда
        // чипов, статус-бара и правого края окна (слева — зазор), верх вровень
        // с «Сегментами», низ — с «Функциями». Блок без заголовка: рамка
        // заполняет весь остаток, Листинг рисуется внутри неё и клипуется ею;
        // своей обводки у Листинга нет, линии не двоятся. Слева — остаток
        // зазора `far` за линией сплиттера.
        egui::CentralPanel::default()
            .frame(Frame::NONE.inner_margin(Margin {
                left: far as i8,
                right: LEFT_PAD,
                top: LEFT_PAD,
                bottom: LEFT_PAD,
            }))
            .show(ui, |ui| crate::shell::pane_box(ui, |_| {}, |ui| self.workspace(ui)));
    }

    /// Левая колонка по макету: два обрамлённых блока — Сегменты над
    /// Функциями — и зазор `LEFT_GAP` между ними с линией сплиттера и
    /// горизонтальным грипом «• • •» на ней (`crate::splitter`). Блок
    /// Сегментов — верхняя панель, блок Функций — весь остаток, не ниже
    /// той же меры, что Сегменты. Оба всегда открыты.
    fn left_stack(&mut self, ui: &mut Ui) {
        let header_h = crate::shell::PANEL_HEADER_H;
        let edge = crate::splitter::edge(LEFT_GAP);
        let far = crate::splitter::far(LEFT_GAP);
        // Default: 7 строк таблицы + её шапка + заголовок блока + поле до
        // линии: точно 7 узлов Сегментов помещаются без прокрутки при первом
        // запуске. Не ниже заголовка блока, шапки таблицы и двух строк (шапка
        // `virtual_table` — той же высоты, что строка). Перетащенная высота —
        // из `VectRE.app` `[layout]`.
        let row = crate::vtable::VT_ROW_H;
        let default_seven = header_h + row + 7.0 * row + f32::from(edge);
        let min = header_h + 3.0 * row + f32::from(edge);
        let area = ui.available_rect_before_wrap();
        let max = (area.height() - far - (min - f32::from(edge))).max(min);
        let stored = self.settings.layout.segments_height;
        let label = self.locale().t(Key::SegmentsSplitter);
        let (size, commit) = crate::splitter::main(
            ui,
            crate::splitter::Main {
                id: egui::Id::unique("vect_segments_split"),
                axis: egui_docking::SplitAxis::Vertical,
                area,
                limits: (min, max),
                default: default_seven,
                stored,
                gap: LEFT_GAP,
                label,
            },
        );
        if let Some(px) = commit {
            self.settings.layout.segments_height = px;
            self.save_settings();
        }
        let top = egui::Panel::top("segments")
            .resizable(false)
            .exact_size(size)
            .show_separator_line(false)
            .frame(Frame::NONE.inner_margin(Margin { bottom: edge, ..Margin::ZERO }))
            .show(ui, |ui| self.segments_box(ui));
        let r = top.response.rect;
        let line_y = r.bottom() - crate::splitter::line_center_inset();
        crate::shell::grip_dots(ui, egui::pos2(r.center().x, line_y), true);
        ui.add_space(far);
        self.functions_box(ui);
    }

    /// Блок «Сегменты»: заголовок по центру, таблица Имя | Старт.
    fn segments_box(&mut self, ui: &mut Ui) {
        let title = self.locale().t(Key::SectionsHeader);
        crate::shell::pane_box(
            ui,
            |ui| crate::shell::pane_header(ui, title),
            |ui| self.sections_pane(ui),
        );
    }

    /// Блок «Функции»: заголовок «Функции    [всего/проанализировано]», поиск
    /// и таблица до низа блока; стрелки навигации — в чипах.
    fn functions_box(&mut self, ui: &mut Ui) {
        let title = self.locale().t(Key::SymbolsHeader);
        let (total, analyzed) = match (self.view.current_tab(), self.view.current_functions()) {
            (Some(id), Some(LoadState::Ready(rows))) => (rows.len(), self.analyzed_count(id)),
            _ => (0, 0),
        };
        let count = crate::shell::functions_count_text(total, analyzed);
        crate::shell::pane_box(
            ui,
            |ui| crate::shell::pane_header_split(ui, title, &count),
            |ui| self.functions(ui),
        );
    }

    fn empty_home(&mut self, ui: &mut Ui) {
        let loc = self.locale();
        ui.vertical_centered(|ui| {
            ui.add_space(96.0);
            ui.label(RichText::new("VectRE").size(26.0).color(ink()));
            ui.add_space(8.0);
            ui.label(RichText::new(loc.t(Key::HomeTitle)).size(15.0).color(ink_dim()));
            ui.add_space(6.0);
            ui.label(RichText::new(loc.t(Key::HomeBody)).size(12.0).color(muted()));
            ui.add_space(24.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                // Center the button row roughly.
                let total = 280.0;
                ui.add_space(((ui.available_width() - total) * 0.5).max(0.0));
                if ui
                    .add_sized([140.0, 28.0], egui::Button::new(loc.t(Key::HomeOpenProject)))
                    .clicked()
                {
                    crate::dialogs::spawn(
                        ui.ctx(),
                        DLG_OPEN,
                        crate::dialogs::Kind::File,
                        vectre_dialog(&self.settings.resolved_projects_dir()),
                    );
                }
                if ui
                    .add_sized([140.0, 28.0], egui::Button::new(loc.t(Key::HomeOpenFile)))
                    .clicked()
                {
                    crate::dialogs::spawn(
                        ui.ctx(),
                        DLG_OPEN,
                        crate::dialogs::Kind::File,
                        sample_dialog(&self.settings.resolved_artifacts_dir()),
                    );
                }
            });

            let recent = self.settings.application.recent_projects.clone();
            if !recent.is_empty() {
                ui.add_space(36.0);
                ui.label(
                    RichText::new(loc.t(Key::ProjectRecent)).size(11.0).color(muted()).strong(),
                );
                ui.add_space(8.0);
                for path in recent.iter().take(5) {
                    if ui
                        .add(
                            egui::Button::new(RichText::new(path).size(12.0).color(ink_dim()))
                                .frame(false),
                        )
                        .clicked()
                    {
                        self.queue_open(PathBuf::from(path));
                    }
                }
            }
        });
    }

    fn nav_placeholder(&self, ui: &mut Ui, item: NavItem) {
        egui::CentralPanel::default().frame(Frame::NONE.fill(crate::theme::ground())).show(
            ui,
            |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(48.0);
                    ui.label(
                        RichText::new(item.label(self.locale()))
                            .size(16.0)
                            .color(crate::theme::ink()),
                    );
                });
            },
        );
    }

    /// CAS-1: кэш анализа образа `path` не служит — почему (строка
    /// состояния); служит или выключен в Настройках — ничего.
    fn cache_note(&self, path: &std::path::Path) -> Option<String> {
        let status = crate::worker::cache::note(&path.display().to_string())?;
        let loc = self.locale();
        match status.state {
            vect_db::CacheState::Mismatch(repro) => {
                Some(loc.t(Key::StatusCacheMismatch).replace("{path}", &repro))
            }
            vect_db::CacheState::Unavailable(err) => {
                Some(loc.t(Key::StatusCacheUnavailable).replace("{err}", &err))
            }
            vect_db::CacheState::On if status.low_space => {
                Some(loc.t(Key::StatusCacheLowSpace).to_string())
            }
            _ => None,
        }
    }

    fn status_line(&self) -> String {
        let mut parts = Vec::new();
        match self.view.status() {
            Some(crate::view::ViewStatus::NotInProject) => {
                parts.push(self.locale().t(Key::StatusNotInProject).to_string());
            }
            Some(crate::view::ViewStatus::RenameSessionOnly) => {
                parts.push(self.locale().t(Key::StatusRenameSessionOnly).to_string());
            }
            Some(crate::view::ViewStatus::FollowFailed(addr)) => {
                let va = crate::shell::format_va(addr, self.va_bits());
                parts.push(self.locale().t(Key::StatusFollowFailed).replace("{addr}", &va));
            }
            Some(crate::view::ViewStatus::XrefsWaitDiscovery) => {
                parts.push(self.locale().t(Key::StatusXrefsWaitDiscovery).to_string());
            }
            None => {}
        }
        // MP-1: активный проект (текущей вкладки или выбранный последним),
        // его вкладки; открыто несколько — и их число.
        if let Some((slot, path)) = self.view.active_slot().zip(self.view.active_project()) {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let n = self.view.tabs_of_slot(slot).len();
            let mut text = format!(
                "{} {} · {}",
                self.locale().t(Key::LibraryProject),
                name,
                self.locale().library_images(n)
            );
            let open = self.view.projects().len();
            if open > 1 {
                text.push_str(" · ");
                text.push_str(
                    &self.locale().t(Key::StatusProjectsOpen).replace("{n}", &open.to_string()),
                );
            }
            parts.push(text);
        }
        if let Some(img) = self.view.current_image() {
            parts.push(format!("{} {}", self.locale().t(Key::StatusSample), img.name));
            if let Some(note) = self.cache_note(&img.path) {
                parts.push(note);
            }
        }
        if let Some(cursor) = self.listing_cursor_text() {
            parts.push(cursor);
        }
        if let Some(row) = self.view.current_row() {
            parts.push(format!(
                "{}  RVA {}",
                row.shown(self.view.name_display()),
                crate::view::rva_text(row.rva)
            ));
        }
        parts.join("  ·  ")
    }

    fn workspace(&mut self, ui: &mut Ui) {
        // Вкладки, навигатор и чипы — в `analysis_shell`, на всю ширину.
        // Errors/warnings surface as 5s toasts + Console, not a sticky banner.
        // UIA-4: блок контента — один Листинг (Граф, C, Hex, Xrefs — окна).

        let image_id = self.view.current_tab();
        if let Some(id) = image_id {
            self.ensure_doc(id);
            // Накопленный внешний переход — виджету, до отрисовки кадра.
            self.take_pending_goto(id);
        }
        let locale = self.locale();
        let analysis_open = self.sample_analysis_open(image_id);
        let progress = image_id
            .and_then(|id| self.aa_progress(id))
            .map(|(done, total)| (done as u64, total as u64));
        let va_bits = self.va_bits() as u8;
        // MCP-1: полоса агента текущей вкладки на этот кадр.
        let lane = image_id.map(|id| self.lane_marks(id));
        let functions: &[FunctionRow] = match image_id.and_then(|id| self.view.functions_of(id)) {
            Some(LoadState::Ready(rows)) => rows,
            _ => &[],
        };
        let doc = image_id.and_then(|id| self.docs.get(&id));
        let mut listing_out = None;
        match (image_id, doc) {
            (Some(image_id), Some(doc)) => {
                let empty = XrefCache::new();
                let src = DocSource {
                    doc,
                    functions,
                    names_version: self.view.names_version(image_id),
                    names: crate::listing_source::NameTips {
                        mode: self.view.name_display(),
                        loc: locale,
                        bits: self.view.current_image().map_or(0, |i| i.bits),
                    },
                    progress,
                    xrefs: self.xrefs.get(&image_id).unwrap_or(&empty),
                    data_names: self.view.data_names_of(image_id),
                    agent_marks: self.view.agent_highlight(image_id),
                    lane: lane.as_ref(),
                };
                let state = &mut self.tables.entry(image_id).or_default().listing;
                listing_out = Some(crate::listing_pane::show(ui, image_id, va_bits, &src, state));
            }
            _ => {
                let key = if analysis_open { Key::StateComputing } else { Key::SampleLockedHint };
                ui.label(RichText::new(locale.t(key)).color(muted()));
            }
        }
        if let Some(id) = image_id
            && let Some(out) = listing_out
        {
            self.on_listing_frame(id, out);
        }
        if let Some(at) = self.chunk_retry_wake.take() {
            ui.ctx().request_repaint_after(at.saturating_duration_since(Instant::now()));
        }
    }
}

/// Наименьшая ширина рабочей области справа от колонки, px: сплиттер
/// колонки дальше не тянется.
const CONTENT_MIN: f32 = 320.0;
