//! Кадр и раскладка оболочки: сплэш, главный экран, колонки, рабочая область, строка состояния.

use std::path::PathBuf;
use std::time::Instant;

use egui::{Frame, Margin, RichText, Ui};
use egui_window::WindowPanel;

use super::drop::{sample_dialog, vectre_dialog};
use super::{
    App, DLG_OPEN, LEFT_GAP, LEFT_PAD, PaneBehavior, Phase, SETTINGS_SAVE_DEBOUNCE, SPLASH_HOLD,
    SPLIT_GRAB_RADIUS,
};
use crate::chrome::{self, ChromeAction};
use crate::confirm::{self, ConfirmChoice, ConfirmKind};
use crate::i18n::Key;
use crate::mcp_host::HostStatus;
use crate::nav::{NavAction, NavItem};
use crate::status_bar::{self, StatusBar};
use crate::theme::{ground, hero_crest, ink, ink_dim, muted};
use crate::tiles;
use crate::view::{FunctionRow, LoadState};

impl App {
    /// One egui frame on the root `Ui`. Returns any chrome action the
    /// titlebar/resize layer raised this frame.
    #[must_use]
    pub fn ui(&mut self, ui: &mut Ui) -> Option<ChromeAction> {
        {
            let _prof = prof_core::profile_scope!("app::poll_worker", category = "ui");
            self.poll_worker();
        }
        for image_id in std::mem::take(&mut self.forgotten_windows) {
            let _ = WindowPanel::forget(ui.ctx(), crate::strings_window::window_id(image_id));
            let _ = WindowPanel::forget(ui.ctx(), crate::diagnostics_window::window_id(image_id));
        }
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
        let action = match self.phase {
            Phase::Splash => {
                self.splash(ui);
                None
            }
            Phase::Main => self.main(ui),
        };
        self.show_listing_recovery(ui.ctx());
        self.request_open_xrefs();
        // MG-4 (спек MG §6.3): правки пользователя этого кадра (имя,
        // комментарий, «Сделать функцией») — агенту сразу, а не со следующим
        // кадром, которого у неподвижного окна может долго не быть.
        self.publish_agent_frame();
        action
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

    fn main(&mut self, ui: &mut Ui) -> Option<ChromeAction> {
        // Capture the full window rect before any panel shrinks it, so
        // edge-resize hit zones span the whole window. A border-drag
        // takes priority over a titlebar action.
        let tokens = &vect_theme::NXT_DARK;
        self.consume_file_drops(ui);
        let window_rect = ui.max_rect();
        let resize = chrome::show_resize(ui, window_rect, self.is_maximized);
        let action = chrome::show_titlebar(ui, tokens, self.is_maximized);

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
        let toggle_visible = crate::nav::apply_visibility_mode(&mut self.nav, vis, ui);
        if let Some(action) = crate::nav::show(ui, tokens, &mut self.nav, toggle_visible, locale) {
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
        self.show_console(ui, tokens);
        self.consume_tool_hotkeys(ui);
        self.show_graph(ui, tokens);
        self.show_c(ui, tokens);
        self.show_hex(ui, tokens);
        self.show_xrefs(ui, tokens);
        self.show_debug(ui, tokens);
        self.show_imports(ui, tokens);
        self.show_exports(ui, tokens);
        self.show_types(ui, tokens);
        self.show_strings(ui);
        self.show_diagnostics(ui);
        self.show_search(ui, tokens);
        self.show_sample_offer(ui, tokens);
        self.show_rename(ui);
        drop(tool_windows);
        {
            let ctx = ui.ctx().clone();
            self.toasts.show(&ctx, tokens);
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
                    _ => {}
                }
            }
        }
        if self.take_confirmed_exit() {
            self.save_settings();
            self.flush_settings(true);
            return Some(ChromeAction::ConfirmedExit);
        }
        resize.map(ChromeAction::BeginResize).or(action)
    }

    /// Current analysis: Functions + image tabs + listing/graph/C/hex + xrefs.
    fn analysis_shell(&mut self, ui: &mut Ui) {
        // У листинга в фокусе `Alt+←/→` — его собственная история переходов
        // (адресная, IDA); история функций каркаса — когда фокус не там.
        if !ui.ctx().text_edit_focused() && !self.listing_has_focus(ui.ctx()) {
            let (back, forward) = ui.ctx().input(|i| {
                let alt = i.modifiers.alt;
                (
                    alt && i.key_pressed(egui::Key::ArrowLeft),
                    alt && i.key_pressed(egui::Key::ArrowRight),
                )
            });
            let moved = (back && self.view.nav_back()) || (forward && self.view.nav_forward());
            if moved {
                self.focus_current_function();
            }
        }
        // Sample tabs only appear once an image/project is open. Until then
        // show a quiet home — not empty Listing/Graph/C/Hex with "computing".
        if self.view.images().is_empty() {
            egui::CentralPanel::default().frame(Frame::NONE).show(ui, |ui| self.empty_home(ui));
            return;
        }
        // Раскладка по макету владельца (2026-09-18): верхние ряды — вкладки,
        // навигатор, чипы инструментов — идут ДО левой колонки, поэтому
        // занимают всю ширину; колонка Секции/Функции начинается под ними.
        // Ребро сплиттера — у дальнего края зазора; радиус захвата не меньше
        // зазора, так что тянуть можно за любую его точку (см. `SPLIT_GRAB_RADIUS`).
        {
            let style = ui.style_mut();
            style.interaction.resize_grab_radius_side = SPLIT_GRAB_RADIUS;
            style.interaction.resize_grab_radius_corner = 10.0;
        }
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

        // Колонка без собственной рамки и без линии-разделителя: рамки — у
        // двух её блоков (Сегменты, Функции). Справа у колонки нет внутреннего
        // поля: от правой рамки блоков до рамки контента — ровно зазор
        // `LEFT_GAP` во внешнем поле панели, такой же, как между блоками, с
        // вертикальным грипом «⋮» по центру высоты. Зазор входит в панель, и
        // её ребро-сплиттер лежит у его дальнего края. Размеры панели —
        // внешние, с зазором: видимая колонка 400 px по умолчанию и не уже
        // 320 — три колонки Функций с именем не уже 140 px.
        let gap = f32::from(LEFT_GAP);
        let left = egui::Panel::left("left_stack")
            .resizable(true)
            .default_size(400.0 + gap)
            .min_size(320.0 + gap)
            .show_separator_line(false)
            .frame(
                // Прозрачно: сами блоки Сегменты/Функции внутри — с рамкой и
                // своим фоном (`pane_box` + `TableTheme.bg`). Фон-канвас пака
                // виден в промежутках между блоками и между колонкой и
                // контентом (`LEFT_GAP`).
                Frame::NONE
                    .inner_margin(Margin {
                        left: LEFT_PAD,
                        right: 0,
                        top: LEFT_PAD,
                        bottom: LEFT_PAD,
                    })
                    .outer_margin(Margin { right: LEFT_GAP, ..Margin::ZERO }),
            )
            .show(ui, |ui| self.left_stack(ui));
        // `rect` панели включает внешнее поле — зазор; грип по его центру.
        let r = left.response.rect;
        crate::shell::grip_dots(ui, egui::pos2(r.right() - gap / 2.0, r.center().y), false);

        // Контент — такой же блок в рамке, как два левых: те же 6 px до ряда
        // чипов, статус-бара и правого края окна (слева — зазор), верх вровень
        // с «Сегментами», низ — с «Функциями». Блок без заголовка: рамка
        // заполняет весь остаток, плитки рисуются внутри неё и клипуются ею;
        // сами плитки внешней обводки не рисуют (egui_tiles — только превью
        // перетаскивания, Листинг — рамка без штриха), линии не двоятся.
        egui::CentralPanel::default()
            .frame(Frame::NONE.inner_margin(Margin {
                left: 0,
                right: LEFT_PAD,
                top: LEFT_PAD,
                bottom: LEFT_PAD,
            }))
            .show(ui, |ui| crate::shell::pane_box(ui, |_| {}, |ui| self.workspace(ui)));
    }

    /// Левая колонка по макету: два обрамлённых блока — Сегменты над
    /// Функциями — и зазор `LEFT_GAP` между ними с горизонтальным грипом
    /// «• • •»; за зазор тянется сплиттер. Блок Сегментов — верхняя панель с
    /// зазором в нижнем поле, блок Функций — весь остаток. Оба всегда открыты.
    fn left_stack(&mut self, ui: &mut Ui) {
        let header_h = crate::shell::PANEL_HEADER_H;
        let gap = f32::from(LEFT_GAP);
        // Default: 7 строк таблицы + её шапка + заголовок блока + зазор.
        // Точно 7 узлов Сегментов помещаются без прокрутки при первом
        // запуске; пользовательский ресайз egui сохраняет в memory —
        // повторный запуск ту величину и покажет.
        let default_seven =
            header_h + crate::vtable::VT_ROW_H + 7.0 * crate::vtable::VT_ROW_H + gap;
        let top = egui::Panel::top("segments")
            .resizable(true)
            .default_size(default_seven)
            // Не ниже заголовка блока, шапки таблицы и двух строк (шапка
            // `virtual_table` — той же высоты, что строка).
            .min_size(header_h + 3.0 * crate::vtable::VT_ROW_H + gap)
            .show_separator_line(false)
            .frame(Frame::NONE.inner_margin(Margin { bottom: LEFT_GAP, ..Margin::ZERO }))
            .show(ui, |ui| self.segments_box(ui));
        let r = top.response.rect;
        crate::shell::grip_dots(ui, egui::pos2(r.center().x, r.bottom() - gap / 2.0), true);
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
        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(vect_theme::NXT_DARK.ground.to_color32()))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(48.0);
                    ui.label(
                        RichText::new(item.label(self.locale()))
                            .size(16.0)
                            .color(vect_theme::NXT_DARK.ink.to_color32()),
                    );
                });
            });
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
            Some(crate::view::ViewStatus::RenameLabelUnsupported) => {
                parts.push(self.locale().t(Key::StatusRenameLabelUnsupported).to_string());
            }
            Some(crate::view::ViewStatus::XrefsWaitDiscovery) => {
                parts.push(self.locale().t(Key::StatusXrefsWaitDiscovery).to_string());
            }
            None => {}
        }
        if let Some(path) = self.view.project_path() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let n = self.view.images().len();
            parts.push(format!(
                "{} {} · {}",
                self.locale().t(Key::LibraryProject),
                name,
                self.locale().library_images(n)
            ));
        }
        if let Some(img) = self.view.current_image() {
            parts.push(format!("{} {}", self.locale().t(Key::StatusSample), img.name));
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

        let image_id = self.view.current_tab();
        if let Some(id) = image_id {
            self.ensure_doc(id);
            // Накопленный внешний переход — виджету, до отрисовки кадра.
            self.take_pending_goto(id);
        }
        let locale = self.locale();
        let analysis_open = self.sample_analysis_open(image_id);
        let show_pane_header = !tiles::is_single_leaf(&self.tiles);
        let progress = image_id
            .and_then(|id| self.aa_progress(id))
            .map(|(done, total)| (done as u64, total as u64));
        let functions: &[FunctionRow] = match image_id.and_then(|id| self.view.functions_of(id)) {
            Some(LoadState::Ready(rows)) => rows,
            _ => &[],
        };
        // Каждая панель тянет своё состояние из `ImageTables`; три поля
        // структуры разделяются одним split-borrow, компилятор проверит
        // непересечение.
        let va_bits = self.va_bits() as u8;
        // MCP-1: полоса агента текущей вкладки на этот кадр.
        let lane = image_id.map(|id| self.lane_marks(id));
        let (listing, cfg_graph, cfg_config, cfg_graph_cache) = match image_id {
            Some(id) => {
                let t = self.tables.entry(id).or_default();
                (
                    Some(&mut t.listing),
                    Some(&mut t.cfg_graph),
                    Some(&mut t.cfg_config),
                    Some(&mut t.cfg_graph_cache),
                )
            }
            None => (None, None, None, None),
        };
        let mut behavior = PaneBehavior {
            view: &self.view,
            locale,
            analysis_open,
            click_graph: None,
            show_pane_header,
            image_id,
            doc: image_id.and_then(|id| self.docs.get(&id)),
            functions,
            progress,
            xrefs: image_id.and_then(|id| self.xrefs.get(&id)),
            data_names: image_id.and_then(|id| self.view.data_names_of(id)),
            agent_marks: image_id.and_then(|id| self.view.agent_highlight(id)),
            lane: lane.as_ref(),
            listing,
            cfg_graph,
            cfg_config,
            cfg_graph_cache,
            va_bits,
            listing_out: None,
        };
        self.tiles.ui(&mut behavior, ui);
        let click_g = behavior.click_graph;
        let listing_out = behavior.listing_out.take();
        drop(behavior);
        if let Some(id) = image_id
            && let Some(out) = listing_out
        {
            self.on_listing_frame(id, out);
        }
        if let Some(at) = self.chunk_retry_wake.take() {
            ui.ctx().request_repaint_after(at.saturating_duration_since(Instant::now()));
        }
        self.note_tiles_change(ui);
        if let Some(start) = click_g {
            self.view.select_graph_block(start);
            self.listing_goto(start);
        }
    }
}
