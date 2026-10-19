//! Окна инструментов: настройки, консоль, граф, C, hex, отладка, каталоги, поиск
//! (перекрёстки — `xrefs_window.rs`).

use egui::{RichText, Ui};
use egui_icons::icons::{
    ICON_ACCOUNT_TREE, ICON_CODE, ICON_DATA_OBJECT, ICON_DOWNLOAD, ICON_SEARCH, ICON_SETTINGS,
    ICON_TAG, ICON_TERMINAL, ICON_UPLOAD,
};

use super::App;
use super::panes::cfg_graph_pane;
use crate::i18n::Key;
use crate::mcp_host::HostStatus;
use crate::settings;
use crate::theme::muted;
use crate::tools::CatalogCtx;
use crate::view::{FunctionRow, LoadState};
use crate::windows::{WindowSpec, tool_window};

// Геометрия инструментальных окон (`windows::tool_window`): где появляются
// и в каких пределах тянутся. Позицию и размер после этого помнит окно.
const CONSOLE_WINDOW: WindowSpec = WindowSpec::sized(
    crate::console::DEFAULT_POS,
    crate::console::DEFAULT_SIZE,
    crate::console::MIN_SIZE,
    crate::console::MAX_SIZE,
);
const GRAPH_WINDOW: WindowSpec =
    WindowSpec::sized([80.0, 60.0], [720.0, 520.0], [420.0, 280.0], [1400.0, 900.0]).collapsible();
const C_WINDOW: WindowSpec =
    WindowSpec::sized([520.0, 60.0], [560.0, 640.0], [420.0, 280.0], [1200.0, 1000.0])
        .collapsible();
const HEX_WINDOW: WindowSpec =
    WindowSpec::sized([100.0, 80.0], [640.0, 420.0], [360.0, 240.0], [1200.0, 800.0]);
// Esc закрывает окна-справочники (перекрёстки, каталоги, поиск, строки,
// диагностики): из них уходят, найдя нужное. Граф, C, hex, консоль и
// отладка — рабочие окна рядом с листингом, их Esc не трогает; Esc
// листинга в фокусе — его «назад» (крейт окна уступает `consume_key`).
/// Debug context: exception + threads + handles + unloaded modules.
/// Пошире, чем xrefs — таблица handles часто широкая (type_name +
/// object_name); сворачивается до заголовка, как граф и C.
const DEBUG_WINDOW: WindowSpec =
    WindowSpec::sized([180.0, 140.0], [720.0, 520.0], [420.0, 300.0], [1200.0, 900.0])
        .collapsible();
/// Импорты / Экспорты: ровно 640 × 700 без ресайза — только свернуть до
/// заголовка или закрыть, так просил владелец.
const CATALOG_SIZE: [f32; 2] = [640.0, 700.0];
const IMPORTS_WINDOW: WindowSpec =
    WindowSpec::fixed([80.0, 70.0], CATALOG_SIZE).collapsible().escape_closes();
const EXPORTS_WINDOW: WindowSpec =
    WindowSpec::fixed([100.0, 90.0], CATALOG_SIZE).collapsible().escape_closes();
const TYPES_WINDOW: WindowSpec =
    WindowSpec::sized([90.0, 60.0], [920.0, 520.0], [480.0, 280.0], [1600.0, 1000.0])
        .collapsible()
        .escape_closes();
const SEARCH_WINDOW: WindowSpec =
    WindowSpec::sized([160.0, 120.0], [760.0, 480.0], [480.0, 300.0], [1400.0, 1000.0])
        .escape_closes();
pub(super) const RENAME_WINDOW: WindowSpec = WindowSpec::fixed([320.0, 220.0], [380.0, 112.0]);

/// «Настройки»: при первом открытии — по центру области окон
/// (`default_pos_centered` крейта), размер — в пределах
/// `settings::view::{MIN_SIZE, MAX_SIZE}`; Esc закрывает, как Импорты /
/// Поиск / Типы (владелец, SET-2).
pub(super) const SETTINGS_WINDOW: WindowSpec = WindowSpec::sized_centered(
    settings::view::SIZE,
    settings::view::MIN_SIZE,
    settings::view::MAX_SIZE,
)
.escape_closes();

impl App {
    /// «Настройки» — инструментальное окно (`egui-window`), не модалка:
    /// шестерёнка в заголовке, крестик, ресайз; при первом открытии — по
    /// центру, дальше окно помнит, где его оставили.
    pub(super) fn show_settings(&mut self, ui: &mut Ui, tokens: &vect_theme::Tokens) {
        if !self.settings_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let title = locale.t(Key::SettingsTitle);
        let mut changed = false;
        let mut mcp = settings::view::McpPanel {
            status: self.agent.status(),
            show_token: self.agent.show_token,
            restart: false,
            connect: std::mem::take(&mut self.agent.connect),
            credentials: self.agent.credentials.clone(),
            discovery: self.agent.discovery.clone(),
        };
        tool_window(
            super::window_layout::SETTINGS,
            title,
            ICON_SETTINGS,
            &mut self.settings_open,
            SETTINGS_WINDOW,
            locale,
        )
        .show(&ctx, |ui| {
            changed = settings::view::show(
                ui,
                tokens,
                &mut self.settings,
                &mut self.settings_tab,
                &mut mcp,
            );
        });
        self.agent.show_token = mcp.show_token;
        self.agent.connect = mcp.connect;
        if mcp.restart {
            self.agent.request_restart();
        }
        if changed {
            self.save_settings();
            self.sync_name_display();
            self.sync_memory_ceiling();
            self.sync_cache_config();
        }
    }

    pub(super) fn show_console(&mut self, ui: &mut Ui, tokens: &vect_theme::Tokens) {
        if !ui.ctx().text_edit_focused() && ui.ctx().input(|i| i.key_pressed(egui::Key::Backtick)) {
            self.console_open = !self.console_open;
        }
        if !self.console_open {
            // Закрытой консоли новые записи кольца и журнала MCP кадр не
            // будят.
            if let Some(ring) = crate::logs::global_ring() {
                ring.wake_on_push(false);
            }
            self.agent.journal.wake_on_record(false);
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let host = match self.agent.status() {
            HostStatus::Running { addr } => Some(addr),
            _ => None,
        };
        let sessions = host.map(|_| self.agent.sessions.snapshot());
        #[cfg(feature = "test-harness")]
        let sessions = sessions.or_else(|| self.agent.shots_sessions.clone());
        let mut changed = false;
        let undo: Option<(String, Option<std::path::PathBuf>)>;
        {
            let mut mcp = crate::console_mcp::McpChannel {
                journal: &self.agent.journal,
                host,
                settings: &mut self.settings.mcp,
                sessions,
                undo_agent: None,
                projects: self.view.project_paths(),
            };
            let state = &mut self.console_state;
            tool_window(
                super::window_layout::CONSOLE,
                locale.t(Key::ConsoleTitle),
                ICON_TERMINAL,
                &mut self.console_open,
                CONSOLE_WINDOW,
                locale,
            )
            .show(&ctx, |ui| {
                changed = crate::console::show(ui, tokens, state, locale, Some(&mut mcp));
            });
            undo = mcp.undo_agent.take();
        }
        // MCP-1: «Отменить всё агента» — писателю проекта.
        if let Some((agent, project)) = undo {
            self.undo_agent(vect_project::origin::agent(&agent), project, None);
        }
        if !self.console_open {
            self.agent.journal.wake_on_record(false);
        }
        if changed {
            self.save_settings();
        }
    }

    pub(super) fn show_graph(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.graph_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let mut click: Option<u64> = None;
        let title = match self.view.current_row() {
            Some(row) => {
                let name = if row.name.is_empty() {
                    format!("{:#x}", row.addr)
                } else {
                    row.shown(self.view.name_display()).to_owned()
                };
                format!("{}:{:#x} - {}", name, row.addr, locale.t(Key::PaneGraph))
            }
            None => locale.t(Key::PaneGraph).to_owned(),
        };
        let analysis_open = self.sample_analysis_open(self.view.current_tab());
        // Состояние CFG-графа и его настройки — те же, что у панели
        // `Pane::Graph`: одна «камера» и один тулбар на образ, окно и
        // панель показывают один и тот же вид.
        let (state, cfg_config, cache, extra) = match self.view.current_tab() {
            Some(id) => {
                let t = self.tables.entry(id).or_default();
                (
                    Some(&mut t.cfg_graph),
                    Some(&mut t.cfg_config),
                    Some(&mut t.cfg_graph_cache),
                    Some(&mut t.cfg_extra),
                )
            }
            None => (None, None, None, None),
        };
        tool_window(
            super::window_layout::GRAPH,
            &title,
            ICON_ACCOUNT_TREE,
            &mut self.graph_open,
            GRAPH_WINDOW,
            locale,
        )
        .show(&ctx, |ui| {
            cfg_graph_pane(
                ui,
                &self.view,
                locale,
                &mut click,
                analysis_open,
                state,
                cfg_config,
                cache,
                extra,
            );
        });
        if let Some(start) = click {
            self.view.select_graph_block(start);
            self.listing_goto(start);
        }
    }

    pub(super) fn show_c(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        // Empty hub / no sample: never float a lone C window (even if
        // `c_open` was left true from a previous tab). F6 / toolbar C
        // already require `current_tab()`.
        if !self.c_open {
            return;
        }
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let title = match self.view.current_row() {
            Some(row) => {
                let name = if row.name.is_empty() {
                    format!("{:#x}", row.addr)
                } else {
                    row.shown(self.view.name_display()).to_owned()
                };
                format!("{}:{:#x} - {}", name, row.addr, locale.t(Key::PaneC))
            }
            None => locale.t(Key::PaneC).to_owned(),
        };
        let mut open = true;
        tool_window(super::window_layout::C, &title, ICON_CODE, &mut open, C_WINDOW, locale)
            .show(&ctx, |ui| self.c_body(ui, image_id));
        self.c_open &= open;
    }

    /// Тело панели C вкладки `image_id` (окно C, замер кадра): состояния
    /// без снимка, текст, события за кадр.
    pub(crate) fn c_body(&mut self, ui: &mut Ui, image_id: u64) {
        let frame = crate::c_view::CFrame {
            image_id,
            view: &self.view,
            locale: self.locale(),
            analysis_open: self.sample_analysis_open(Some(image_id)),
            va_bits: self.va_bits() as u8,
            xrefs: self.xrefs.get(&image_id).unwrap_or(&crate::c_view::NO_XREFS),
            listing_cursor: self.listing_cursor(image_id),
        };
        let pane = &mut self.tables.entry(image_id).or_default().c_pane;
        if let Some(ev) = crate::c_view::show(ui, &frame, pane) {
            self.on_c_frame(image_id, ev);
        }
    }

    /// События панели C за кадр: клик по строке — переход по импорту или
    /// подсветка её адресов в листинге (как до H7); `N` — переименование,
    /// `;` — комментарий инструкции строки (пути листинга); переход по
    /// имени не своей функции — к ней; `X` — перекрёстки; `Ctrl+F` — поиск.
    pub(crate) fn on_c_frame(&mut self, image_id: u64, mut ev: egui_listing::ListingEvents) {
        self.consume_listing_recovery(image_id, super::listing_recovery::RecoveryPane::C, &mut ev);
        // UI-3: отказы массовых действий — до разбора событий по полям.
        let bulk = crate::notice::listing_notices(crate::notice::Surface::C, &ev);
        if let Some(index) = ev.clicked {
            let line = u32::try_from(index).unwrap_or(u32::MAX).saturating_add(1);
            if !self.view.click_import_in_c_line(line) {
                self.select_c_line(line);
            }
        }
        if let Some(r) = ev.symbol_renamed {
            self.rename_from_listing(image_id, r);
        }
        if let Some(c) = ev.comment_edited
            && let Some(addr) = c.address
        {
            let _ = self.apply_comment(image_id, addr, &c.text, false, vect_project::origin::HUMAN);
        }
        if let Some(t) = ev.follow_failed {
            self.follow_from_c(image_id, crate::listing_pane::link_addr(t));
        }
        if let Some(addr) = ev.xrefs_shown {
            self.request_xrefs(image_id, addr);
        }
        if ev.find_requested {
            self.search_open = true;
        }
        if ev.find_next_requested {
            self.find_hit(image_id, false);
        }
        if ev.find_prev_requested {
            self.find_hit(image_id, true);
        }
        for n in &bulk {
            self.notify(n);
        }
    }

    /// Ссылка C ведёт за пределы текста: имя другой функции — она
    /// выбирается и листинг встаёт на неё; данные — листинг на адрес.
    fn follow_from_c(&mut self, image_id: u64, addr: u64) {
        if let Some(rva) = self.view.row_at_addr(image_id, addr).map(|r| r.rva) {
            let _ = self.view.select_function(rva);
        }
        self.listing_goto(addr);
    }

    /// Клик по строке C: подсветка листинга — адреса её спанов, курсор
    /// листинга — на первый из них. Сама строка C от этого не прыгает:
    /// курсор листинга, пришедший с этого клика, панель C не подводит.
    fn select_c_line(&mut self, line: u32) {
        let addrs = self.view.select_c_line(line);
        if let Some(first) = addrs.iter().copied().min() {
            if let Some(id) = self.view.current_tab() {
                self.tables.entry(id).or_default().c_pane.skip = Some(first);
            }
            self.listing_goto(first);
        }
    }

    pub(super) fn show_hex(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.hex_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let mut open = true;
        let locale = self.locale();
        let title = locale.t(Key::PaneHex);
        tool_window(super::window_layout::HEX, title, ICON_TAG, &mut open, HEX_WINDOW, locale)
            .show(&ctx, |ui| self.hex_body(ui));
        self.hex_open &= open;
    }

    /// Тело hex-панели текущей вкладки (окно Hex, замер кадра): байты
    /// образа открытого слота, курсор листинга — курсор hex; клик по
    /// байту, переход hex (`Ctrl+G`, история, поиск) и Enter — листинг на
    /// адрес; шаги курсора клавиатурой листинг не ведут.
    pub(crate) fn hex_body(&mut self, ui: &mut Ui) {
        let locale = self.locale();
        let image_id = self.view.current_tab();
        let image = image_id.and_then(|id| self.slot_images.get(&id).cloned());
        let (Some(id), Some(image)) = (image_id, image) else {
            let key = if self.sample_analysis_open(image_id) {
                Key::StateComputing
            } else {
                Key::SampleLockedHint
            };
            ui.label(RichText::new(locale.t(key)).color(muted()));
            return;
        };
        let cfg = crate::hex_pane::config(self.va_bits() as u8, locale);
        let cursor = self.listing_cursor(id);
        let insn_len = cursor.map_or(1, |a| self.insn_len_at(id, a));
        let functions: &[FunctionRow] = match self.view.functions_of(id) {
            Some(LoadState::Ready(rows)) => rows,
            _ => &[],
        };
        let names = crate::hex_pane::HexNames {
            functions,
            data_names: self.view.data_names_of(id),
            names_version: self.view.names_version(id),
            display: self.view.name_display(),
        };
        let pane = &mut self.tables.entry(id).or_default().hex;
        pane.ensure(&image);
        pane.apply_pending();
        pane.follow_listing(cursor, insn_len);
        let Some(ev) = crate::hex_pane::show(ui, id, pane, &cfg, &names) else {
            return;
        };
        self.after_hex(ui, id, &ev, &cfg);
        // Только левый щелчок по байту ведёт листинг (`HexEvents::clicked`):
        // правый открывает меню (UI-3), стрелки листинг не двигают.
        let clicked = ev.clicked.map(|(addr, _)| addr);
        let target = ev.navigated.or(ev.activated).or(clicked);
        if let Some(addr) = target {
            self.view.select_listing(addr);
            self.listing_goto(addr);
        }
    }

    /// Длина инструкции (строки листинга) по адресу — связанный диапазон
    /// hex; строки ещё нет — один байт.
    fn insn_len_at(&self, image_id: u64, addr: u64) -> u64 {
        let Some(doc) = self.docs.get(&image_id) else {
            return 1;
        };
        let len = doc
            .line_of_addr(addr)
            .and_then(|i| doc.line(i))
            .filter(|l| l.address == Some(addr))
            .map_or(1, |l| l.bytes.len() as u64);
        len.max(1)
    }

    /// Окно «Debug context» для минидампа: exception (клик по адресу
    /// → listing_goto), таблицы нитей / хендлов / выгруженных модулей.
    /// Показывается только пока есть `DumpMeta` текущего образа; для
    /// PE — chip заблокирован ещё в toolbar.
    pub(super) fn show_debug(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.debug_open {
            return;
        }
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        let Some(meta) = self.dump_meta.get(&image_id) else {
            // Пользователь переключил вкладку на PE — окно оставили
            // открытым, но данных нет: тихо ничего не рисуем (chip
            // сам сбросит `debug_open` при закрытии окна).
            return;
        };
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let bits = self.va_bits();
        // Индекс `function_start → name` из discovery + PDB overlay
        // текущего образа. Frame.function.0 из rdex — это begin
        // RUNTIME_FUNCTION; discovery присвоила ему имя, если PDB
        // содержал его. Пустой мап работает — debug_pane печатает
        // `sub_XXXX+off`, как WinDbg без символов.
        let symbols = debug_symbols(&self.view, image_id);
        let mut events = crate::debug_pane::DebugPaneEvents::default();
        let tables = self.tables.entry(image_id).or_default();
        tool_window(
            super::window_layout::DEBUG,
            locale.t(Key::PaneDebug),
            egui_icons::icons::ICON_BUG_REPORT,
            &mut self.debug_open,
            DEBUG_WINDOW,
            locale,
        )
        .show(&ctx, |ui| {
            events = crate::debug_pane::show(
                ui,
                image_id,
                locale,
                bits,
                meta,
                &symbols,
                &mut tables.debug,
            );
        });
        if events.copied_stacks {
            self.toasts.push_info(locale.t(Key::DebugStacksCopied).to_owned());
        }
        if let Some(addr) = events.jump {
            self.view.select_listing(addr);
            self.listing_goto(addr);
        }
    }

    /// Общее для трёх каталожных окон за кадр.
    fn catalog_ctx(&self) -> CatalogCtx {
        CatalogCtx {
            locale: self.locale(),
            bits: self.va_bits(),
            analysis_open: self.sample_analysis_open(self.view.current_tab()),
        }
    }

    pub(super) fn show_imports(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.imports_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let cx = self.catalog_ctx();
        let mut jump = None;
        tool_window(
            super::window_layout::IMPORTS,
            cx.locale.t(Key::PaneImports),
            ICON_DOWNLOAD,
            &mut self.imports_open,
            IMPORTS_WINDOW,
            cx.locale,
        )
        .show(&ctx, |ui| {
            jump = crate::tools::imports_pane(
                ui,
                &cx,
                &self.view,
                &mut self.import_filter,
                &mut self.tables,
            );
        });
        if let Some(addr) = jump {
            self.jump_to_va(addr);
        }
    }

    pub(super) fn show_exports(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.exports_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let cx = self.catalog_ctx();
        let mut jump = None;
        tool_window(
            super::window_layout::EXPORTS,
            cx.locale.t(Key::PaneExports),
            ICON_UPLOAD,
            &mut self.exports_open,
            EXPORTS_WINDOW,
            cx.locale,
        )
        .show(&ctx, |ui| {
            jump = crate::tools::exports_pane(
                ui,
                &cx,
                &self.view,
                &mut self.export_filter,
                &mut self.tables,
            );
        });
        if let Some(addr) = jump {
            self.jump_to_va(addr);
        }
    }

    pub(super) fn show_types(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.types_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let cx = self.catalog_ctx();
        tool_window(
            super::window_layout::TYPES,
            cx.locale.t(Key::PaneTypes),
            ICON_DATA_OBJECT,
            &mut self.types_open,
            TYPES_WINDOW,
            cx.locale,
        )
        .show(&ctx, |ui| {
            crate::tools::types_pane(ui, &cx, &self.view, &mut self.type_filter, &mut self.tables);
        });
    }

    pub(super) fn show_search(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.search_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let image = self.view.current_tab();
        let bits = self.va_bits();
        let mut out = crate::search_window::BodyOut::default();
        self.search_state.display = self.view.name_display();
        let state = &mut self.search_state;
        tool_window(
            super::window_layout::SEARCH,
            locale.t(Key::SearchTitle),
            ICON_SEARCH,
            &mut self.search_open,
            SEARCH_WINDOW,
            locale,
        )
        .show(&ctx, |ui| {
            out = crate::search_window::body(ui, locale, state, image, bits);
        });
        // Переход листинга к находке и запуск — после окна: замыкание держит
        // `&mut self.search_open` и `self.search_state`.
        if out.run || out.changed {
            self.run_search(out.run);
        }
        if let Some(hit) = out.goto {
            let _ = self.view.select_search_hit(&hit);
            self.listing_goto(hit.addr);
        }
    }
}

/// Индекс `function_start → name` образа для окна «Отладка» (и его
/// экспорта): имена discovery + PDB в режиме показа имён; пустой — окно
/// печатает `sub_XXXX+off`, как WinDbg без символов.
pub(super) fn debug_symbols(
    view: &crate::view::ViewState,
    image_id: u64,
) -> crate::debug_pane::SymbolIndex {
    match view.functions_of(image_id) {
        Some(crate::view::LoadState::Ready(rows)) => rows
            .iter()
            .filter(|f| !f.name.is_empty())
            .map(|f| (f.addr, f.shown(view.name_display()).to_owned()))
            .collect(),
        _ => Default::default(),
    }
}
