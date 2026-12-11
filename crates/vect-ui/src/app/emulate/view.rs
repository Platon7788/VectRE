//! Окно результата прогона функции — немодальное, по одному на прогон
//! (несколько прогонов можно сравнить рядом). Форма запуска остаётся
//! модальной; результат с ней не связан и не держит её.
//!
//! Вкладки (`egui-tabs`): «Сводка» — итог словами, место остановки с
//! инструкцией, диагноз и кнопки повтора; «Вызовы API», «Память»,
//! «Исключения», «Регистры» — таблицы `egui-vtable` по спискам отчёта;
//! под «Памятью» — байты выбранного диапазона в `egui-hex`; «Все строки» —
//! каждая строка `Report::rows` деревом `egui-vtree`.
//!
//! Кнопки повтора не запускают прогон: они открывают форму с параметрами
//! исполненного прогона и одним изменением. Прогон агента повторяет
//! человек — новым своим прогоном, а не тем же одобрением.

mod all_rows;
mod memory;
mod summary;
mod tables;

use std::fmt::Write as _;

use egui::{RichText, Ui};

use crate::overlay::Tip as _;
use egui_tabs::{Badge, TabControl, TabControlConfig, TabItem};
use egui_vtable::TableState;
use vect_image::emulate::budget::ValidatedLimits;
use vect_image::emulate::report::Row;
use vect_image::emulate::{Outcome, Request, Returned};

use super::Target;
use super::explain::{self, Retry};
use crate::i18n::{Key, Locale};
use crate::windows::{WindowSpec, tool_window};
use all_rows::AllRows;
use tables::{Cx, Ix, Table};

const RESULT_WINDOW: WindowSpec =
    WindowSpec::sized_centered([960.0, 620.0], [560.0, 320.0], [2000.0, 1400.0])
        .collapsible()
        .escape_closes();

/// Что окно попросило у приложения за кадр.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ViewAction {
    /// Показать адрес в листинге вкладки прогона.
    Jump(u64),
    /// Открыть форму с параметрами прогона и изменением.
    Retry(Retry),
    /// Отчёт скопирован в буфер обмена.
    Copied,
}

/// Вкладка окна.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Summary,
    Calls,
    Memory,
    Exceptions,
    Registers,
    All,
}

struct PageTab {
    page: Page,
    title: String,
    count: Option<u32>,
}

impl TabItem for PageTab {
    fn title(&self) -> &str {
        &self.title
    }
    fn badge(&self) -> Option<Badge> {
        self.count.map(|n| Badge::count(n, crate::theme::muted()))
    }
}

/// Один прогон в своём окне.
pub(super) struct RunView {
    pub(super) id: u64,
    pub(super) target: Target,
    /// Исполненный запрос и бюджет — для повтора.
    pub(super) request: Request,
    pub(super) limits: ValidatedLimits,
    pub(super) by_agent: bool,
    pub(super) open: bool,
    outcome: Outcome,
    rows: Vec<Row>,
    page: Page,
    tabs: TabControl<PageTab>,
    locale: Option<Locale>,
    all: AllRows,
    tables: [TableState; 4],
    filters: [String; 4],
    idx: Vec<Ix>,
    mem: memory::MemoryHex,
    buffers: Vec<summary::BufferHex>,
    raise: bool,
}

impl RunView {
    pub(super) fn new(
        id: u64,
        target: Target,
        request: Request,
        limits: ValidatedLimits,
        outcome: Outcome,
        by_agent: bool,
    ) -> Self {
        let rows = outcome.report.rows();
        let buffers = summary::BufferHex::of(outcome.returned.as_ref());
        let longest = {
            let x = &outcome.report.exact;
            x.calls
                .log
                .len()
                .max(x.writes.list.len())
                .max(x.exceptions.handlers.len())
                .max(x.registers.gpr.len() + 2)
        };
        Self {
            id,
            target,
            request,
            limits,
            by_agent,
            open: true,
            outcome,
            rows,
            page: Page::Summary,
            tabs: TabControl::with_config(
                format!("vect_emulate_tabs_{id}"),
                TabControlConfig::segmented(),
            ),
            locale: None,
            all: AllRows::new(),
            tables: Default::default(),
            filters: Default::default(),
            idx: (0..longest as u32).map(Ix).collect(),
            mem: memory::MemoryHex::default(),
            buffers,
            raise: true,
        }
    }

    #[cfg(test)]
    pub(super) fn outcome(&self) -> &Outcome {
        &self.outcome
    }

    /// Снимки: открыть вкладку (0 — Сводка, 2 — Память с первой строкой).
    #[cfg(feature = "test-harness")]
    pub(super) fn harness_page(&mut self, page: u8) {
        self.page = match page {
            1 => Page::Calls,
            2 => Page::Memory,
            3 => Page::Exceptions,
            4 => Page::Registers,
            5 => Page::All,
            _ => Page::Summary,
        };
        if self.page == Page::Memory && !self.outcome.report.exact.writes.list.is_empty() {
            self.tables[Table::Writes as usize].select(0);
        }
    }

    fn bits(&self) -> u32 {
        self.target.image.bits()
    }

    /// Нарисовать окно; `current` — вкладка прогона открыта с тем же
    /// образом (можно перейти в листинг).
    pub(super) fn show(
        &mut self,
        ctx: &egui::Context,
        loc: Locale,
        current: bool,
    ) -> Option<ViewAction> {
        let id = ("vect_emulate_result_v1", self.id);
        if std::mem::take(&mut self.raise) {
            egui_window::WindowPanel::bring_to_front(ctx, id);
        }
        let key = if self.by_agent { Key::EmuWinTitleAgent } else { Key::EmuWinTitle };
        let title = loc.t(key).replace("{entry}", &format!("{:#x}", self.request.entry));
        let mut open = self.open;
        let mut action = None;
        tool_window(id, &title, egui_icons::icons::ICON_PLAY_ARROW, &mut open, RESULT_WINDOW, loc)
            .show(ctx, |ui| action = self.body(ui, loc, current));
        self.open = open;
        action
    }

    fn body(&mut self, ui: &mut Ui, loc: Locale, current: bool) -> Option<ViewAction> {
        self.sync_tabs(loc);
        let _ = self.tabs.show(ui);
        if let Some(p) = self.tabs.active().and_then(|id| self.tabs.get(id)) {
            self.page = p.page;
        }
        ui.add_space(4.0);
        match self.page {
            Page::Summary => self.summary(ui, loc, current),
            Page::Calls => self.table(ui, loc, Table::Calls, current),
            Page::Memory => self.memory(ui, loc, current),
            Page::Exceptions => self.table(ui, loc, Table::Exceptions, current),
            Page::Registers => self.table(ui, loc, Table::Registers, current),
            Page::All => {
                self.all_rows(ui, loc);
                None
            }
        }
    }

    /// Лента вкладок — на языке интерфейса, со счётом строк.
    fn sync_tabs(&mut self, loc: Locale) {
        if self.locale == Some(loc) {
            return;
        }
        self.locale = Some(loc);
        self.tabs.theme = crate::theme::tab_theme().clone();
        self.tabs.clear();
        let x = &self.outcome.report.exact;
        let count = |n: usize| (n > 0).then(|| u32::try_from(n).unwrap_or(u32::MAX));
        for (page, key, n) in [
            (Page::Summary, Key::EmuPageSummary, None),
            (Page::Calls, Key::EmuPageCalls, count(x.calls.log.len())),
            (Page::Memory, Key::EmuPageMemory, count(x.writes.list.len())),
            (Page::Exceptions, Key::EmuPageExceptions, count(x.exceptions.handlers.len())),
            (Page::Registers, Key::EmuPageRegisters, None),
            (Page::All, Key::EmuPageAll, None),
        ] {
            let _ = self.tabs.add(PageTab { page, title: loc.t(key).to_owned(), count: n });
        }
        if let Some(id) = self.tabs.find_id(|t| t.page == self.page) {
            self.tabs.set_active(id);
        }
    }

    fn table(
        &mut self,
        ui: &mut Ui,
        loc: Locale,
        table: Table,
        current: bool,
    ) -> Option<ViewAction> {
        let cx = Cx {
            report: &self.outcome.report,
            table,
            loc,
            bits: self.bits(),
            image: &self.target.image,
        };
        let total = cx.len();
        let x = &self.outcome.report.exact;
        let (empty, cut) = match table {
            Table::Calls => {
                (Key::EmuNoCalls, Some((Key::EmuCallsCut, x.calls.log.len(), x.calls.total)))
            }
            Table::Writes => {
                (Key::EmuNoWrites, Some((Key::EmuWritesCut, x.writes.list.len(), x.writes.ranges)))
            }
            Table::Exceptions => (Key::EmuNoExceptions, None),
            Table::Registers => (Key::EmuNoExceptions, None),
        };
        if total == 0 {
            ui.label(RichText::new(loc.t(empty)).color(crate::theme::muted()));
            return None;
        }
        if let Some((key, shown, all)) = cut
            && (shown as u64) < all
        {
            ui.colored_label(
                crate::theme::warn(),
                loc.t(key)
                    .replace("{shown}", &shown.to_string())
                    .replace("{total}", &all.to_string()),
            );
        }
        let slot = table as usize;
        let cols = tables::columns(table, loc, cx.bits);
        let rows = &self.idx[..total];
        let state = &mut self.tables[slot];
        state.set_filter(&crate::vtable::normalize_filter(&self.filters[slot]));
        let shown = state.filtered_len_with(rows, &cx, 0, &cols);
        crate::vtable::filter_bar_counted(
            ui,
            loc,
            loc.t(Key::TableFilterHint),
            &mut self.filters[slot],
            shown,
            total,
        );
        let mut cfg = crate::vtable::table_config();
        cfg.selection = egui_vtable::Selection::Multi;
        let events = egui_vtable::virtual_table_with(
            ui,
            egui::Id::unique(("vect_emulate_table", self.id, slot)),
            rows,
            &cx,
            0,
            &cols,
            &cfg,
            crate::theme::table_theme(),
            state,
        );
        crate::notice::table_events(ui.ctx(), crate::notice::Surface::Emulation, &events);
        let row = events.double_clicked.or(events.activated)?;
        let va = cx.jump_of(*rows.get(row)?)?;
        current.then_some(ViewAction::Jump(va))
    }

    /// Записи: таблица диапазонов и под ней hex всей записанной памяти.
    fn memory(&mut self, ui: &mut Ui, loc: Locale, current: bool) -> Option<ViewAction> {
        let list = &self.outcome.report.exact.writes.list;
        if list.is_empty() {
            return self.table(ui, loc, Table::Writes, current);
        }
        self.mem.ensure(list, loc);
        let table_h = ((ui.available_height() - 40.0) * 0.45).max(140.0);
        let action = ui
            .allocate_ui(egui::vec2(ui.available_width(), table_h), |ui| {
                self.table(ui, loc, Table::Writes, current)
            })
            .inner;
        let list = &self.outcome.report.exact.writes.list;
        let picked = self.tables[Table::Writes as usize].cursor().filter(|i| *i < list.len());
        if picked != self.mem.synced
            && let Some(i) = picked
        {
            self.mem.synced = picked;
            self.mem.go_to(&list[i]);
        }
        ui.separator();
        match self.mem.synced.and_then(|i| list.get(i)) {
            Some(w) => {
                ui.label(memory::caption(loc, w, &self.target.image, self.bits()));
            }
            None => {
                ui.label(RichText::new(loc.t(Key::EmuHexPick)).color(crate::theme::muted()));
            }
        }
        let id = egui::Id::unique(("vect_emulate_hex", self.id));
        let bits = self.bits();
        if let Some(i) = self.mem.show(ui, id, list, bits, loc) {
            let state = &mut self.tables[Table::Writes as usize];
            state.select(i);
            state.scroll_to_row(i);
            self.mem.synced = Some(i);
        }
        action
    }

    fn all_rows(&mut self, ui: &mut Ui, loc: Locale) {
        self.all.ensure(&self.rows);
        let cx = all_rows::Cx { rows: &self.rows, loc };
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.all.hide_zeros, loc.t(Key::EmuHideZeros))
                .tip(loc.t(Key::EmuHideZerosTip));
        });
        self.all.ensure(&self.rows);
        let needle = crate::vtable::normalize_filter(&self.all.filter);
        self.all.state.set_filter(&needle);
        let shown = self.all.state.matched_len_with(&self.all.arena, &cx);
        crate::vtable::filter_bar_counted(
            ui,
            loc,
            loc.t(Key::TableFilterHint),
            &mut self.all.filter,
            shown,
            self.all.arena.len(),
        );
        let mut cfg = crate::vtable::tree_config();
        cfg.selection = egui_vtable::Selection::Multi;
        let events = egui_vtree::virtual_tree_with(
            ui,
            egui::Id::unique(("vect_emulate_rows", self.id)),
            &mut self.all.arena,
            &cx,
            &all_rows::columns(loc),
            &cfg,
            crate::theme::table_theme(),
            &mut self.all.state,
        );
        crate::notice::tree_events(ui.ctx(), crate::notice::Surface::Emulation, &events);
    }

    /// Отчёт текстом: запрос, итог и все строки с ключами — как у CLI.
    pub(super) fn report_text(&self, loc: Locale) -> String {
        let mut out = String::new();
        let r = &self.request;
        let args: Vec<String> = r.args.iter().map(vect_image::emulate::format_argument).collect();
        let _ = writeln!(
            out,
            "emulate {:#x} abi={:?} args=[{}] steps={}",
            r.entry,
            r.abi,
            args.join(", "),
            r.steps
        );
        match &self.outcome.returned {
            Some(Returned { register, value, .. }) => {
                let _ = writeln!(out, "returned {register}={value:#x}");
            }
            None => {
                let stop = &self.outcome.report.exact.stop;
                let _ = writeln!(
                    out,
                    "stopped reason={} ({})",
                    stop.reason(),
                    explain::stop_label(loc, stop)
                );
            }
        }
        let mut section = None;
        for row in &self.rows {
            if section != Some(row.section) {
                section = Some(row.section);
                let _ = writeln!(out, "[{}]", row.section.name());
            }
            let _ = writeln!(out, "  {:<28} {}", row.key, row.value.display());
        }
        out
    }
}

#[cfg(test)]
mod tests;
