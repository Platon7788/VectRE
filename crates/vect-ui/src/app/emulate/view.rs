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
mod tables;

use std::fmt::Write as _;
use std::sync::Arc;

use egui::{RichText, Ui};
use egui_hex::{BytesSource, HexRegions, HexState, NoView};
use egui_tabs::{Badge, TabControl, TabControlConfig, TabItem};
use egui_vtable::TableState;
use vect_image::Image;
use vect_image::emulate::budget::ValidatedLimits;
use vect_image::emulate::report::{Diagnosis, Row};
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
/// Высота hex-просмотра под таблицей записей.
const HEX_HEIGHT: f32 = 150.0;
/// Инструкций, показанных от места остановки.
const STOP_LISTING: usize = 4;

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

/// Байты выбранного записанного диапазона.
#[derive(Default)]
struct HexPreview {
    range: Option<usize>,
    source: Option<BytesSource>,
    state: HexState,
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
    hex: HexPreview,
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
            hex: HexPreview::default(),
            raise: true,
        }
    }

    #[cfg(test)]
    pub(super) fn outcome(&self) -> &Outcome {
        &self.outcome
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

    fn summary(&mut self, ui: &mut Ui, loc: Locale, current: bool) -> Option<ViewAction> {
        let mut action = None;
        egui::ScrollArea::vertical().id_salt(("emu-summary", self.id)).show(ui, |ui| {
            self.banner(ui, loc);
            ui.add_space(6.0);
            if let Some(returned) = &self.outcome.returned {
                return_value(ui, loc, returned, &self.target.image);
            }
            if let Some(at) = self.outcome.report.exact.stop.at() {
                action = action.or(self.stop_place(ui, loc, at, current));
            }
            if let Some(d) = &self.outcome.report.exact.diagnosis {
                action = action.or(diagnosis(ui, loc, d, self.bits()));
            }
            let placeholder = self.outcome.report.exact.calls.placeholder;
            if placeholder > 0 {
                ui.add_space(6.0);
                ui.colored_label(
                    crate::theme::warn(),
                    loc.t(Key::EmuPlaceholderWarn).replace("{n}", &placeholder.to_string()),
                );
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(loc.t(Key::EmuRetry)).on_hover_text(loc.t(Key::EmuRetryTip)).clicked()
                {
                    action = Some(ViewAction::Retry(Retry::Edit));
                }
                if ui.button(loc.t(Key::EmuCopyReport)).clicked() {
                    ui.ctx().copy_text(self.report_text(loc));
                    action = Some(ViewAction::Copied);
                }
            });
        });
        action
    }

    /// Итог крупно, цветом по исходу, и счётчики прогона.
    fn banner(&self, ui: &mut Ui, loc: Locale) {
        let x = &self.outcome.report.exact;
        let (title, color) = match &self.outcome.returned {
            Some(_) => (loc.t(Key::EmuReturnedTitle).to_owned(), crate::theme::ok()),
            None => {
                let why = explain::stop_label(loc, &x.stop);
                let color = match x.stop {
                    vect_image::emulate::Stop::GuestException { .. }
                    | vect_image::emulate::Stop::FastFail { .. } => crate::theme::danger(),
                    _ => crate::theme::warn(),
                };
                (loc.t(Key::EmuStoppedTitle).replace("{why}", &why), color)
            }
        };
        let mut stats = loc
            .t(Key::EmuStats)
            .replace("{steps}", &explain::group(x.steps.total))
            .replace("{calls}", &explain::group(x.calls.total))
            .replace("{bytes}", &explain::group(x.writes.bytes));
        if let Some(t) = &self.outcome.report.timing {
            let ms = t.run.as_secs_f64() * 1000.0;
            stats.push_str(&loc.t(Key::EmuStatsTime).replace("{ms}", &format!("{ms:.1}")));
        }
        egui::Frame::new()
            .stroke(egui::Stroke::new(1.0, color))
            .corner_radius(egui::CornerRadius::same(4))
            .inner_margin(egui::Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(title).strong().size(15.0).color(color));
                ui.label(RichText::new(stats).color(crate::theme::muted()));
            });
    }

    /// Место остановки: адрес, переход в листинг, инструкции от него.
    fn stop_place(&self, ui: &mut Ui, loc: Locale, at: u64, current: bool) -> Option<ViewAction> {
        let mut action = None;
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.strong(loc.t(Key::EmuStopAt).replace("{at}", &format!("{at:#x}")));
            if ui
                .add_enabled(current, egui::Button::new(loc.t(Key::EmuGoTo)).small())
                .on_hover_text(loc.t(Key::EmuGoToTip))
                .clicked()
            {
                action = Some(ViewAction::Jump(at));
            }
        });
        let lines = instructions(&self.target.image, at, STOP_LISTING);
        if !lines.is_empty() {
            egui::Frame::new()
                .fill(ui.visuals().extreme_bg_color)
                .corner_radius(egui::CornerRadius::same(3))
                .inner_margin(egui::Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    for (i, (va, text)) in lines.iter().enumerate() {
                        let line = RichText::new(format!("{va:#010x}  {text}")).monospace();
                        ui.label(if i == 0 {
                            line.strong().color(crate::theme::accent())
                        } else {
                            line
                        });
                    }
                });
        }
        action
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

    /// Записи: таблица диапазонов и байты выбранного в hex.
    fn memory(&mut self, ui: &mut Ui, loc: Locale, current: bool) -> Option<ViewAction> {
        let list_len = self.outcome.report.exact.writes.list.len();
        let table_h = (ui.available_height() - HEX_HEIGHT - 28.0).max(120.0);
        let action = ui
            .allocate_ui(egui::vec2(ui.available_width(), table_h), |ui| {
                self.table(ui, loc, Table::Writes, current)
            })
            .inner;
        if list_len == 0 {
            return action;
        }
        let picked = self.tables[Table::Writes as usize].cursor().filter(|i| *i < list_len);
        if picked != self.hex.range {
            self.hex.range = picked;
            self.hex.source = picked.and_then(|i| {
                let w = self.outcome.report.exact.writes.list.get(i)?;
                Some(BytesSource::new(w.bytes.clone(), w.va))
            });
            self.hex.state = HexState::default();
        }
        ui.separator();
        let (Some(i), Some(source)) = (self.hex.range, &self.hex.source) else {
            ui.label(RichText::new(loc.t(Key::EmuHexPick)).color(crate::theme::muted()));
            return action;
        };
        if let Some(w) = self.outcome.report.exact.writes.list.get(i) {
            ui.label(
                RichText::new(
                    loc.t(Key::EmuHexCaption)
                        .replace("{va}", &format!("{:#x}", w.va))
                        .replace("{shown}", &w.bytes.len().to_string())
                        .replace("{len}", &w.len.to_string()),
                )
                .color(crate::theme::muted()),
            );
        }
        let cfg = crate::hex_pane::config(u8::try_from(self.bits()).unwrap_or(64), loc);
        ui.allocate_ui(egui::vec2(ui.available_width(), HEX_HEIGHT), |ui| {
            let _ = egui_hex::hex_view(
                ui,
                egui::Id::unique(("vect_emulate_hex", self.id)),
                source,
                &HexRegions::default(),
                &cfg,
                crate::theme::hex_theme(),
                &egui_hex::KeyMap::default(),
                &mut self.hex.state,
                &NoView,
            );
        });
        action
    }

    fn all_rows(&mut self, ui: &mut Ui, loc: Locale) {
        self.all.ensure(&self.rows);
        let cx = all_rows::Cx { rows: &self.rows, loc };
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.all.hide_zeros, loc.t(Key::EmuHideZeros))
                .on_hover_text(loc.t(Key::EmuHideZerosTip));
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

/// Значение возврата в нескольких видах.
fn return_value(ui: &mut Ui, loc: Locale, returned: &Returned, image: &Arc<Image>) {
    let v = returned.value;
    let bits = image.bits();
    egui::Grid::new(("emu-return", v)).num_columns(2).spacing([16.0, 2.0]).show(ui, |ui| {
        let mut row = |label: &str, text: String| {
            ui.label(RichText::new(label).color(crate::theme::muted()));
            ui.monospace(text);
            ui.end_row();
        };
        row(returned.register, format!("{v:#x}"));
        row(loc.t(Key::EmuValueUnsigned), v.to_string());
        let signed = if bits == 32 { i64::from(v as u32 as i32) } else { v as i64 };
        if signed < 0 {
            row(loc.t(Key::EmuValueSigned), signed.to_string());
        }
        if v <= 1 {
            row(loc.t(Key::EmuValueBool), (v == 1).to_string());
        }
        if let Some(section) = image.sections().iter().find(|s| s.contains(v)) {
            row(loc.t(Key::EmuValuePointer), format!("{}+{:#x}", section.name, v - section.start));
            if let Some(text) = image.bytes_at(v, 96).and_then(|b| printable(&b)) {
                row(loc.t(Key::EmuValueText), format!("\"{text}\""));
            }
        }
    });
    for buffer in &returned.buffers {
        ui.add_space(4.0);
        ui.label(
            loc.t(Key::EmuBufferLine)
                .replace("{n}", &buffer.argument.to_string())
                .replace("{len}", &buffer.len.to_string()),
        );
        let mut hex = String::new();
        for (i, byte) in buffer.bytes.iter().take(64).enumerate() {
            if i > 0 && i % 16 == 0 {
                hex.push('\n');
            }
            let _ = write!(hex, "{byte:02x} ");
        }
        ui.monospace(hex.trim_end());
    }
}

/// ASCII-строка с начала байтов, от четырёх символов до нуля.
fn printable(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|b| *b == 0)?;
    let text = &bytes[..end];
    (text.len() >= 4 && text.iter().all(|b| *b == b' ' || b.is_ascii_graphic()))
        .then(|| text.iter().map(|&b| char::from(b)).collect())
}

/// До `n` инструкций образа от `at`: адрес и текст.
fn instructions(image: &Image, at: u64, n: usize) -> Vec<(u64, String)> {
    let Ok(disasm) = vect_disasm::Disassembler::new(image.bits()) else { return Vec::new() };
    let mut out = Vec::new();
    let mut va = at;
    while out.len() < n {
        let Some(bytes) = image.bytes_at(va, disasm.max_insn_len()) else { break };
        let decoded = disasm.decode_at(&bytes, va);
        if decoded.len == 0 {
            break;
        }
        out.push((va, decoded.text.to_string()));
        va += u64::from(decoded.len);
    }
    out
}

/// Причина, её достоверность и подсказки с кнопками.
fn diagnosis(ui: &mut Ui, loc: Locale, d: &Diagnosis, bits: u32) -> Option<ViewAction> {
    let mut action = None;
    ui.add_space(8.0);
    ui.strong(loc.t(Key::EmuWhy));
    let (text, certain) = explain::cause_text(loc, &d.cause, bits);
    ui.horizontal_wrapped(|ui| {
        ui.label(text);
        if let Some(certain) = certain {
            let (label, tip, color) = if certain {
                (Key::EmuFact, Key::EmuFactTip, crate::theme::ok())
            } else {
                (Key::EmuInferred, Key::EmuInferredTip, crate::theme::warn())
            };
            ui.label(RichText::new(loc.t(label)).small().color(color)).on_hover_text(loc.t(tip));
        }
    });
    if d.hints.is_empty() {
        return None;
    }
    ui.add_space(6.0);
    ui.strong(loc.t(Key::EmuWhatNext));
    for hint in &d.hints {
        let (text, button) = explain::hint(loc, *hint, bits);
        ui.horizontal_wrapped(|ui| {
            if !text.is_empty() {
                ui.label(text);
            }
            if let Some((label, retry)) = button
                && ui.button(label).clicked()
            {
                action = Some(ViewAction::Retry(retry));
            }
        });
    }
    action
}

#[cfg(test)]
mod tests;
