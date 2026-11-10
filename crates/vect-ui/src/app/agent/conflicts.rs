//! MCP-2 → UI-4 (UIB-6): «Конфликты» в панели агентов — элементы, которые
//! за сеанс правили ≥ 2 происхождения, — таблицей `egui-vtable`: все строки
//! (виртуально, прокрутка внутри), сортировка, фильтр со счётом «N из M»,
//! копирование крейта с пределом, «Перейти» — ссылкой-действием в строке
//! (`CellKind::ActionLink`, недоступна, пока образ закрыт), двойным кликом
//! или Enter. До UI-4 — первые 50 строк метками без пометки, что их
//! больше.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui_vtable::{Align, CellKind, CellStyle, ColumnDef, TableRowCtx, TableState};

use crate::i18n::{Key, Locale};

/// Видимых строк без прокрутки (дальше — прокрутка внутри таблицы).
const VISIBLE_ROWS: usize = 8;

const COL_IMAGE: usize = 0;
const COL_ADDR: usize = 1;
const COL_WHAT: usize = 2;
const COL_LAST: usize = 3;
const COL_WHO: usize = 4;
const COL_GO: usize = 5;

/// Строка «Конфликтов».
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConflictRow {
    pub image_id: u64,
    pub image: String,
    pub addr: u64,
    pub what: Key,
    /// Последнее значение.
    pub last: String,
    /// Происхождения по порядку первой правки.
    pub who: String,
    /// Вкладка образа открыта: «Перейти» доступна.
    pub open: bool,
}

/// Состояние таблицы (живёт в полосе агента).
#[derive(Debug, Default)]
pub(crate) struct ConflictsView {
    table: TableState,
    filter: String,
    rows: Vec<ConflictRow>,
    version: u64,
}

impl ConflictsView {
    /// Новые строки кадра; версия меняется, только если они другие.
    pub(crate) fn set(&mut self, rows: Vec<ConflictRow>) {
        if rows != self.rows {
            self.rows = rows;
            self.version = self.version.wrapping_add(1);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

struct Cx {
    loc: Locale,
}

impl TableRowCtx<Cx> for ConflictRow {
    fn cell(&self, cx: &Cx, col: usize, out: &mut String) {
        out.clear();
        match col {
            COL_IMAGE => out.push_str(&self.image),
            COL_ADDR => {
                let _ = write!(out, "{:#x}", self.addr);
            }
            COL_WHAT => out.push_str(cx.loc.t(self.what)),
            COL_LAST => out.push_str(&self.last),
            COL_WHO => out.push_str(&self.who),
            COL_GO => out.push_str(cx.loc.t(Key::AgentGo)),
            _ => {}
        }
    }

    fn cell_kind(&self, _cx: &Cx, col: usize) -> CellKind {
        if col == COL_GO { CellKind::ActionLink } else { CellKind::Text }
    }

    fn cell_enabled(&self, _cx: &Cx, col: usize) -> bool {
        col != COL_GO || self.open
    }

    fn cell_style(&self, _cx: &Cx, col: usize) -> Option<CellStyle> {
        matches!(col, COL_IMAGE | COL_ADDR | COL_WHAT).then(crate::vtable::dim_cell).flatten()
    }

    fn compare(&self, cx: &Cx, other: &Self, col: usize) -> Ordering {
        let o = match col {
            COL_ADDR => self.addr.cmp(&other.addr),
            _ => {
                let (mut a, mut b) = (String::new(), String::new());
                self.cell(cx, col, &mut a);
                other.cell(cx, col, &mut b);
                a.cmp(&b)
            }
        };
        o.then_with(|| (self.image_id, self.addr).cmp(&(other.image_id, other.addr)))
    }

    fn matches(&self, cx: &Cx, needle: &str) -> bool {
        let mut cell = String::new();
        [COL_IMAGE, COL_ADDR, COL_WHAT, COL_LAST, COL_WHO].iter().any(|&c| {
            self.cell(cx, c, &mut cell);
            crate::vtable::filter_matches(&cell, needle)
        })
    }

    fn key(&self, _cx: &Cx) -> Option<u64> {
        Some(self.image_id.rotate_left(32) ^ self.addr ^ (self.what as u64).rotate_left(48))
    }

    fn hover_text(&self, _cx: &Cx, col: usize) -> Option<String> {
        (col == COL_LAST && self.last.chars().count() > 24).then(|| self.last.clone())
    }
}

fn columns(loc: Locale) -> [ColumnDef; 6] {
    [
        ColumnDef::new(loc.t(Key::ConflictColImage)).min(96.0).sortable(true),
        ColumnDef::new(loc.t(Key::ColAddr))
            .min(124.0)
            .mono(true)
            .align(Align::Right)
            .sortable(true),
        ColumnDef::new(loc.t(Key::ColKind)).min(60.0).sortable(true),
        ColumnDef::new(loc.t(Key::ConflictColLast)).stretch(1.0).min(80.0).sortable(true),
        ColumnDef::new(loc.t(Key::ConflictColWho)).stretch(1.0).min(80.0).sortable(true),
        ColumnDef::new("").fixed(64.0).hideable(false),
    ]
}

/// Таблица «Конфликтов»; возвращает `(образ, адрес)` для перехода.
pub(crate) fn table(
    ui: &mut egui::Ui,
    view: &mut ConflictsView,
    loc: Locale,
) -> Option<(u64, u64)> {
    let cx = Cx { loc };
    let cols = columns(loc);
    let needle = crate::vtable::normalize_filter(&view.filter);
    view.table.set_filter(&needle);
    let shown = view.table.filtered_len_with(&view.rows, &cx, view.version, &cols);
    crate::vtable::filter_bar_counted(
        ui,
        loc,
        loc.t(Key::TableFilterHint),
        &mut view.filter,
        shown,
        view.rows.len(),
    );
    let mut cfg = crate::vtable::table_config();
    cfg.selection = egui_vtable::Selection::Multi;
    let h = cfg.row_h * (shown.clamp(1, VISIBLE_ROWS) as f32 + 1.0) + 4.0;
    let theme = crate::theme::table_theme();
    let events = ui
        .allocate_ui(egui::vec2(ui.available_width(), h), |ui| {
            ui.set_min_height(h);
            egui_vtable::virtual_table_with(
                ui,
                egui::Id::unique("vect_agents_conflicts"),
                &view.rows,
                &cx,
                view.version,
                &cols,
                &cfg,
                theme,
                &mut view.table,
            )
        })
        .inner;
    crate::notice::table_events(ui.ctx(), crate::notice::Surface::Conflicts, &events);
    let go = events
        .cell_clicked
        .filter(|(_, c)| *c == COL_GO)
        .map(|(r, _)| r)
        .or(events.double_clicked)
        .or(events.activated)?;
    view.rows.get(go).filter(|r| r.open).map(|r| (r.image_id, r.addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(i: u64) -> ConflictRow {
        ConflictRow {
            image_id: 1,
            image: "a.dll".into(),
            addr: 0x1000 + i,
            what: Key::ConflictName,
            last: format!("name_{i}"),
            who: "you, agent:claude".into(),
            open: i.is_multiple_of(2),
        }
    }

    /// Больше 50 конфликтов — все строки в таблице (прокрутка), фильтр
    /// считает их; та же выборка не меняет версию.
    #[test]
    fn more_than_fifty_conflicts_are_all_rows() {
        let mut v = ConflictsView::default();
        v.set((0..120).map(row).collect());
        assert_eq!(v.rows.len(), 120);
        let ver = v.version;
        v.set((0..120).map(row).collect());
        assert_eq!(v.version, ver);
        let cx = Cx { loc: Locale::En };
        v.table.set_filter("name_11");
        let n = v.table.filtered_len_with(&v.rows, &cx, v.version, &columns(Locale::En));
        assert_eq!(n, 11, "name_11 and name_110..=119");
        assert!(v.rows[0].cell_enabled(&cx, COL_GO) && !v.rows[1].cell_enabled(&cx, COL_GO));
        assert!(v.rows[1].cell_enabled(&cx, COL_ADDR), "only Go waits for the image");
    }
}
