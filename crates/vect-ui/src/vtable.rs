//! Таблицы: Сегменты и Функции — на [`egui_vtable::virtual_table`] (строки
//! отдают ячейки через [`TableRow`], индекс фильтра/сортировки кэширует сам
//! виджет); Импорты / Экспорты / Типы / Hex — пока на
//! [`egui_extras::TableBuilder`] с индексами из `filter_sort_*` (A8b).
//! Никогда — по виджету на символ.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui::{Align, Color32, Layout, Margin, RichText, Sense, Ui};
use egui_material_icons::icons::{ICON_ARROW_DROP_DOWN, ICON_ARROW_DROP_UP, ICON_SEARCH};
use egui_vtable::{
    Borders, CellStyle, ColumnDef, Selection, TableConfig, TableRow, TableState, TableTheme,
};

use crate::i18n::{Key, Locale};
use crate::sample_probe::SectionInfo;
use crate::theme::muted;
use crate::view::{ExportRow, FunctionRow, ImportRow, TypeRow};

/// Column index + direction. Clicking the same column flips direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortSpec {
    pub col: u8,
    pub asc: bool,
}

impl SortSpec {
    #[must_use]
    pub const fn new(col: u8, asc: bool) -> Self {
        Self { col, asc }
    }

    pub fn toggle(&mut self, col: u8) {
        if self.col == col {
            self.asc = !self.asc;
        } else {
            self.col = col;
            self.asc = true;
        }
    }
}

/// Case-insensitive substring match (ASCII-aware, no per-row allocation beyond
/// the needle).
#[must_use]
pub fn filter_matches(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    hay.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
}

/// Lowercase the filter once per frame.
#[must_use]
pub fn normalize_filter(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Высота строки таблиц на `virtual_table` (Сегменты / Функции): умолчание
/// `egui-vtable`, как в демо владельца; шапка виджета той же высоты.
pub const VT_ROW_H: f32 = 20.0;
/// Высота строки и заголовка оставшихся `TableBuilder`-таблиц (Импорты /
/// Экспорты / Типы / Hex) — прежний ритм до их переезда (A8b).
pub const ROW_H: f32 = 22.0;
pub const HEADER_H: f32 = 22.0;
/// Ширина полосы прокрутки таблиц и её отступ от содержимого.
pub const TABLE_BAR_W: f32 = 8.0;
pub const TABLE_BAR_INNER: f32 = 2.0;

/// Общий стиль таблиц (Секции / Функции / Импорты / Экспорты / Типы):
/// без зебры, выбранная строка — акцентная заливка, hover — мягкая, строки
/// без вертикальных зазоров. Полоса прокрутки — не плавающая: она забирает
/// свою полосу справа (`ScrollStyle::floating = false`), а не ложится поверх
/// последней колонки; `TableBuilder` вычитает её ширину из доступной всегда,
/// так что без полосы справа остаётся пустая полоска той же ширины.
///
/// Радиус захвата рёбер — обратно к умолчанию egui: каркас ставит его в
/// ширину зазора сплиттеров (10), а `egui_extras` тем же полем расширяет
/// ручки колонок (`table.rs`: `line_rect.expand(resize_grab_radius_side)`) —
/// 20 px мёртвой полосы на каждой границе колонок съедали клик по строке.
/// Стиль у `Ui` copy-on-write: панели-сплиттеры читают стиль родителя и
/// остаются при своих 10.
pub fn table_style(ui: &mut Ui) {
    ui.style_mut().interaction.resize_grab_radius_side =
        egui::style::Interaction::default().resize_grab_radius_side;
    let v = ui.visuals_mut();
    v.selection.bg_fill = Color32::from_rgba_unmultiplied(
        crate::theme::accent().r(),
        crate::theme::accent().g(),
        crate::theme::accent().b(),
        70,
    );
    v.selection.stroke = egui::Stroke::NONE;
    v.widgets.hovered.weak_bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 10);
    v.widgets.hovered.bg_stroke = egui::Stroke::NONE;
    v.widgets.active.bg_stroke = egui::Stroke::NONE;
    let sp = ui.spacing_mut();
    sp.item_spacing.y = 0.0;
    sp.scroll.floating = false;
    sp.scroll.bar_width = TABLE_BAR_W;
    sp.scroll.bar_inner_margin = TABLE_BAR_INNER;
    sp.scroll.bar_outer_margin = 0.0;
}

/// Sortable header label: капитель, приглушённо; стрелка сортировки —
/// иконка, не символ. `spec` is updated when the header is clicked.
pub fn sort_header(ui: &mut Ui, label: &str, spec: &mut SortSpec, col: u8) {
    let resp = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            let text = ui.add(
                egui::Label::new(RichText::new(label).size(10.5).color(muted()).strong())
                    .sense(Sense::click()),
            );
            let mut resp = text;
            if spec.col == col {
                let icon = if spec.asc { ICON_ARROW_DROP_UP } else { ICON_ARROW_DROP_DOWN };
                let arrow = ui.add(
                    egui::Label::new(
                        RichText::new(icon.codepoint)
                            .font(egui::FontId::new(14.0, icon.font_family()))
                            .color(muted()),
                    )
                    .sense(Sense::click()),
                );
                resp = resp.union(arrow);
            }
            resp
        })
        .inner;
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.clicked() {
        spec.toggle(col);
    }
}

/// Колонки Функций: Имя | Старт | Длина.
pub const FN_COL_NAME: usize = 0;
pub const FN_COL_START: usize = 1;
pub const FN_COL_LENGTH: usize = 2;
/// Колонки Сегментов: Имя | Старт.
pub const SEG_COL_NAME: usize = 0;
pub const SEG_COL_START: usize = 1;

/// Отступ текста ячейки и место под стрелку сортировки в заголовке — как у
/// `egui-vtable` (`CELL_PAD_X`, `arrow_w`; в крейте они приватные).
const CELL_PAD_X: f32 = 6.0;
const SORT_ARROW_W: f32 = 12.0;

/// Ширина колонки под `digits` hex-цифр моноширинным шрифтом темы. `Auto` у
/// `egui-vtable` меряет только подпись заголовка, а VA шире неё — колонка
/// получает эту ширину как минимум.
fn hex_column_width(ui: &Ui, theme: &TableTheme, digits: usize) -> f32 {
    let glyph = ui.ctx().fonts_mut(|f| f.glyph_width(&theme.font_mono, '0'));
    glyph * digits as f32 + 2.0 * CELL_PAD_X + SORT_ARROW_W
}

/// Колонка VA/чисел: моноширинная, вправо, не уже `digits` цифр.
fn hex_column(ui: &Ui, theme: &TableTheme, name: &str, digits: usize) -> ColumnDef {
    ColumnDef::new(name)
        .align(egui_vtable::Align::Right)
        .mono(true)
        .min(hex_column_width(ui, theme, digits))
        .hideable(false)
}

/// Колонки Сегментов: Имя тянется, Старт — по разрядности образа. Порядок
/// секций — порядок в образе: заголовки без сортировки.
pub fn segment_columns(ui: &Ui, theme: &TableTheme, loc: Locale, bits: u32) -> [ColumnDef; 2] {
    [
        ColumnDef::new(loc.t(Key::ColName)).stretch(1.0).min(80.0).sortable(false).hideable(false),
        hex_column(ui, theme, loc.t(Key::ColStart), crate::shell::va_digits(bits)).sortable(false),
    ]
}

/// Колонки Функций: Имя тянется (не уже 140 — в узкой панели она
/// схлопывалась в ноль), Старт — по разрядности образа, Длина — до шести
/// hex-цифр; сортировка по любой.
pub fn function_columns(ui: &Ui, theme: &TableTheme, loc: Locale, bits: u32) -> [ColumnDef; 3] {
    [
        ColumnDef::new(loc.t(Key::ColName)).stretch(1.0).min(140.0).hideable(false),
        hex_column(ui, theme, loc.t(Key::ColStart), crate::shell::va_digits(bits)),
        hex_column(ui, theme, loc.t(Key::ColLength), 6),
    ]
}

/// Конфиг таблиц Сегментов и Функций: без внешней рамки (она у `pane_box`),
/// линии между строками, одиночное выделение, клавиатура и Ctrl+C.
/// Follow-newest выключен: список функций растёт во время discovery, и
/// таблица не должна уезжать к последней строке. Крейт живой — новые поля
/// берём из `Default`, а не ломаем сборку.
#[must_use]
pub fn table_config() -> TableConfig {
    TableConfig {
        row_h: VT_ROW_H,
        borders: Borders { outer: false, inner_h: true, inner_v: false },
        selection: Selection::Single,
        auto_scroll_on_append: false,
        // header, resizable, hover, keyboard_nav, copy_to_clipboard = true;
        // row_bg, text_editable = false — как в `Default`.
        ..TableConfig::default()
    }
}

/// Ключ версии строк Функций для `virtual_table`: версия списка, а при
/// сортировке по Длине — ещё и версия длин (снимки заполняют их по одной);
/// в других сортировках заполнение длин индекс не трогает — иначе автоанализ
/// x86-образа пересортировывал бы таблицу каждый кадр (A3).
#[must_use]
pub fn functions_rows_version(
    functions_version: u64,
    len_version: u64,
    sort: Option<(usize, bool)>,
) -> u64 {
    match sort {
        Some((FN_COL_LENGTH, _)) => functions_version ^ (len_version << 32),
        _ => functions_version,
    }
}

/// Порядок строк без учёта регистра ASCII — без аллокаций на сравнение.
fn cmp_ignore_ascii_case(a: &str, b: &str) -> Ordering {
    a.bytes().map(|c| c.to_ascii_lowercase()).cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

/// Ячейки чисел — приглушённые, имя — цветом темы.
fn dim_cell() -> Option<CellStyle> {
    Some(CellStyle { bg: None, fg: Some(muted()) })
}

impl TableRow for FunctionRow {
    fn cell(&self, col: usize, out: &mut String) {
        out.clear();
        match col {
            FN_COL_NAME => out.push_str(&self.name),
            FN_COL_START => {
                let _ = write!(out, "{:0w$X}", self.addr, w = crate::shell::va_digits(self.bits));
            }
            FN_COL_LENGTH => match self.len {
                Some(len) => {
                    let _ = write!(out, "{len:X}");
                }
                None => out.push('—'),
            },
            _ => {}
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        if col == FN_COL_NAME { None } else { dim_cell() }
    }

    /// Ничьи — по адресу, чтобы порядок не зависел от того, как пришёл список.
    /// Длина: неизвестные (`None`) — после известных; направление
    /// `compare` не знает, и по убыванию виджет переворачивает порядок
    /// целиком — неизвестные оказываются первыми. Принятое отклонение, пока
    /// крейт не даст `compare` с направлением / `nulls_last`
    /// (`../egui-custom-mods/docs/VECTRE-FEEDBACK.md`).
    fn compare(&self, other: &Self, col: usize) -> Ordering {
        let by_addr = self.addr.cmp(&other.addr);
        match col {
            FN_COL_NAME => cmp_ignore_ascii_case(&self.name, &other.name).then(by_addr),
            FN_COL_LENGTH => match (self.len, other.len) {
                (Some(a), Some(b)) => a.cmp(&b).then(by_addr),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => by_addr,
            },
            _ => by_addr,
        }
    }

    /// `needle` — уже [`normalize_filter`]. Имя, hex VA или hex RVA; сегмент
    /// в таблице не показывается — по нему не ищут.
    fn matches(&self, needle: &str) -> bool {
        filter_matches(&self.name, needle)
            || filter_matches(&format!("{:x}", self.addr), needle)
            || filter_matches(&format!("{:x}", self.rva), needle)
    }
}

/// Строка таблицы Сегментов: секция пробы и разрядность образа для VA.
/// Секций мало — строки собираются на кадр из ссылок.
pub struct SegmentRow<'a> {
    pub section: &'a SectionInfo,
    pub bits: u32,
}

/// Есть ли у секции адреса: заголовочные «секции» дампа их не имеют — у
/// такой строки нет VA и перехода.
#[must_use]
pub fn section_has_va(section: &SectionInfo) -> bool {
    section.start != 0 || section.end != 0
}

impl TableRow for SegmentRow<'_> {
    fn cell(&self, col: usize, out: &mut String) {
        out.clear();
        match col {
            SEG_COL_NAME => out.push_str(&self.section.name),
            SEG_COL_START if section_has_va(self.section) => {
                let _ = write!(
                    out,
                    "{:0w$X}",
                    self.section.start,
                    w = crate::shell::va_digits(self.bits)
                );
            }
            SEG_COL_START => out.push('—'),
            _ => {}
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        if col == SEG_COL_NAME { None } else { dim_cell() }
    }

    fn compare(&self, other: &Self, col: usize) -> Ordering {
        match col {
            SEG_COL_NAME => cmp_ignore_ascii_case(&self.section.name, &other.section.name),
            _ => self.section.start.cmp(&other.section.start),
        }
    }

    fn matches(&self, needle: &str) -> bool {
        filter_matches(&self.section.name, needle)
    }
}

/// Таблицы левой колонки одного образа: сортировка, прокрутка, выделение и
/// ширины колонок — свои у каждой вкладки; закрытие вкладки их отпускает.
pub struct ImageTables {
    pub segments: TableState,
    pub functions: TableState,
    /// Позиция листинга, под которую уже подведено выделение Сегментов —
    /// подводится при смене, не каждый кадр (иначе стрелки в таблице не
    /// работали бы).
    pub synced_pos: Option<u64>,
    /// Функция, под которую уже подведено выделение Функций
    /// (`replace_selection` + `scroll_to_row` — только при смене выбора).
    pub synced_rva: Option<u64>,
    /// `(версия строк, фильтр) → сколько строк прошло фильтр` — подсказка
    /// `shown / total`; виджет свой индекс наружу не отдаёт.
    shown: Option<(u64, String, usize)>,
}

impl Default for ImageTables {
    fn default() -> Self {
        let mut functions = TableState::new();
        // По умолчанию — по старту, как до A8.
        functions.set_sort(Some((FN_COL_START, true)));
        Self {
            segments: TableState::new(),
            functions,
            synced_pos: None,
            synced_rva: None,
            shown: None,
        }
    }
}

impl ImageTables {
    /// Сколько строк Функций проходит `filter` (уже нормализованный): без
    /// фильтра — все; иначе считается один раз на `(rows_version, filter)`.
    pub fn shown_count(&mut self, rows: &[FunctionRow], rows_version: u64, filter: &str) -> usize {
        if filter.is_empty() {
            return rows.len();
        }
        if let Some((version, cached, n)) = &self.shown
            && *version == rows_version
            && cached == filter
        {
            return *n;
        }
        let n = rows.iter().filter(|r| r.matches(filter)).count();
        self.shown = Some((rows_version, filter.to_owned(), n));
        n
    }
}

/// IDA-style bottom filter of the floating tool windows (Imports / Exports /
/// Types): magnifying glass + live field + `shown / total`.
pub fn filter_bar_counted(
    ui: &mut Ui,
    hint: &str,
    filter: &mut String,
    shown: usize,
    total: usize,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.label(
            RichText::new(ICON_SEARCH.codepoint)
                .font(egui::FontId::new(14.0, ICON_SEARCH.font_family()))
                .color(muted()),
        );
        let count = format!("{shown} / {total}");
        let count_w = 72.0;
        let edit_w = (ui.available_width() - count_w).max(72.0);
        ui.add(egui::TextEdit::singleline(filter).hint_text(hint).desired_width(edit_w));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(count).size(11.0).color(muted()));
        });
    });
}

/// Отступ поля фильтра от рамки блока.
const FILTER_PAD: i8 = 4;
/// Место под лупу справа внутри поля: текст под неё не заходит.
const FILTER_ICON_W: i8 = 20;

/// Поле фильтра по макету: на всю ширину блока, лупа — справа **внутри**
/// поля (поверх `TextEdit`, по правому краю его rect). Счётчика в строке нет —
/// он в заголовке блока; `shown / total` вызывающий вешает подсказкой на
/// возвращённый ответ, когда фильтр активен.
pub fn filter_bar(ui: &mut Ui, hint: &str, filter: &mut String) -> egui::Response {
    egui::Frame::NONE
        .inner_margin(Margin::same(FILTER_PAD))
        .show(ui, |ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(filter)
                    .hint_text(hint)
                    .desired_width(ui.available_width())
                    .margin(Margin { left: 4, right: FILTER_ICON_W, top: 2, bottom: 2 }),
            );
            let rect = resp.rect;
            ui.painter_at(rect).text(
                egui::pos2(rect.right() - 5.0, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                ICON_SEARCH.codepoint,
                egui::FontId::new(13.0, ICON_SEARCH.font_family()),
                muted(),
            );
            resp
        })
        .inner
}

/// Visible row in a grouped Imports table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportVis {
    Group { library: String, count: usize },
    Item(usize),
}

/// Filter + sort + group imports. `shown` is the number of matching **items**.
#[must_use]
pub fn flatten_imports(
    rows: &[ImportRow],
    filter: &str,
    sort: SortSpec,
    collapsed: &std::collections::HashSet<String>,
) -> (Vec<ImportVis>, usize) {
    let needle = normalize_filter(filter);
    let mut idxs: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || filter_matches(&r.name, &needle)
                || filter_matches(&r.library, &needle)
                || filter_matches(&format!("{:x}", r.iat_addr), &needle)
                || filter_matches(&format!("{:X}", r.iat_addr), &needle)
                || r.ordinal.is_some_and(|o| o.to_string().contains(&needle))
        })
        .map(|(i, _)| i)
        .collect();

    idxs.sort_by(|&a, &b| cmp_import(&rows[a], &rows[b], sort));

    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for i in idxs {
        let lib = rows[i].library.clone();
        match groups.iter_mut().find(|(name, _)| name.eq_ignore_ascii_case(&lib)) {
            Some((_, items)) => items.push(i),
            None => groups.push((lib, vec![i])),
        }
    }
    groups.sort_by(|(a, ai), (b, bi)| match sort.col {
        3 => cmp_str(a, b, sort.asc),
        0 => {
            let aa = ai.first().map(|&i| rows[i].iat_addr).unwrap_or(0);
            let bb = bi.first().map(|&i| rows[i].iat_addr).unwrap_or(0);
            cmp_ord(&aa, &bb, sort.asc)
        }
        _ => cmp_str(a, b, true),
    });

    let shown = groups.iter().map(|(_, items)| items.len()).sum();
    let mut out = Vec::with_capacity(shown + groups.len());
    for (lib, items) in groups {
        let count = items.len();
        let expanded = !collapsed.contains(&lib) || !needle.is_empty();
        out.push(ImportVis::Group { library: lib, count });
        if expanded {
            for i in items {
                out.push(ImportVis::Item(i));
            }
        }
    }
    (out, shown)
}

fn cmp_import(a: &ImportRow, b: &ImportRow, sort: SortSpec) -> std::cmp::Ordering {
    let ord = match sort.col {
        0 => a.iat_addr.cmp(&b.iat_addr),
        1 => a.ordinal.unwrap_or(u16::MAX).cmp(&b.ordinal.unwrap_or(u16::MAX)),
        2 => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
        3 => a.library.to_ascii_lowercase().cmp(&b.library.to_ascii_lowercase()),
        _ => a.iat_addr.cmp(&b.iat_addr),
    };
    if sort.asc { ord } else { ord.reverse() }
}

/// Filtered + sorted export indices.
#[must_use]
pub fn filter_sort_exports(rows: &[ExportRow], filter: &str, sort: SortSpec) -> Vec<usize> {
    let needle = normalize_filter(filter);
    let mut idxs: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || filter_matches(&r.name, &needle)
                || filter_matches(&format!("{:x}", r.addr), &needle)
                || filter_matches(&format!("{:X}", r.addr), &needle)
                || r.ordinal.to_string().contains(&needle)
                || (r.is_entry && filter_matches("main entry", &needle))
        })
        .map(|(i, _)| i)
        .collect();
    idxs.sort_by(|&a, &b| {
        let ord = match sort.col {
            0 => rows[a].name.to_ascii_lowercase().cmp(&rows[b].name.to_ascii_lowercase()),
            1 => rows[a].addr.cmp(&rows[b].addr),
            2 => {
                let ka = if rows[a].is_entry { (0, 0) } else { (1, rows[a].ordinal) };
                let kb = if rows[b].is_entry { (0, 0) } else { (1, rows[b].ordinal) };
                ka.cmp(&kb)
            }
            _ => rows[a].addr.cmp(&rows[b].addr),
        };
        if sort.asc { ord } else { ord.reverse() }
    });
    idxs
}

/// Filtered + sorted local-type indices (Name / Size).
#[must_use]
pub fn filter_sort_types(rows: &[TypeRow], filter: &str, sort: SortSpec) -> Vec<usize> {
    let needle = normalize_filter(filter);
    let mut idxs: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || filter_matches(&r.name, &needle)
                || filter_matches(&format!("{:x}", r.size), &needle)
                || filter_matches(&format!("{:X}", r.size), &needle)
        })
        .map(|(i, _)| i)
        .collect();
    idxs.sort_by(|&a, &b| {
        let ord = match sort.col {
            0 => rows[a].name.to_ascii_lowercase().cmp(&rows[b].name.to_ascii_lowercase()),
            1 => rows[a].size.cmp(&rows[b].size),
            _ => rows[a].name.cmp(&rows[b].name),
        };
        if sort.asc { ord } else { ord.reverse() }
    });
    idxs
}

fn cmp_str(a: &str, b: &str, asc: bool) -> std::cmp::Ordering {
    let ord = a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase());
    if asc { ord } else { ord.reverse() }
}

fn cmp_ord<T: Ord>(a: &T, b: &T, asc: bool) -> std::cmp::Ordering {
    let ord = a.cmp(b);
    if asc { ord } else { ord.reverse() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::LocalTypeKind;

    fn imp(addr: u64, name: &str, lib: &str, ord: Option<u16>) -> ImportRow {
        ImportRow { iat_addr: addr, ordinal: ord, name: name.into(), library: lib.into() }
    }

    fn exp(name: &str, addr: u64, ordinal: u16, is_entry: bool) -> ExportRow {
        ExportRow { name: name.into(), addr, ordinal, is_entry }
    }

    fn frow(name: &str, seg: &str, rva: u64, len: Option<u64>) -> crate::view::FunctionRow {
        crate::view::FunctionRow::folded(0x1_4000_0000 + rva, 0x1_4000_0000, Some(name), None, None)
            .with_place(seg, len)
    }

    /// Порядок строк по колонке `col` через `TableRow::compare` — так, как
    /// `egui-vtable` строит индекс (по возрастанию, ничьи — по исходному
    /// номеру).
    fn order_by<R: TableRow>(rows: &[R], col: usize) -> Vec<usize> {
        let mut idxs: Vec<usize> = (0..rows.len()).collect();
        idxs.sort_by(|&a, &b| rows[a].compare(&rows[b], col).then(a.cmp(&b)));
        idxs
    }

    #[test]
    fn function_rows_sort_by_length_with_unknown_last() {
        // Колонки Функций: Имя (без регистра) | Старт (по адресу) | Длина —
        // известные по возрастанию, `None` в конце. Направление задаёт
        // виджет, переворачивая порядок целиком.
        let rows = vec![
            frow("b", ".text", 0x2000, Some(0x40)),
            frow("A", ".text", 0x1000, None),
            frow("c", ".aaz2", 0x9000, Some(0x10)),
            frow("d", ".text", 0x0800, None),
        ];
        assert_eq!(order_by(&rows, FN_COL_NAME), vec![1, 0, 2, 3], "name, case-insensitive");
        assert_eq!(order_by(&rows, FN_COL_START), vec![3, 1, 0, 2], "start by address");
        assert_eq!(order_by(&rows, FN_COL_LENGTH), vec![2, 0, 3, 1], "known first, unknown last");
    }

    #[test]
    fn function_rows_match_name_or_hex() {
        // Фильтр уже нормализован (`normalize_filter`): имя, hex VA или hex
        // RVA без регистра; сегмент в таблице не ищется.
        let row = frow("Parse_Header", ".aaz2", 0x9000, None);
        assert!(row.matches("parse_"));
        assert!(row.matches("9000"), "rva");
        assert!(row.matches("140009000"), "va");
        assert!(row.matches(""), "empty filter matches everything");
        assert!(!row.matches("aaz2"), "segment is not searched");
        assert!(!row.matches("zzz"));
    }

    #[test]
    fn function_cells_print_the_va_by_image_bits_and_the_length_in_hex() {
        let mut out = String::from("stale");
        let x64 = frow("main", ".text", 0x1000, Some(0x2A));
        x64.cell(FN_COL_NAME, &mut out);
        assert_eq!(out, "main");
        x64.cell(FN_COL_START, &mut out);
        assert_eq!(out, "0000000140001000", "16 hex digits for a 64-bit image");
        x64.cell(FN_COL_LENGTH, &mut out);
        assert_eq!(out, "2A");

        let x86 = crate::view::FunctionRow::folded(0x40_1000, 0x40_0000, Some("f"), None, None)
            .with_bits(32);
        x86.cell(FN_COL_START, &mut out);
        assert_eq!(out, "00401000", "8 hex digits for a 32-bit image");
        x86.cell(FN_COL_LENGTH, &mut out);
        assert_eq!(out, "—", "unknown length");
    }

    #[test]
    fn segment_rows_print_the_start_by_image_bits_and_dash_without_a_va() {
        let text = crate::sample_probe::SectionInfo {
            name: ".text".into(),
            start: 0x40_1000,
            end: 0x41_0000,
        };
        let no_va = crate::sample_probe::SectionInfo { name: "hdr".into(), start: 0, end: 0 };
        let rows =
            [SegmentRow { section: &text, bits: 32 }, SegmentRow { section: &no_va, bits: 32 }];
        let mut out = String::new();
        rows[0].cell(SEG_COL_NAME, &mut out);
        assert_eq!(out, ".text");
        rows[0].cell(SEG_COL_START, &mut out);
        assert_eq!(out, "00401000");
        rows[1].cell(SEG_COL_START, &mut out);
        assert_eq!(out, "—");
        assert_eq!(order_by(&rows, SEG_COL_START), vec![1, 0], "by start");
    }

    #[test]
    fn functions_rows_version_tracks_lengths_only_when_sorting_by_length() {
        // A3-инвариант: снимки x86-образа заполняют длины по одной, и без
        // этой оговорки автоанализ пересортировывал бы таблицу каждый кадр.
        let by_start = Some((FN_COL_START, true));
        let by_len = Some((FN_COL_LENGTH, false));
        assert_eq!(functions_rows_version(7, 0, by_start), functions_rows_version(7, 5, by_start));
        assert_eq!(functions_rows_version(7, 0, None), functions_rows_version(7, 5, None));
        assert_ne!(functions_rows_version(7, 0, by_len), functions_rows_version(7, 5, by_len));
        assert_ne!(functions_rows_version(7, 5, by_start), functions_rows_version(8, 5, by_start));
        assert_ne!(functions_rows_version(7, 5, by_len), functions_rows_version(8, 5, by_len));
    }

    #[test]
    fn virtual_tables_have_their_own_row_height_and_table_builder_keeps_its_rhythm() {
        // Сегменты/Функции — 20 px (умолчание `egui-vtable`); оставшиеся
        // `TableBuilder`-таблицы (Импорты / Экспорты / Типы / Hex) до A8b —
        // прежние 22 px под заголовком той же высоты.
        assert_eq!(table_config().row_h, VT_ROW_H);
        assert_eq!(VT_ROW_H, 20.0);
        assert_eq!(ROW_H, 22.0);
        assert_eq!(HEADER_H, ROW_H);
    }

    #[test]
    fn image_tables_count_shown_rows_once_per_key_and_default_to_sort_by_start() {
        let rows = vec![
            frow("alpha", ".text", 0x2000, None),
            frow("beta", ".text", 0x1000, None),
            frow("gamma", ".text", 0x3000, None),
        ];
        let mut t = ImageTables::default();
        assert_eq!(t.functions.sort(), Some((FN_COL_START, true)), "как до A8: по старту");
        assert_eq!(t.shown_count(&rows, 1, ""), 3, "no filter → total, nothing cached");
        assert_eq!(t.shown_count(&rows, 1, "a"), 3);
        assert_eq!(t.shown_count(&rows, 1, "bet"), 1);
        // Тот же ключ — из кэша: строки могут измениться под ним только
        // вместе с версией, поэтому подмена без версии не пересчитывается.
        let other = vec![frow("x", ".text", 0x1000, None)];
        assert_eq!(t.shown_count(&other, 1, "bet"), 1, "same (version, filter) → cached count");
        assert_eq!(t.shown_count(&other, 2, "bet"), 0, "new version → recounted");
    }

    #[test]
    fn filter_bar_spans_the_block_and_paints_the_magnifier_inside_the_field_on_the_right() {
        // Макет: `[ Search 🔍 ]` — поле на всю ширину блока, лупа справа
        // внутри поля; счётчика в строке нет — он в заголовке блока.
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        let mut filter = String::new();
        let mut field = egui::Rect::NOTHING;
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_max_width(300.0);
            field = filter_bar(ui, "name or RVA…", &mut filter).rect;
        });
        let icons: Vec<egui::Rect> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == ICON_SEARCH.codepoint => {
                    Some(s.shape.visual_bounding_rect())
                }
                _ => None,
            })
            .collect();
        let counts = out
            .shapes
            .iter()
            .filter(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text().contains('/')))
            .count();
        out.drop_without_applying_deltas();
        assert!(field.width() >= 280.0, "the field takes the block width: {field:?}");
        assert_eq!(icons.len(), 1, "one magnifier: {icons:?}");
        assert!(field.contains_rect(icons[0]), "inside the field {field:?}: {:?}", icons[0]);
        assert!(
            icons[0].center().x > field.center().x + 100.0,
            "at the right edge: {:?}",
            icons[0]
        );
        assert_eq!(counts, 0, "no `shown / total` in the bar");
    }

    #[test]
    fn table_style_puts_the_column_handle_grab_radius_back_to_the_egui_default() {
        // Каркас держит 10 для сплиттеров; ручкам колонок — умолчание egui,
        // и только в этом `Ui` (стиль copy-on-write), не у родителя.
        let ctx = egui::Context::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.style_mut().interaction.resize_grab_radius_side = 10.0;
            let radius = ui.scope(|ui| {
                table_style(ui);
                ui.style().interaction.resize_grab_radius_side
            });
            assert_eq!(radius.inner, egui::style::Interaction::default().resize_grab_radius_side);
            assert_eq!(ui.style().interaction.resize_grab_radius_side, 10.0, "parent keeps 10");
        })
        .drop_without_applying_deltas();
    }

    #[test]
    fn sort_spec_toggles_same_column_and_resets_on_other() {
        let mut s = SortSpec::new(0, true);
        s.toggle(0);
        assert_eq!(s, SortSpec { col: 0, asc: false });
        s.toggle(1);
        assert_eq!(s, SortSpec { col: 1, asc: true });
    }

    #[test]
    fn filter_is_case_insensitive() {
        assert!(filter_matches("ExAllocatePool", "exalloc"));
        assert!(filter_matches("ntdll.dll", "NTDLL"));
        assert!(!filter_matches("ntdll.dll", "kernel"));
    }

    #[test]
    fn flatten_groups_by_library_and_hides_collapsed_children() {
        let rows = vec![
            imp(0x10, "A", "ntdll.dll", None),
            imp(0x20, "B", "KERNEL32.dll", None),
            imp(0x30, "C", "ntdll.dll", None),
        ];
        let empty = std::collections::HashSet::new();
        let (vis, shown) = flatten_imports(&rows, "", SortSpec::new(3, true), &empty);
        assert_eq!(shown, 3);
        let groups: Vec<_> = vis
            .iter()
            .filter_map(|v| match v {
                ImportVis::Group { library, count } => Some((library.as_str(), *count)),
                _ => None,
            })
            .collect();
        assert_eq!(groups, vec![("KERNEL32.dll", 1), ("ntdll.dll", 2)]);

        let collapsed = std::collections::HashSet::from(["ntdll.dll".into()]);
        let (vis, shown) = flatten_imports(&rows, "", SortSpec::new(3, true), &collapsed);
        assert_eq!(shown, 3);
        assert!(
            vis.iter()
                .any(|v| matches!(v, ImportVis::Group { library, .. } if library == "ntdll.dll"))
        );
        let ntdll_items = vis
            .iter()
            .filter(|v| matches!(v, ImportVis::Item(i) if rows[*i].library == "ntdll.dll"))
            .count();
        assert_eq!(ntdll_items, 0);
    }

    #[test]
    fn flatten_filter_keeps_matching_items_and_expands() {
        let rows = vec![
            imp(0x10, "ExAllocatePool", "ntdll.dll", None),
            imp(0x20, "CreateFileW", "KERNEL32.dll", None),
        ];
        let collapsed = std::collections::HashSet::from(["ntdll.dll".into()]);
        let (vis, shown) = flatten_imports(&rows, "exalloc", SortSpec::new(2, true), &collapsed);
        assert_eq!(shown, 1);
        assert!(vis.iter().any(|v| matches!(v, ImportVis::Item(0))));
        assert!(
            vis.iter()
                .any(|v| matches!(v, ImportVis::Group { library, .. } if library == "ntdll.dll"))
        );
        assert!(
            !vis.iter().any(
                |v| matches!(v, ImportVis::Group { library, .. } if library == "KERNEL32.dll")
            )
        );
    }

    #[test]
    fn export_filter_and_main_entry_sort_first_on_ordinal() {
        let rows = vec![
            exp("zzz", 0x2000, 2, false),
            exp("DriverEntry", 0x1000, 1, true),
            exp("aaa", 0x3000, 3, false),
        ];
        let idxs = filter_sort_exports(&rows, "", SortSpec::new(2, true));
        assert_eq!(idxs, vec![1, 0, 2]);
        let idxs = filter_sort_exports(&rows, "main", SortSpec::new(0, true));
        assert_eq!(idxs, vec![1]);
    }

    #[test]
    fn type_filter_sorts_by_size() {
        let rows = vec![
            TypeRow {
                id: 1,
                name: "big".into(),
                size: 0x30,
                kind: LocalTypeKind::Struct,
                definition: String::new(),
            },
            TypeRow {
                id: 2,
                name: "tiny".into(),
                size: 0x8,
                kind: LocalTypeKind::Struct,
                definition: String::new(),
            },
        ];
        let idxs = filter_sort_types(&rows, "", SortSpec::new(1, true));
        assert_eq!(idxs, vec![1, 0]);
        let idxs = filter_sort_types(&rows, "TIN", SortSpec::new(0, true));
        assert_eq!(idxs, vec![1]);
    }
}
