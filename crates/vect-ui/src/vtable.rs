//! Таблицы на [`egui_vtable::virtual_table`]: Сегменты и Функции — здесь
//! (строки отдают ячейки через [`TableRow`], индекс фильтра/сортировки
//! кэширует сам виджет), Импорты / Экспорты / Типы — в
//! [`crate::catalog_rows`]; общие для всех конфиг, поле фильтра и состояние
//! таблиц образа — здесь. Hex — пока на [`egui_extras::TableBuilder`] до
//! `egui-hex` владельца. Никогда — по виджету на символ.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui::{Color32, Margin, Ui};
use egui_material_icons::icons::ICON_SEARCH;
use egui_vtable::{
    Borders, CellStyle, ColumnDef, Selection, TableConfig, TableRow, TableState, TableTheme,
};

use crate::catalog_rows::{EXP_COL_NAME, IMP_COL_IAT, ImportsList, TYPE_COL_NAME};
use crate::i18n::{Key, Locale};
use crate::sample_probe::SectionInfo;
use crate::theme::muted;
use crate::view::FunctionRow;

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

/// Высота строки таблиц на `virtual_table`: умолчание `egui-vtable`, как в
/// демо владельца; шапка виджета той же высоты.
pub const VT_ROW_H: f32 = 20.0;
/// Высота строки и заголовка Hex-панели — единственной таблицы ещё на
/// `TableBuilder` (до `egui-hex` владельца): её прежний ритм.
pub const ROW_H: f32 = 22.0;
pub const HEADER_H: f32 = 22.0;
/// Ширина полосы прокрутки Hex-панели и её отступ от содержимого.
pub const TABLE_BAR_W: f32 = 8.0;
pub const TABLE_BAR_INNER: f32 = 2.0;

/// Стиль Hex-панели — единственной таблицы ещё на `TableBuilder` (до
/// `egui-hex` владельца): без зебры, выбранная строка — акцентная заливка,
/// hover — мягкая, строки без вертикальных зазоров. Полоса прокрутки — не
/// плавающая: она забирает свою полосу справа (`ScrollStyle::floating =
/// false`), а не ложится поверх последней колонки; `TableBuilder` вычитает
/// её ширину из доступной всегда, так что без полосы справа остаётся пустая
/// полоска той же ширины.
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

/// Колонки Функций: Имя | Старт (Длина снята владельцем в A11 — «от неё
/// особо толку нет»; сегмента в таблице нет с A8).
pub const FN_COL_NAME: usize = 0;
pub const FN_COL_START: usize = 1;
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
pub(crate) fn hex_column(ui: &Ui, theme: &TableTheme, name: &str, digits: usize) -> ColumnDef {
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
/// схлопывалась в ноль), Старт — по разрядности образа; сортировка по любой.
pub fn function_columns(ui: &Ui, theme: &TableTheme, loc: Locale, bits: u32) -> [ColumnDef; 2] {
    [
        ColumnDef::new(loc.t(Key::ColName)).stretch(1.0).min(140.0).hideable(false),
        hex_column(ui, theme, loc.t(Key::ColStart), crate::shell::va_digits(bits)),
    ]
}

/// Конфиг всех таблиц на `virtual_table`: без внешней рамки (она у
/// `pane_box` или у рамы окна), линии между строками, одиночное выделение,
/// клавиатура и Ctrl+C.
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

/// Порядок строк без учёта регистра ASCII — без аллокаций на сравнение.
pub(crate) fn cmp_ignore_ascii_case(a: &str, b: &str) -> Ordering {
    a.bytes().map(|c| c.to_ascii_lowercase()).cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

/// Ячейки чисел — приглушённые, имя — цветом темы.
pub(crate) fn dim_cell() -> Option<CellStyle> {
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
            _ => {}
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        if col == FN_COL_NAME { None } else { dim_cell() }
    }

    /// Ничьи — по адресу, чтобы порядок не зависел от того, как пришёл список.
    fn compare(&self, other: &Self, col: usize) -> Ordering {
        let by_addr = self.addr.cmp(&other.addr);
        match col {
            FN_COL_NAME => cmp_ignore_ascii_case(&self.name, &other.name).then(by_addr),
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

/// `(версия строк, фильтр) → сколько строк прошло фильтр` — подсказка
/// `shown / total` поля фильтра; виджет свой индекс наружу не отдаёт.
#[derive(Debug, Default)]
pub struct ShownCount(Option<(u64, String, usize)>);

impl ShownCount {
    /// Сколько строк проходит `filter` (уже нормализованный): без фильтра —
    /// все; иначе считается один раз на `(rows_version, filter)`.
    pub fn get<R: TableRow>(&mut self, rows: &[R], rows_version: u64, filter: &str) -> usize {
        if filter.is_empty() {
            return rows.len();
        }
        if let Some((version, cached, n)) = &self.0
            && *version == rows_version
            && cached == filter
        {
            return *n;
        }
        let n = rows.iter().filter(|r| r.matches(filter)).count();
        self.0 = Some((rows_version, filter.to_owned(), n));
        n
    }
}

/// Таблицы и листинг одного образа — Сегменты, Функции, три каталожных
/// окна и состояние виджета листинга: сортировка, прокрутка, выделение,
/// ширины колонок, курсор и история — свои у каждой вкладки; закрытие
/// вкладки их отпускает.
pub struct ImageTables {
    pub segments: TableState,
    pub functions: TableState,
    pub imports: TableState,
    pub exports: TableState,
    pub types: TableState,
    /// Плоский список Импортов с группами по DLL и свёрнутыми группами.
    pub imports_list: ImportsList,
    /// Позиция листинга, под которую уже подведено выделение Сегментов —
    /// подводится при смене, не каждый кадр (иначе стрелки в таблице не
    /// работали бы).
    pub synced_pos: Option<u64>,
    /// Функция, под которую уже подведено выделение Функций
    /// (`replace_selection` + `scroll_to_row` — только при смене выбора).
    pub synced_rva: Option<u64>,
    /// Тип, чьё определение показывает окно Типов. Свой у каждой вкладки,
    /// как и его отметка ниже: id типов — арена образа, и общий на все
    /// вкладки выбор показывал бы на другой вкладке чужой (или никакой) тип.
    pub selected_type: Option<u32>,
    /// Тип, под который уже подведено выделение Типов.
    pub synced_type: Option<u32>,
    pub functions_shown: ShownCount,
    pub exports_shown: ShownCount,
    pub types_shown: ShownCount,
    /// Листинг образа (`egui-listing`): курсор, прокрутка, история,
    /// закладки, открытые панели — свои у каждой вкладки.
    pub listing: egui_listing::ListingState,
    /// Адрес курсора листинга, под который уже подведены подсветка
    /// Hex/Graph/C и выбор функции — подводится при смене, не каждый кадр.
    pub synced_cursor: Option<u64>,
    /// Запрошенный извне переход (Функции, Сегменты, навигатор, окна): его
    /// забирает кадр листинга и отдаёт виджету, который разрешит адрес в
    /// строку и запишет переход в свою историю. Намерение живёт у образа, а
    /// не внутри виджета: вкладка может быть не текущей, а тесты проверяют
    /// запрос, не дожидаясь отрисовки.
    pub pending_goto: Option<u64>,
}

impl Default for ImageTables {
    fn default() -> Self {
        let sorted_by = |col: usize| {
            let mut state = TableState::new();
            state.set_sort(Some((col, true)));
            state
        };
        Self {
            segments: TableState::new(),
            // По умолчанию — по старту, как до A8; каталоги — как до A8b.
            functions: sorted_by(FN_COL_START),
            imports: sorted_by(IMP_COL_IAT),
            exports: sorted_by(EXP_COL_NAME),
            types: sorted_by(TYPE_COL_NAME),
            imports_list: ImportsList::default(),
            synced_pos: None,
            synced_rva: None,
            selected_type: None,
            synced_type: None,
            functions_shown: ShownCount::default(),
            exports_shown: ShownCount::default(),
            types_shown: ShownCount::default(),
            listing: egui_listing::ListingState::new(),
            synced_cursor: None,
            pending_goto: None,
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn frow(name: &str, rva: u64) -> crate::view::FunctionRow {
        crate::view::FunctionRow::folded(0x1_4000_0000 + rva, 0x1_4000_0000, Some(name), None, None)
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
    fn function_rows_sort_by_name_ignoring_case_and_by_start() {
        // Колонки Функций: Имя (без регистра, ничьи — по адресу) | Старт (по
        // адресу). Направление задаёт виджет, переворачивая порядок целиком.
        let rows = vec![
            frow("b", 0x2000),
            frow("A", 0x1000),
            frow("c", 0x9000),
            frow("d", 0x0800),
            frow("B", 0x0400),
        ];
        assert_eq!(order_by(&rows, FN_COL_NAME), vec![1, 4, 0, 2, 3], "name, case-insensitive");
        assert_eq!(order_by(&rows, FN_COL_START), vec![4, 3, 1, 0, 2], "start by address");
    }

    #[test]
    fn function_columns_are_name_and_start() {
        // Владелец (A11): «от Длины особо толку нет» — Имя | Старт. Имя
        // тянется и не уже 140 (в узкой панели схлопывалась в ноль), Старт —
        // моно, вправо, не уже VA образа; обе сортируемые, ни одной скрываемой.
        let ctx = egui::Context::default();
        let theme = crate::theme::table_theme();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let cols = function_columns(ui, &theme, Locale::Ru, 64);
            let names: Vec<&str> = cols.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(names, [Locale::Ru.t(Key::ColName), Locale::Ru.t(Key::ColStart)]);
            assert!(!names.iter().any(|n| *n == "Длина" || *n == "Length"), "{names:?}");
            for c in &cols {
                assert!(c.sortable, "{}: the header is the sort control", c.name);
                assert!(!c.hideable, "{}: no column menu", c.name);
            }
            assert!(matches!(cols[FN_COL_NAME].sizing, egui_vtable::Sizing::Stretch(_)));
            assert_eq!(cols[FN_COL_NAME].min, 140.0);
            assert!(
                cols[FN_COL_START].mono && cols[FN_COL_START].align == egui_vtable::Align::Right
            );
            let glyph = ui.ctx().fonts_mut(|f| f.glyph_width(&theme.font_mono, '0'));
            assert!(cols[FN_COL_START].min >= glyph * 16.0, "16 hex digits on x64");
            let x86 = function_columns(ui, &theme, Locale::En, 32);
            assert!(x86[FN_COL_START].min < cols[FN_COL_START].min, "8 digits on x86");
            assert_eq!(x86[FN_COL_START].name, "Start");
        })
        .drop_without_applying_deltas();
    }

    #[test]
    fn function_rows_match_name_or_hex() {
        // Фильтр уже нормализован (`normalize_filter`): имя, hex VA или hex
        // RVA без регистра.
        let row = frow("Parse_Header", 0x9000);
        assert!(row.matches("parse_"));
        assert!(row.matches("9000"), "rva");
        assert!(row.matches("140009000"), "va");
        assert!(row.matches(""), "empty filter matches everything");
        assert!(!row.matches("zzz"));
    }

    #[test]
    fn function_cells_print_the_name_and_the_va_by_image_bits() {
        let mut out = String::from("stale");
        let x64 = frow("main", 0x1000);
        x64.cell(FN_COL_NAME, &mut out);
        assert_eq!(out, "main");
        x64.cell(FN_COL_START, &mut out);
        assert_eq!(out, "0000000140001000", "16 hex digits for a 64-bit image");
        assert!(x64.cell_style(FN_COL_NAME).is_none(), "the name keeps the theme colour");
        assert!(x64.cell_style(FN_COL_START).is_some_and(|s| s.fg.is_some()), "VA dimmed");
        // Колонки, которых нет (бывшая Длина), — пустая ячейка, не паника.
        x64.cell(2, &mut out);
        assert_eq!(out, "");

        let x86 = crate::view::FunctionRow::folded(0x40_1000, 0x40_0000, Some("f"), None, None)
            .with_bits(32);
        x86.cell(FN_COL_START, &mut out);
        assert_eq!(out, "00401000", "8 hex digits for a 32-bit image");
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
    fn virtual_tables_have_their_own_row_height_and_the_hex_pane_keeps_its_rhythm() {
        // Все таблицы на `virtual_table` — 20 px (умолчание `egui-vtable`);
        // Hex до `egui-hex` — прежние 22 px под заголовком той же высоты.
        assert_eq!(table_config().row_h, VT_ROW_H);
        assert_eq!(VT_ROW_H, 20.0);
        assert_eq!(ROW_H, 22.0);
        assert_eq!(HEADER_H, ROW_H);
    }

    #[test]
    fn shown_count_is_cached_per_key_and_image_tables_default_to_the_old_sorts() {
        let rows = vec![frow("alpha", 0x2000), frow("beta", 0x1000), frow("gamma", 0x3000)];
        let t = ImageTables::default();
        assert_eq!(t.functions.sort(), Some((FN_COL_START, true)), "как до A8: по старту");
        assert_eq!(t.imports.sort(), Some((IMP_COL_IAT, true)), "как до A8b: по IAT");
        assert_eq!(t.exports.sort(), Some((EXP_COL_NAME, true)), "по имени");
        assert_eq!(t.types.sort(), Some((TYPE_COL_NAME, true)), "по имени");
        assert_eq!(t.segments.sort(), None, "порядок образа");
        let mut shown = ShownCount::default();
        assert_eq!(shown.get(&rows, 1, ""), 3, "no filter → total, nothing cached");
        assert_eq!(shown.get(&rows, 1, "a"), 3);
        assert_eq!(shown.get(&rows, 1, "bet"), 1);
        // Тот же ключ — из кэша: строки могут измениться под ним только
        // вместе с версией, поэтому подмена без версии не пересчитывается.
        let other = vec![frow("x", 0x1000)];
        assert_eq!(shown.get(&other, 1, "bet"), 1, "same (version, filter) → cached count");
        assert_eq!(shown.get(&other, 2, "bet"), 0, "new version → recounted");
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
    fn filter_is_case_insensitive() {
        assert!(filter_matches("ExAllocatePool", "exalloc"));
        assert!(filter_matches("ntdll.dll", "NTDLL"));
        assert!(!filter_matches("ntdll.dll", "kernel"));
    }
}
