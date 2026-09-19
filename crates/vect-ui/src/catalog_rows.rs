//! Строки каталожных окон — Импорты, Экспорты, Типы — для
//! [`egui_vtable::virtual_table`]: [`TableRow`] на каждую, их колонки и
//! плоский список Импортов с группами по DLL. Группировать `egui-vtable` не
//! умеет: группы и члены идут одним списком, собранным здесь
//! ([`flatten_imports`]), а виджет его только показывает.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt::Write as _;

use egui::Ui;
use egui_vtable::{CellStyle, ColumnDef, RowStyle, TableRow, TableState, TableTheme};

use crate::i18n::{Key, Locale};
use crate::shell::va_digits;
use crate::theme::accent;
use crate::view::{ExportRow, ImportRow, TypeRow};
use crate::vtable::{cmp_ignore_ascii_case, dim_cell, filter_matches, hex_column};

/// Колонки Импортов: IAT | Ординал | Имя.
pub const IMP_COL_IAT: usize = 0;
pub const IMP_COL_ORDINAL: usize = 1;
pub const IMP_COL_NAME: usize = 2;
/// Колонки Экспортов: Имя | Адрес | Ординал.
pub const EXP_COL_NAME: usize = 0;
pub const EXP_COL_ADDR: usize = 1;
pub const EXP_COL_ORDINAL: usize = 2;
/// Колонки Типов: Имя | Размер.
pub const TYPE_COL_NAME: usize = 0;
pub const TYPE_COL_SIZE: usize = 1;

/// Ординалов больше пяти десятичных цифр не бывает (`u16`).
const ORDINAL_DIGITS: usize = 5;
/// Размер типа печатается восемью hex-цифрами.
const SIZE_DIGITS: usize = 8;

/// Колонки Импортов: IAT по разрядности образа, Ординал, Имя тянется.
/// Сортировка заголовком — орган управления [`flatten_imports`], не виджета.
pub fn import_columns(ui: &Ui, theme: &TableTheme, loc: Locale, bits: u32) -> [ColumnDef; 3] {
    [
        hex_column(ui, theme, loc.t(Key::ColIat), va_digits(bits)),
        hex_column(ui, theme, loc.t(Key::ColOrdinal), ORDINAL_DIGITS),
        ColumnDef::new(loc.t(Key::ColName)).stretch(1.0).min(140.0).hideable(false),
    ]
}

/// Колонки Экспортов: Имя тянется, Адрес по разрядности, Ординал не уже
/// подписи точки входа `[main entry]`, которая стоит в этой колонке.
pub fn export_columns(ui: &Ui, theme: &TableTheme, loc: Locale, bits: u32) -> [ColumnDef; 3] {
    let ordinal_digits = ORDINAL_DIGITS.max(loc.t(Key::MainEntry).chars().count());
    [
        ColumnDef::new(loc.t(Key::ColName)).stretch(1.0).min(140.0).hideable(false),
        hex_column(ui, theme, loc.t(Key::ColAddr), va_digits(bits)),
        hex_column(ui, theme, loc.t(Key::ColOrdinal), ordinal_digits),
    ]
}

/// Колонки Типов: Имя тянется, Размер — восемь hex-цифр.
pub fn type_columns(ui: &Ui, theme: &TableTheme, loc: Locale) -> [ColumnDef; 2] {
    [
        ColumnDef::new(loc.t(Key::ColName)).stretch(1.0).min(100.0).hideable(false),
        hex_column(ui, theme, loc.t(Key::ColSize), SIZE_DIGITS),
    ]
}

/// Строка плоского списка Импортов: группа DLL или её член. Список уже
/// отфильтрован, отсортирован и сгруппирован ([`flatten_imports`]), и виджет
/// его не переставляет: `compare` всегда `Equal`, `matches` всегда `true`, а
/// ничьи `egui-vtable` разрешает исходным номером в обе стороны — порядок
/// переживает и убывающую сортировку заголовка. Член хранит копию своих
/// полей: `cell` контекста не получает, а ссылка на строки вида в состоянии
/// таблицы не живёт; копия делается на пересборку, не на кадр.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportFlatRow {
    Group {
        library: String,
        count: usize,
    },
    Item {
        /// Номер в исходных строках вида.
        src: usize,
        iat_addr: u64,
        ordinal: Option<u16>,
        name: String,
        bits: u32,
    },
}

impl ImportFlatRow {
    /// Та же группа или тот же импорт — для переноса выделения через
    /// пересборку списка (номера строк при ней сдвигаются).
    fn same_as(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Group { library: a, .. }, Self::Group { library: b, .. }) => a == b,
            (Self::Item { src: a, .. }, Self::Item { src: b, .. }) => a == b,
            _ => false,
        }
    }
}

impl TableRow for ImportFlatRow {
    fn cell(&self, col: usize, out: &mut String) {
        out.clear();
        match self {
            Self::Group { library, count } => {
                if col == IMP_COL_NAME {
                    let _ = write!(out, "{library}  ({count})");
                }
            }
            Self::Item { iat_addr, ordinal, name, bits, .. } => match col {
                IMP_COL_IAT => {
                    let _ = write!(out, "{iat_addr:0w$X}", w = va_digits(*bits));
                }
                IMP_COL_ORDINAL => {
                    if let Some(ordinal) = ordinal {
                        let _ = write!(out, "{ordinal}");
                    }
                }
                IMP_COL_NAME => {
                    out.push_str("  ");
                    out.push_str(name);
                }
                _ => {}
            },
        }
    }

    /// Группа — акцентом (жирности в теме нет).
    fn row_style(&self) -> Option<RowStyle> {
        match self {
            Self::Group { .. } => Some(RowStyle { fg: Some(accent()), ..RowStyle::default() }),
            Self::Item { .. } => None,
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        match self {
            Self::Item { .. } if col != IMP_COL_NAME => dim_cell(),
            _ => None,
        }
    }

    fn compare(&self, _other: &Self, _col: usize) -> Ordering {
        Ordering::Equal
    }

    fn matches(&self, _needle: &str) -> bool {
        true
    }
}

/// Отфильтровать, отсортировать и сгруппировать импорты по DLL. `needle` —
/// уже [`crate::vtable::normalize_filter`]: имя, библиотека, hex IAT или
/// ординал. `sort` — ключ заголовка `(колонка, по возрастанию)`, без него —
/// по IAT ↑; члены группы идут по нему, группы — по имени DLL ↑, а при
/// сортировке по IAT — по первому IAT группы в её направлении. Свёрнутая
/// группа прячет членов, но под фильтром раскрыта — совпадения не прячутся.
/// Второе значение — сколько импортов прошло фильтр (свёрнутые тоже).
#[must_use]
pub fn flatten_imports(
    rows: &[ImportRow],
    needle: &str,
    sort: Option<(usize, bool)>,
    collapsed: &HashSet<String>,
    bits: u32,
) -> (Vec<ImportFlatRow>, usize) {
    let (col, asc) = sort.unwrap_or((IMP_COL_IAT, true));
    let directed = |ord: Ordering| if asc { ord } else { ord.reverse() };
    let mut idxs: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || filter_matches(&r.name, needle)
                || filter_matches(&r.library, needle)
                || filter_matches(&format!("{:x}", r.iat_addr), needle)
                || r.ordinal.is_some_and(|o| o.to_string().contains(needle))
        })
        .map(|(i, _)| i)
        .collect();
    idxs.sort_by(|&a, &b| {
        let (a, b) = (&rows[a], &rows[b]);
        directed(match col {
            IMP_COL_ORDINAL => a.ordinal.unwrap_or(u16::MAX).cmp(&b.ordinal.unwrap_or(u16::MAX)),
            IMP_COL_NAME => cmp_ignore_ascii_case(&a.name, &b.name),
            _ => a.iat_addr.cmp(&b.iat_addr),
        })
    });

    let mut groups: Vec<(&str, Vec<usize>)> = Vec::new();
    for i in idxs {
        let lib = rows[i].library.as_str();
        match groups.iter_mut().find(|(name, _)| name.eq_ignore_ascii_case(lib)) {
            Some((_, items)) => items.push(i),
            None => groups.push((lib, vec![i])),
        }
    }
    groups.sort_by(|(a, ai), (b, bi)| match col {
        IMP_COL_IAT => {
            let first = |items: &[usize]| items.first().map_or(0, |&i| rows[i].iat_addr);
            directed(first(ai).cmp(&first(bi)))
        }
        _ => cmp_ignore_ascii_case(a, b),
    });

    let shown = groups.iter().map(|(_, items)| items.len()).sum();
    let mut out = Vec::with_capacity(shown + groups.len());
    for (lib, items) in groups {
        let expanded = !needle.is_empty() || !collapsed.contains(lib);
        out.push(ImportFlatRow::Group { library: lib.to_owned(), count: items.len() });
        if expanded {
            out.extend(items.into_iter().map(|src| {
                let r = &rows[src];
                ImportFlatRow::Item {
                    src,
                    iat_addr: r.iat_addr,
                    ordinal: r.ordinal,
                    name: r.name.clone(),
                    bits,
                }
            }));
        }
    }
    (out, shown)
}

/// Ключ плоского списка Импортов: то, от чего он зависит помимо свёрнутых
/// групп (их смена помечает список устаревшим сама).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ImportsKey {
    catalog_version: u64,
    needle: String,
    sort: Option<(usize, bool)>,
    bits: u32,
}

impl ImportsKey {
    /// Тот же ключ — сравнение по полям: ключ (с копией `needle`)
    /// собирается только при промахе, не на каждый кадр.
    fn matches(
        &self,
        catalog_version: u64,
        needle: &str,
        sort: Option<(usize, bool)>,
        bits: u32,
    ) -> bool {
        self.catalog_version == catalog_version
            && self.needle == needle
            && self.sort == sort
            && self.bits == bits
    }
}

/// Плоский список Импортов одного образа и его свёрнутые группы. Собирается
/// заново по смене ключа — версии каталога, фильтра, сортировки,
/// разрядности — или свёрнутых групп; не на кадр. Выделение виджет держит
/// по номеру строки, а номера при пересборке сдвигаются, поэтому выделенная
/// строка находится заново по сути — та же DLL или тот же импорт.
#[derive(Debug, Default)]
pub struct ImportsList {
    collapsed: HashSet<String>,
    key: Option<ImportsKey>,
    /// Свёрнутые группы сменились после последней сборки.
    stale: bool,
    rows: Vec<ImportFlatRow>,
    shown: usize,
    /// Растёт с каждой пересборкой — `rows_version` виджету.
    version: u64,
}

impl ImportsList {
    /// Пересобрать список, если ключ сменился. `needle` — уже
    /// нормализованный фильтр; `state` — таблица, чьё выделение переносится.
    pub fn ensure(
        &mut self,
        src: &[ImportRow],
        catalog_version: u64,
        needle: &str,
        sort: Option<(usize, bool)>,
        bits: u32,
        state: &mut TableState,
    ) {
        if !self.stale
            && self.key.as_ref().is_some_and(|k| k.matches(catalog_version, needle, sort, bits))
        {
            return;
        }
        // В новом каталоге номер импорта — уже другой импорт; DLL остаётся собой.
        let same_catalog = self.key.as_ref().is_some_and(|k| k.catalog_version == catalog_version);
        let selected = state
            .selected()
            .next()
            .and_then(|i| self.rows.get(i))
            .filter(|r| same_catalog || matches!(r, ImportFlatRow::Group { .. }))
            .cloned();
        (self.rows, self.shown) = flatten_imports(src, needle, sort, &self.collapsed, bits);
        self.key = Some(ImportsKey { catalog_version, needle: needle.to_owned(), sort, bits });
        self.stale = false;
        self.version = self.version.wrapping_add(1);
        match selected.and_then(|sel| self.rows.iter().position(|r| r.same_as(&sel))) {
            Some(idx) => state.replace_selection([idx]),
            None => state.clear_selection(),
        }
    }

    /// Свернуть развёрнутую группу или развернуть свёрнутую; список
    /// пересобирается на ближайшем `ensure`.
    pub fn toggle(&mut self, library: &str) {
        if !self.collapsed.remove(library) {
            self.collapsed.insert(library.to_owned());
        }
        self.stale = true;
    }

    #[must_use]
    pub fn rows(&self) -> &[ImportFlatRow] {
        &self.rows
    }

    /// Сколько импортов прошло фильтр (свёрнутые тоже).
    #[must_use]
    pub fn shown(&self) -> usize {
        self.shown
    }

    /// Версия строк для виджета: новая на каждую пересборку.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }
}

/// Строка Экспортов для таблицы: экспорт, разрядность образа для VA и
/// подпись точки входа, которая стоит вместо ординала (как в IDA).
/// Экспортов немного — строки собираются на кадр из ссылок.
pub struct ExportTableRow<'a> {
    pub row: &'a ExportRow,
    pub bits: u32,
    pub main_entry: &'static str,
}

/// Строки Экспортов образа для таблицы.
#[must_use]
pub fn export_rows(rows: &[ExportRow], bits: u32, loc: Locale) -> Vec<ExportTableRow<'_>> {
    let main_entry = loc.t(Key::MainEntry);
    rows.iter().map(|row| ExportTableRow { row, bits, main_entry }).collect()
}

impl TableRow for ExportTableRow<'_> {
    fn cell(&self, col: usize, out: &mut String) {
        out.clear();
        match col {
            EXP_COL_NAME => out.push_str(&self.row.name),
            EXP_COL_ADDR => {
                let _ = write!(out, "{:0w$X}", self.row.addr, w = va_digits(self.bits));
            }
            EXP_COL_ORDINAL if self.row.is_entry => out.push_str(self.main_entry),
            EXP_COL_ORDINAL => {
                let _ = write!(out, "{}", self.row.ordinal);
            }
            _ => {}
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        if col == EXP_COL_NAME { None } else { dim_cell() }
    }

    /// Ничьи — по адресу, чтобы порядок не зависел от порядка в таблице экспорта.
    fn compare(&self, other: &Self, col: usize) -> Ordering {
        let (a, b) = (self.row, other.row);
        let by_addr = a.addr.cmp(&b.addr);
        match col {
            EXP_COL_NAME => cmp_ignore_ascii_case(&a.name, &b.name).then(by_addr),
            EXP_COL_ORDINAL => a.ordinal.cmp(&b.ordinal).then(by_addr),
            _ => by_addr,
        }
    }

    /// `needle` — уже нормализован: имя, hex адрес, ординал; у точки входа —
    /// ещё и её подпись.
    fn matches(&self, needle: &str) -> bool {
        let r = self.row;
        filter_matches(&r.name, needle)
            || filter_matches(&format!("{:x}", r.addr), needle)
            || r.ordinal.to_string().contains(needle)
            || (r.is_entry && filter_matches(self.main_entry, needle))
    }
}

impl TableRow for TypeRow {
    fn cell(&self, col: usize, out: &mut String) {
        out.clear();
        match col {
            TYPE_COL_NAME => out.push_str(&self.name),
            TYPE_COL_SIZE => {
                let _ = write!(out, "{:0w$X}", self.size, w = SIZE_DIGITS);
            }
            _ => {}
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        if col == TYPE_COL_NAME { None } else { dim_cell() }
    }

    /// Ничьи — по id: он и есть порядок арены.
    fn compare(&self, other: &Self, col: usize) -> Ordering {
        let by_id = self.id.cmp(&other.id);
        match col {
            TYPE_COL_SIZE => self.size.cmp(&other.size).then(by_id),
            _ => cmp_ignore_ascii_case(&self.name, &other.name).then(by_id),
        }
    }

    /// `needle` — уже нормализован: имя или hex размер.
    fn matches(&self, needle: &str) -> bool {
        filter_matches(&self.name, needle) || filter_matches(&format!("{:x}", self.size), needle)
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;
    use std::collections::HashSet;

    use egui_vtable::{TableRow, TableState, virtual_table};

    use super::*;
    use crate::i18n::Locale;
    use crate::theme::accent;
    use crate::view::{ExportRow, ImportRow, LocalTypeKind, TypeRow};

    fn imp(addr: u64, name: &str, lib: &str, ord: Option<u16>) -> ImportRow {
        ImportRow { iat_addr: addr, ordinal: ord, name: name.into(), library: lib.into() }
    }

    fn exp(name: &str, addr: u64, ordinal: u16, is_entry: bool) -> ExportRow {
        ExportRow { name: name.into(), addr, ordinal, is_entry }
    }

    fn ty(id: u32, name: &str, size: u32) -> TypeRow {
        TypeRow {
            id,
            name: name.into(),
            size,
            kind: LocalTypeKind::Struct,
            definition: String::new(),
        }
    }

    fn cell<R: TableRow>(row: &R, col: usize) -> String {
        let mut out = String::from("stale");
        row.cell(col, &mut out);
        out
    }

    /// Порядок строк по колонке `col` через `TableRow::compare` — так, как
    /// `egui-vtable` строит индекс (по возрастанию, ничьи — по исходному
    /// номеру).
    fn order_by<R: TableRow>(rows: &[R], col: usize) -> Vec<usize> {
        let mut idxs: Vec<usize> = (0..rows.len()).collect();
        idxs.sort_by(|&a, &b| rows[a].compare(&rows[b], col).then(a.cmp(&b)));
        idxs
    }

    fn name_cells(flat: &[ImportFlatRow]) -> Vec<String> {
        flat.iter().map(|r| cell(r, IMP_COL_NAME)).collect()
    }

    /// Один кадр виджета с сортировкой `sort`: тексты колонки Имя сверху
    /// вниз — порядок, который реально нарисовал `egui-vtable`.
    fn painted_names(flat: &[ImportFlatRow], sort: Option<(usize, bool)>) -> Vec<String> {
        let ctx = egui::Context::default();
        let theme = crate::theme::table_theme();
        let mut state = TableState::new();
        state.set_sort(sort);
        let expected = name_cells(flat);
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            let cols = import_columns(ui, &theme, Locale::En, 64);
            let _ = virtual_table(
                ui,
                egui::Id::new("t"),
                flat,
                1,
                &cols,
                &crate::vtable::table_config(),
                &theme,
                &mut state,
            );
        });
        let mut texts: Vec<(f32, String)> = std::mem::take(&mut out.shapes)
            .into_iter()
            .filter_map(|s| match s.shape {
                egui::Shape::Text(t) if expected.contains(&t.galley.text().to_owned()) => {
                    Some((t.pos.y, t.galley.text().to_owned()))
                }
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        texts.sort_by(|a, b| a.0.total_cmp(&b.0));
        texts.into_iter().map(|(_, t)| t).collect()
    }

    #[test]
    fn import_flat_rows_keep_group_order_under_widget_sort() {
        // Список уже сгруппирован и отсортирован здесь (по Имени ↑: группы
        // по DLL, члены по имени); виджет его не переставляет — `compare`
        // всегда `Equal`, `matches` всегда `true`, — а ничьи `egui-vtable`
        // решает исходным номером и по возрастанию, и по убыванию.
        let rows = vec![
            imp(0x30, "C", "ntdll.dll", None),
            imp(0x20, "B", "KERNEL32.dll", None),
            imp(0x10, "A", "ntdll.dll", None),
        ];
        let (flat, shown) =
            flatten_imports(&rows, "", Some((IMP_COL_NAME, true)), &HashSet::new(), 64);
        assert_eq!(shown, 3);
        let names = name_cells(&flat);
        assert_eq!(names, ["KERNEL32.dll  (1)", "  B", "ntdll.dll  (2)", "  A", "  C"]);
        for a in &flat {
            for b in &flat {
                for col in [IMP_COL_IAT, IMP_COL_ORDINAL, IMP_COL_NAME] {
                    assert_eq!(a.compare(b, col), Ordering::Equal, "{a:?} vs {b:?}");
                }
            }
            assert!(a.matches("zzz"), "the widget filter never hides a row: {a:?}");
        }
        for asc in [true, false] {
            assert_eq!(painted_names(&flat, Some((IMP_COL_NAME, asc))), names, "asc = {asc}");
            assert_eq!(painted_names(&flat, Some((IMP_COL_IAT, asc))), names, "asc = {asc}");
        }
    }

    #[test]
    fn import_flat_cells_print_the_iat_by_image_bits_and_style_groups_with_the_accent() {
        let rows = vec![imp(0x40_3000, "GetProcAddress", "KERNEL32.dll", Some(7))];
        let (flat, _) = flatten_imports(&rows, "", None, &HashSet::new(), 32);
        assert_eq!(flat.len(), 2);
        assert_eq!(cell(&flat[0], IMP_COL_IAT), "");
        assert_eq!(cell(&flat[0], IMP_COL_ORDINAL), "");
        assert_eq!(cell(&flat[0], IMP_COL_NAME), "KERNEL32.dll  (1)");
        assert_eq!(flat[0].row_style().and_then(|s| s.fg), Some(accent()), "group: accent");
        assert_eq!(cell(&flat[1], IMP_COL_IAT), "00403000", "8 hex digits for a 32-bit image");
        assert_eq!(cell(&flat[1], IMP_COL_ORDINAL), "7");
        assert_eq!(cell(&flat[1], IMP_COL_NAME), "  GetProcAddress", "members are indented");
        assert!(flat[1].row_style().is_none());
        assert!(flat[1].cell_style(IMP_COL_NAME).is_none(), "the name keeps the theme colour");
        assert!(flat[1].cell_style(IMP_COL_IAT).is_some_and(|s| s.fg.is_some()), "numbers dimmed");

        let rows = vec![imp(0x1_4000_3000, "X", "a.dll", None)];
        let (flat, _) = flatten_imports(&rows, "", None, &HashSet::new(), 64);
        assert_eq!(cell(&flat[1], IMP_COL_IAT), "0000000140003000");
        assert_eq!(cell(&flat[1], IMP_COL_ORDINAL), "", "no ordinal — empty cell");
    }

    #[test]
    fn flatten_groups_by_library_and_hides_collapsed_children() {
        let rows = vec![
            imp(0x10, "A", "ntdll.dll", None),
            imp(0x20, "B", "KERNEL32.dll", None),
            imp(0x30, "C", "ntdll.dll", None),
        ];
        let by_name = Some((IMP_COL_NAME, true));
        let (vis, shown) = flatten_imports(&rows, "", by_name, &HashSet::new(), 64);
        assert_eq!(shown, 3);
        let groups: Vec<_> = vis
            .iter()
            .filter_map(|v| match v {
                ImportFlatRow::Group { library, count } => Some((library.as_str(), *count)),
                ImportFlatRow::Item { .. } => None,
            })
            .collect();
        assert_eq!(groups, vec![("KERNEL32.dll", 1), ("ntdll.dll", 2)]);

        let collapsed = HashSet::from(["ntdll.dll".to_owned()]);
        let (vis, shown) = flatten_imports(&rows, "", by_name, &collapsed, 64);
        assert_eq!(shown, 3, "collapsed members still count as shown");
        assert_eq!(name_cells(&vis), ["KERNEL32.dll  (1)", "  B", "ntdll.dll  (2)"]);
        assert!(matches!(&vis[1], ImportFlatRow::Item { src: 1, .. }), "source index kept");
    }

    #[test]
    fn flatten_filter_keeps_matching_items_and_expands() {
        let rows = vec![
            imp(0x10, "ExAllocatePool", "ntdll.dll", None),
            imp(0x20, "CreateFileW", "KERNEL32.dll", Some(12)),
        ];
        let collapsed = HashSet::from(["ntdll.dll".to_owned()]);
        let (vis, shown) =
            flatten_imports(&rows, "exalloc", Some((IMP_COL_NAME, true)), &collapsed, 64);
        assert_eq!(shown, 1);
        assert_eq!(name_cells(&vis), ["ntdll.dll  (1)", "  ExAllocatePool"], "expanded by filter");
        // Библиотека, hex IAT и ординал — тоже поле поиска.
        let by_lib = flatten_imports(&rows, "kernel", None, &HashSet::new(), 64).1;
        let by_iat = flatten_imports(&rows, "20", None, &HashSet::new(), 64).1;
        let by_ord = flatten_imports(&rows, "12", None, &HashSet::new(), 64).1;
        assert_eq!((by_lib, by_iat, by_ord), (1, 1, 1));
        assert!(flatten_imports(&rows, "zzz", None, &HashSet::new(), 64).0.is_empty());
    }

    #[test]
    fn flatten_sorts_members_by_the_header_key_and_groups_by_dll_or_first_iat() {
        let rows = vec![
            imp(0x30, "c", "ntdll.dll", Some(3)),
            imp(0x20, "B", "KERNEL32.dll", None),
            imp(0x10, "a", "ntdll.dll", Some(1)),
            imp(0x40, "D", "KERNEL32.dll", Some(2)),
        ];
        let empty = HashSet::new();
        // По Имени ↓: члены по убыванию, группы — по имени DLL ↑ (как раньше).
        let (vis, _) = flatten_imports(&rows, "", Some((IMP_COL_NAME, false)), &empty, 64);
        assert_eq!(
            name_cells(&vis),
            ["KERNEL32.dll  (2)", "  D", "  B", "ntdll.dll  (2)", "  c", "  a"]
        );
        // По IAT ↓: группы по первому IAT в направлении сортировки.
        let (vis, _) = flatten_imports(&rows, "", Some((IMP_COL_IAT, false)), &empty, 64);
        assert_eq!(
            name_cells(&vis),
            ["KERNEL32.dll  (2)", "  D", "  B", "ntdll.dll  (2)", "  c", "  a"]
        );
        let (vis, _) = flatten_imports(&rows, "", Some((IMP_COL_IAT, true)), &empty, 64);
        assert_eq!(
            name_cells(&vis),
            ["ntdll.dll  (2)", "  a", "  c", "KERNEL32.dll  (2)", "  B", "  D"]
        );
        // По Ординалу ↑: без ординала — последними.
        let (vis, _) = flatten_imports(&rows, "", Some((IMP_COL_ORDINAL, true)), &empty, 64);
        assert_eq!(
            name_cells(&vis),
            ["KERNEL32.dll  (2)", "  D", "  B", "ntdll.dll  (2)", "  a", "  c"]
        );
        // Без ключа — как по IAT ↑.
        assert_eq!(
            flatten_imports(&rows, "", None, &empty, 64).0,
            flatten_imports(&rows, "", Some((IMP_COL_IAT, true)), &empty, 64).0
        );
    }

    #[test]
    fn imports_key_matches_by_fields_so_a_hit_builds_no_key() {
        // A8b review: the key (with its owned `needle`) was built every frame
        // just to compare; a hit now compares fields and allocates nothing.
        let sort = Some((IMP_COL_NAME, true));
        let key = ImportsKey { catalog_version: 3, needle: "abc".into(), sort, bits: 64 };
        assert!(key.matches(3, "abc", sort, 64));
        assert!(!key.matches(4, "abc", sort, 64), "catalog version");
        assert!(!key.matches(3, "ab", sort, 64), "needle");
        assert!(!key.matches(3, "abc", None, 64), "sort");
        assert!(!key.matches(3, "abc", sort, 32), "bits");
    }

    #[test]
    fn imports_list_rebuilds_only_on_key_change_and_keeps_the_selected_row_by_identity() {
        let rows = vec![
            imp(0x10, "A", "ntdll.dll", None),
            imp(0x20, "B", "KERNEL32.dll", None),
            imp(0x30, "C", "ntdll.dll", None),
        ];
        let sort = Some((IMP_COL_NAME, true));
        let mut list = ImportsList::default();
        let mut state = TableState::new();
        list.ensure(&rows, 1, "", sort, 64, &mut state);
        let version = list.version();
        assert_eq!(
            name_cells(list.rows()),
            ["KERNEL32.dll  (1)", "  B", "ntdll.dll  (2)", "  A", "  C"]
        );
        assert_eq!(list.shown(), 3);
        list.ensure(&rows, 1, "", sort, 64, &mut state);
        assert_eq!(list.version(), version, "same key — no rebuild");

        // Выделен «C»; свёрнутый KERNEL32 сдвигает строки — выделение
        // остаётся на «C», не на четвёртой строке.
        state.replace_selection([4]);
        list.toggle("KERNEL32.dll");
        list.ensure(&rows, 1, "", sort, 64, &mut state);
        assert_ne!(list.version(), version, "a toggle rebuilds");
        assert_eq!(name_cells(list.rows()), ["KERNEL32.dll  (1)", "ntdll.dll  (2)", "  A", "  C"]);
        assert_eq!(state.selected().collect::<Vec<_>>(), vec![3]);

        // Фильтр прячет выделенную строку — выделение снимается; свёрнутая
        // группа под фильтром раскрыта.
        list.ensure(&rows, 1, "b", sort, 64, &mut state);
        assert_eq!(name_cells(list.rows()), ["KERNEL32.dll  (1)", "  B"]);
        assert_eq!(list.shown(), 1);
        assert_eq!(state.selection_len(), 0);

        // Выделенная группа переживает смену сортировки и версии.
        state.replace_selection([0]);
        list.ensure(&rows, 2, "", Some((IMP_COL_NAME, false)), 64, &mut state);
        assert_eq!(name_cells(list.rows()), ["KERNEL32.dll  (1)", "ntdll.dll  (2)", "  C", "  A"]);
        assert_eq!(state.selected().collect::<Vec<_>>(), vec![0]);
        // Новый каталог: импорт с тем же номером — уже другой импорт,
        // выделение снимается (группа выше пережила смену версии по имени).
        state.replace_selection([2]);
        list.ensure(&rows, 3, "", Some((IMP_COL_NAME, false)), 64, &mut state);
        assert_eq!(state.selection_len(), 0);
        // Второй toggle разворачивает.
        list.toggle("KERNEL32.dll");
        list.ensure(&rows, 3, "", Some((IMP_COL_NAME, false)), 64, &mut state);
        assert_eq!(
            name_cells(list.rows()),
            ["KERNEL32.dll  (1)", "  B", "ntdll.dll  (2)", "  C", "  A"]
        );
    }

    #[test]
    fn export_rows_sort_and_match() {
        let src = vec![
            exp("zzz", 0x2000, 2, false),
            exp("DriverEntry", 0x1000, 1, true),
            exp("aaa", 0x3000, 3, false),
            exp("AAA", 0x0800, 9, false),
        ];
        let rows = export_rows(&src, 64, Locale::En);
        assert_eq!(
            order_by(&rows, EXP_COL_NAME),
            vec![3, 2, 1, 0],
            "case-insensitive, ties by addr"
        );
        assert_eq!(order_by(&rows, EXP_COL_ADDR), vec![3, 1, 0, 2]);
        assert_eq!(order_by(&rows, EXP_COL_ORDINAL), vec![1, 0, 2, 3]);
        // Фильтр уже нормализован: имя, hex адрес, ординал, подпись входа.
        assert!(rows[1].matches("driver"));
        assert!(rows[1].matches("main"), "the entry row matches its [main entry] mark");
        assert!(!rows[0].matches("main"));
        assert!(rows[0].matches("2000"), "hex addr");
        assert!(rows[2].matches("3"), "ordinal");
        assert!(rows[0].matches(""));
        assert!(!rows[0].matches("qqq"));
    }

    #[test]
    fn export_cells_print_the_va_by_bits_and_mark_the_entry_in_the_ordinal_column() {
        let src =
            vec![exp("DriverEntry", 0x1_4000_1000, 1, true), exp("zzz", 0x1_4000_2000, 2, false)];
        let rows = export_rows(&src, 64, Locale::Ru);
        assert_eq!(cell(&rows[0], EXP_COL_NAME), "DriverEntry");
        assert_eq!(cell(&rows[0], EXP_COL_ADDR), "0000000140001000");
        assert_eq!(cell(&rows[0], EXP_COL_ORDINAL), "[main entry]", "as in IDA");
        assert_eq!(cell(&rows[1], EXP_COL_ORDINAL), "2");
        assert!(rows[0].cell_style(EXP_COL_NAME).is_none());
        assert!(rows[0].cell_style(EXP_COL_ADDR).is_some());
        let x86 = export_rows(&src, 32, Locale::Ru);
        assert_eq!(cell(&x86[1], EXP_COL_ADDR), "140002000");
        let low = [exp("f", 0x40_1000, 1, false)];
        let x86 = export_rows(&low, 32, Locale::Ru);
        assert_eq!(cell(&x86[0], EXP_COL_ADDR), "00401000");
    }

    #[test]
    fn type_rows_sort_and_match() {
        let rows = vec![ty(1, "big", 0x30), ty(2, "tiny", 0x8), ty(3, "Alpha", 0x30)];
        assert_eq!(order_by(&rows, TYPE_COL_NAME), vec![2, 0, 1]);
        assert_eq!(order_by(&rows, TYPE_COL_SIZE), vec![1, 0, 2], "ties by id");
        assert!(rows[1].matches("tin"));
        assert!(rows[0].matches("30"), "hex size");
        assert!(!rows[0].matches("tiny"));
        assert_eq!(cell(&rows[0], TYPE_COL_NAME), "big");
        assert_eq!(cell(&rows[0], TYPE_COL_SIZE), "00000030");
        assert!(rows[0].cell_style(TYPE_COL_SIZE).is_some());
    }

    #[test]
    fn catalog_columns_are_fixed_and_the_ordinal_column_fits_the_entry_mark() {
        let ctx = egui::Context::default();
        let theme = crate::theme::table_theme();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let imports = import_columns(ui, &theme, Locale::Ru, 64);
            let exports = export_columns(ui, &theme, Locale::Ru, 64);
            let types = type_columns(ui, &theme, Locale::Ru);
            assert_eq!(imports.len(), 3);
            assert_eq!(exports.len(), 3);
            assert_eq!(types.len(), 2);
            for c in imports.iter().chain(&exports).chain(&types) {
                assert!(!c.hideable, "{}: no column menu", c.name);
                assert!(c.sortable, "{}: the header is the sort control", c.name);
            }
            assert_eq!(imports[IMP_COL_IAT].name, "IAT");
            assert!(
                imports[IMP_COL_IAT].mono
                    && imports[IMP_COL_IAT].align == egui_vtable::Align::Right
            );
            assert!(matches!(imports[IMP_COL_NAME].sizing, egui_vtable::Sizing::Stretch(_)));
            assert!(matches!(exports[EXP_COL_NAME].sizing, egui_vtable::Sizing::Stretch(_)));
            assert!(matches!(types[TYPE_COL_NAME].sizing, egui_vtable::Sizing::Stretch(_)));
            // `[main entry]` стоит в колонке ординала — она не уже этой подписи.
            let glyph = ui.ctx().fonts_mut(|f| f.glyph_width(&theme.font_mono, '0'));
            assert!(exports[EXP_COL_ORDINAL].min >= glyph * "[main entry]".len() as f32);
            assert!(imports[IMP_COL_IAT].min >= glyph * 16.0, "16 hex digits");
            let x86 = import_columns(ui, &theme, Locale::Ru, 32);
            assert!(x86[IMP_COL_IAT].min < imports[IMP_COL_IAT].min, "8 digits on x86");
        })
        .drop_without_applying_deltas();
    }
}
