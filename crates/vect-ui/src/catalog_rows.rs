//! Строки каталожных окон — Импорты (дерево), Экспорты, Типы (таблицы) —
//! для [`egui_vtree::virtual_tree`] / [`egui_vtable::virtual_table`]:
//! [`TableRow`]/`TreeNode` на каждую, их колонки и построитель дерева
//! Импортов. Первая колонка Импортов — Имя (в ней рисуются треугольник
//! экспанда и индент DLL→импорт), сортировка/сворачивание — на стороне
//! `egui-vtree`.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt::Write as _;

use egui_vtable::{CellKind, CellStyle, ColumnDef, RowStyle, TableRow};
use egui_vtree::{NodeId, TreeArena, TreeNode, TreeState};

use crate::i18n::{Key, Locale};
use crate::shell::va_digits;
use crate::theme::accent;
use crate::view::{ExportRow, ImportRow, StrRow, TypeRow};
use crate::vtable::{cmp_ignore_ascii_case, dim_cell, filter_matches, hex_column, hex_matches};

/// Колонки Импортов в новом порядке (первая — Имя, потому что
/// `egui-vtree` рисует индент+треугольник у первой колонки).
pub const IMP_COL_NAME: usize = 0;
pub const IMP_COL_IAT: usize = 1;
pub const IMP_COL_ORDINAL: usize = 2;
/// Колонки Экспортов: Имя | Адрес | Ординал.
pub const EXP_COL_NAME: usize = 0;
pub const EXP_COL_ADDR: usize = 1;
pub const EXP_COL_ORDINAL: usize = 2;
/// Колонки Типов: Имя | Размер.
pub const TYPE_COL_NAME: usize = 0;
pub const TYPE_COL_SIZE: usize = 1;
/// Колонки Строк: Адрес | Сегмент | Длина | Тип | Текст.
pub const STR_COL_ADDR: usize = 0;
pub const STR_COL_SEG: usize = 1;
pub const STR_COL_LEN: usize = 2;
pub const STR_COL_KIND: usize = 3;
pub const STR_COL_TEXT: usize = 4;

/// Ординалов больше пяти десятичных цифр не бывает (`u16`).
const ORDINAL_DIGITS: usize = 5;
/// Размер типа печатается восемью hex-цифрами.
const SIZE_DIGITS: usize = 8;

/// Колонки Импортов (дерево): Имя (первая — с индентом и треугольником
/// экспанда), IAT по разрядности образа, Ординал. Сортировка — внешняя:
/// клик по заголовку меняет ключ у [`ImportsTree`], арена пересобирается,
/// виджет `TreeNode::compare_dir` не зовёт (метода нет — дерево берёт
/// порядок из арены).
pub fn import_columns(loc: Locale, bits: u32) -> [ColumnDef; 3] {
    [
        ColumnDef::new(loc.t(Key::ColName))
            .stretch(1.0)
            .min(140.0)
            .hideable(false)
            .sort_external(true),
        hex_column(loc.t(Key::ColIat), va_digits(bits)).sort_external(true),
        hex_column(loc.t(Key::ColOrdinal), ORDINAL_DIGITS).sort_external(true),
    ]
}

/// Колонки Экспортов: Имя тянется, Адрес по разрядности, Ординал не уже
/// подписи точки входа `[main entry]`, которая стоит в этой колонке.
pub fn export_columns(loc: Locale, bits: u32) -> [ColumnDef; 3] {
    let ordinal_digits = ORDINAL_DIGITS.max(loc.t(Key::MainEntry).chars().count());
    [
        ColumnDef::new(loc.t(Key::ColName)).stretch(1.0).min(140.0).hideable(false),
        hex_column(loc.t(Key::ColAddr), va_digits(bits)),
        hex_column(loc.t(Key::ColOrdinal), ordinal_digits),
    ]
}

/// Колонки Типов: Имя тянется, Размер — восемь hex-цифр.
pub fn type_columns(loc: Locale) -> [ColumnDef; 2] {
    [
        ColumnDef::new(loc.t(Key::ColName)).stretch(1.0).min(100.0).hideable(false),
        hex_column(loc.t(Key::ColSize), SIZE_DIGITS),
    ]
}

/// Колонки Строк (B6): Адрес по разрядности, Сегмент, Длина (hex, до 8),
/// Тип (ASCII/UTF-16), Текст — тянется до конца.
pub fn string_columns(loc: Locale, bits: u32) -> [ColumnDef; 5] {
    [
        hex_column(loc.t(Key::ColAddr), va_digits(bits)),
        ColumnDef::new(loc.t(Key::ColSegment)).min(70.0),
        hex_column(loc.t(Key::ColLength), 6),
        ColumnDef::new(loc.t(Key::ColKind)).min(60.0),
        ColumnDef::new(loc.t(Key::ColText)).stretch(1.0).min(160.0).hideable(false),
    ]
}

/// Узел дерева Импортов: `egui-vtree` держит его в [`TreeArena`], родитель
/// (`Library`) содержит детей (`Import`). Каждый узел печатает свои
/// ячейки — Имя, IAT, Ординал — самостоятельно, потому что `TreeNode::cell`
/// контекста не получает. Разрядность образа `bits` хранится и в `Library`
/// (для колонки IAT родительской строки — она пуста, но `bits` нужен для
/// hover_text вида «Все импорты KERNEL32 → одна DLL»), и в каждом
/// `Import` (для форматирования VA-ячейки).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportNode {
    /// Библиотека, `count` — сколько импортов из неё видно (после фильтра).
    Library { name: String, count: usize, bits: u32, loc: Locale },
    /// Импорт: VA IAT-слота, ординал, имя. `library` дублируется для
    /// удобных hover-текстов (иначе пришлось бы искать в parent).
    Import {
        library: String,
        iat_addr: u64,
        ordinal: Option<u16>,
        name: String,
        /// Отложенный импорт (`/DELAYLOAD`): после имени — метка
        /// [`Key::ImportDelayTag`].
        delay: bool,
        bits: u32,
        loc: Locale,
    },
}

impl TreeNode for ImportNode {
    fn cell(&self, col: usize, out: &mut String) {
        out.clear();
        match self {
            Self::Library { name, count, .. } => {
                if col == IMP_COL_NAME {
                    let _ = write!(out, "{name}  ({count})");
                }
            }
            Self::Import { iat_addr, ordinal, name, delay, bits, loc, .. } => match col {
                IMP_COL_NAME => {
                    out.push_str(name);
                    if *delay {
                        out.push_str("  ");
                        out.push_str(loc.t(Key::ImportDelayTag));
                    }
                }
                IMP_COL_IAT => {
                    let _ = write!(out, "{iat_addr:0w$X}", w = va_digits(*bits));
                }
                IMP_COL_ORDINAL => {
                    if let Some(ordinal) = ordinal {
                        let _ = write!(out, "{ordinal}");
                    }
                }
                _ => {}
            },
        }
    }

    fn cell_kind(&self, _col: usize) -> CellKind {
        CellKind::Text
    }

    /// Библиотека — акцентом (жирности в теме нет).
    fn row_style(&self) -> Option<RowStyle> {
        match self {
            Self::Library { .. } => Some(RowStyle { fg: Some(accent()), ..RowStyle::default() }),
            Self::Import { .. } => None,
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        match self {
            Self::Import { .. } if col != IMP_COL_NAME => dim_cell(),
            _ => None,
        }
    }

    /// Tooltip: у импорта — куда ведёт клик (VA IAT-слота и имя импорта);
    /// у библиотеки — свернуть/развернуть.
    fn hover_text(&self, _col: usize) -> Option<String> {
        Some(match self {
            // UI-V-20: подсказки — на языке интерфейса.
            Self::Library { name, count, loc, .. } => loc
                .t(Key::ImportTipLibrary)
                .replace("{name}", name)
                .replace("{count}", &count.to_string()),
            Self::Import { iat_addr, name, bits, loc, .. } => loc
                .t(Key::ImportTipGoto)
                .replace("{addr}", &format!("{:0w$X}", iat_addr, w = va_digits(*bits)))
                .replace("{name}", name),
        })
    }
}

/// Пара «узел → id арены»: возврат из [`ImportsTree::activated_addr`] и
/// адресация экспанда.
type NodeRef = (NodeId, ImportNode);

/// Дерево Импортов одного образа: арена (родители — библиотеки, дети —
/// импорты), состояние виджета и сохранение экспандов по имени библиотеки
/// (при пересборке из-за смены фильтра/сортировки/каталога).
///
/// Пересобирается только по смене ключа — `catalog_version`, `needle`,
/// `sort`, `bits`; свёрнутые группы наружу — через `TreeState::selected`
/// и `arena.get(id).expanded()`.
#[derive(Default)]
pub struct ImportsTree {
    pub arena: TreeArena<ImportNode>,
    pub state: TreeState,
    /// Библиотеки, которые пользователь свернул (по имени). При пересборке
    /// восстанавливаем `arena.set_expanded(root, false)` для этих имён.
    collapsed: HashSet<String>,
    /// Ключ последней пересборки — по нему решаем, нужна ли новая арена.
    key: Option<ImportsKey>,
    /// Сколько импортов прошло фильтр (свёрнутые тоже считаем — как в
    /// таблице). Для поля «показано N из M».
    shown: usize,
    /// Инкрементируется на каждую фактическую пересборку арены. Виджету
    /// `egui-vtree` версия не нужна (арена своя), но потребитель может
    /// поймать факт пересборки для сброса своего кэша строк / курсора.
    rebuilt_gen: u64,
}

impl ImportsTree {
    /// Пересобрать арену, если ключ (`catalog_version`, фильтр, сортировка,
    /// разрядность) сменился. Экспанды восстанавливаются по имени
    /// библиотеки: свёрнутый `KERNEL32.dll` в новой сортировке остаётся
    /// свёрнутым, даже если оказался в другой позиции списка.
    pub fn ensure(
        &mut self,
        src: &[ImportRow],
        catalog_version: u64,
        needle: &str,
        sort: Option<(usize, bool)>,
        bits: u32,
        loc: Locale,
    ) {
        if self.key.as_ref().is_some_and(|k| k.matches(catalog_version, needle, sort, bits, loc)) {
            return;
        }
        // Активный фильтр раскрывает все группы (не хотим прятать
        // совпадения); свёрнутость запомнена, но сейчас не применяется.
        let apply_collapsed = needle.is_empty();
        let (arena, shown) = build_arena(
            src,
            needle,
            sort,
            bits,
            loc,
            if apply_collapsed { &self.collapsed } else { &EMPTY_COLLAPSED },
        );
        self.arena = arena;
        self.shown = shown;
        self.key = Some(ImportsKey { catalog_version, needle: needle.to_owned(), sort, bits, loc });
        self.rebuilt_gen = self.rebuilt_gen.wrapping_add(1);
        // Курсор/выделение переносить нельзя — id узлов новой арены другие;
        // виджет сам почистит стало-невалидные ссылки.
    }

    /// Число фактических пересборок арены (для тестов/диагностики).
    #[cfg(test)]
    #[must_use]
    pub fn rebuilt_gen(&self) -> u64 {
        self.rebuilt_gen
    }

    /// Свернуть/развернуть библиотеку — пользовательский клик по строке
    /// `Library` из `imports_pane` (клик по треугольнику виджет обрабатывает
    /// сам). Синхронно обновляет и арену, и множество `collapsed`.
    pub fn toggle_library(&mut self, id: NodeId) {
        if self.arena.toggle_expand(id).is_some() {
            self.record_expand(id);
        }
    }

    /// Уведомление от виджета, что пользователь свернул/развернул узел
    /// (`TreeEvents::toggled_expand`). Читает актуальное состояние из
    /// арены и обновляет множество `collapsed`, чтобы пересборка при
    /// смене фильтра/сортировки его учитывала.
    pub fn record_expand(&mut self, id: NodeId) {
        let Some(node) = self.arena.get(id) else { return };
        // Толькая библиотеки живут в `collapsed`; импорты не сворачиваются.
        let ImportNode::Library { name, .. } = node.data() else { return };
        let name = name.clone();
        if node.expanded() {
            self.collapsed.remove(&name);
        } else {
            self.collapsed.insert(name);
        }
    }

    /// Сколько импортов прошло фильтр (свёрнутые тоже) — для «N из M».
    #[must_use]
    pub fn shown(&self) -> usize {
        self.shown
    }

    /// Возвращает `(NodeId, ImportNode)` строки клика/Enter/двойного клика.
    /// Копия узла — потому что вызывающий обычно потом трогает `arena`
    /// (`toggle_library`), и одновременно держать `&Node<T>` нельзя.
    #[must_use]
    pub fn node_of(&self, id: NodeId) -> Option<NodeRef> {
        self.arena.get(id).map(|n| (id, n.data().clone()))
    }
}

static EMPTY_COLLAPSED: std::sync::LazyLock<HashSet<String>> =
    std::sync::LazyLock::new(HashSet::new);

/// Собрать арену дерева Импортов из плоских строк вида и ключа сортировки.
/// Возвращает арену и число показанных импортов (для «N из M»).
fn build_arena(
    src: &[ImportRow],
    needle: &str,
    sort: Option<(usize, bool)>,
    bits: u32,
    loc: Locale,
    collapsed: &HashSet<String>,
) -> (TreeArena<ImportNode>, usize) {
    let (col, asc) = sort.unwrap_or((IMP_COL_IAT, true));
    let directed = |ord: Ordering| if asc { ord } else { ord.reverse() };
    // Индексы импортов, прошедших фильтр (имя / библиотека / hex IAT /
    // ординал / метка отложенного импорта). Метка — та, что видна в ячейке
    // Имя ([`Key::ImportDelayTag`] языка интерфейса), плюс английская: «delay»
    // находит `/DELAYLOAD`-импорты и в русском интерфейсе.
    let delay_tags = [loc.t(Key::ImportDelayTag), Locale::En.t(Key::ImportDelayTag)];
    let mut idxs: Vec<usize> = src
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || filter_matches(&r.name, needle)
                || filter_matches(&r.library, needle)
                || r.importer.as_deref().is_some_and(|m| filter_matches(m, needle))
                || hex_matches(r.iat_addr, needle)
                || r.ordinal.is_some_and(|o| o.to_string().contains(needle))
                || (r.delay && delay_tags.iter().any(|t| filter_matches(t, needle)))
        })
        .map(|(i, _)| i)
        .collect();
    idxs.sort_by(|&a, &b| {
        let (a, b) = (&src[a], &src[b]);
        directed(match col {
            IMP_COL_ORDINAL => a.ordinal.unwrap_or(u16::MAX).cmp(&b.ordinal.unwrap_or(u16::MAX)),
            IMP_COL_NAME => cmp_ignore_ascii_case(&a.name, &b.name),
            _ => a.iat_addr.cmp(&b.iat_addr),
        })
    });
    // Группируем по DLL, сохраняя порядок первого вхождения (после
    // сортировки импортов). У дампа — по паре (модуль-импортёр, DLL): иначе
    // `KERNEL32.dll` сотни модулей слились бы в одну группу (R2). У PE
    // импортёра нет, и подпись группы — имя DLL, как прежде.
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for i in idxs {
        let label = import_group_label(&src[i]);
        match groups.iter_mut().find(|(name, _)| name.eq_ignore_ascii_case(&label)) {
            Some((_, items)) => items.push(i),
            None => groups.push((label, vec![i])),
        }
    }
    // Сортируем группы: по IAT — по первому слоту в направлении, иначе — по имени.
    groups.sort_by(|(a, ai), (b, bi)| match col {
        IMP_COL_IAT => {
            let first = |items: &[usize]| items.first().map_or(0, |&i| src[i].iat_addr);
            directed(first(ai).cmp(&first(bi)))
        }
        _ => cmp_ignore_ascii_case(a, b),
    });

    let shown: usize = groups.iter().map(|(_, items)| items.len()).sum();
    let mut arena = TreeArena::<ImportNode>::new();
    for (lib, items) in groups {
        let root = arena.add_root(ImportNode::Library {
            name: lib.clone(),
            count: items.len(),
            bits,
            loc,
        });
        for i in items {
            let r = &src[i];
            let _ = arena.add_child(
                root,
                ImportNode::Import {
                    library: r.library.clone(),
                    iat_addr: r.iat_addr,
                    ordinal: r.ordinal,
                    name: r.name.clone(),
                    delay: r.delay,
                    bits,
                    loc,
                },
            );
        }
        // По умолчанию библиотека раскрыта — `TreeArena::add_root` создаёт
        // узел свёрнутым; наш UX хочет обратного (импорты сразу видны).
        // Свёрнутые пользователем DLL остаются в `collapsed` — не
        // разворачиваем их.
        let _ = arena.set_expanded(root, !collapsed.contains(&lib));
    }
    (arena, shown)
}

/// Подпись группы импортов: `{importer} → {library}` у дампа, `library`
/// у PE.
fn import_group_label(r: &crate::view::ImportRow) -> String {
    match &r.importer {
        Some(importer) => format!("{importer} \u{2192} {}", r.library),
        None => r.library.clone(),
    }
}

/// Ключ пересборки арены: то, от чего зависит её содержимое (кроме
/// свёрнутых групп, которые обновляются синхронно с `toggle_library`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ImportsKey {
    catalog_version: u64,
    needle: String,
    sort: Option<(usize, bool)>,
    bits: u32,
    loc: Locale,
}

impl ImportsKey {
    fn matches(
        &self,
        catalog_version: u64,
        needle: &str,
        sort: Option<(usize, bool)>,
        bits: u32,
        loc: Locale,
    ) -> bool {
        self.catalog_version == catalog_version
            && self.needle == needle
            && self.sort == sort
            && self.bits == bits
            && self.loc == loc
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
            || hex_matches(r.addr, needle)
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
        filter_matches(&self.name, needle) || hex_matches(self.size, needle)
    }
}

/// Контекст таблицы окна «Строки» (B6): разрядность образа для VA-колонки,
/// локализованные подписи ASCII/UTF-16.
///
/// UI-V-4 (аудит 2026-09-23): строки таблицы — сами `StrRow` образа
/// ([`egui_vtable::virtual_table_with`]); раньше каждый кадр собирался
/// `Vec` обёрток на все (до 100k) строки.
#[derive(Clone, Copy, Debug)]
pub struct StringsCtx {
    pub bits: u32,
    pub ascii_label: &'static str,
    pub utf16_label: &'static str,
}

impl StringsCtx {
    #[must_use]
    pub fn new(bits: u32, loc: Locale) -> Self {
        Self {
            bits,
            ascii_label: loc.t(Key::StringKindAscii),
            utf16_label: loc.t(Key::StringKindUtf16),
        }
    }

    fn kind_label(&self, row: &StrRow) -> &'static str {
        match row.kind {
            vect_db::StringKind::Ascii => self.ascii_label,
            vect_db::StringKind::Utf16 => self.utf16_label,
        }
    }
}

// Путь полностью: `TableRowCtx` в области видимости модуля сделал бы
// `matches`/`cell_style` у `TableRow`-строк неоднозначными.
impl egui_vtable::TableRowCtx<StringsCtx> for StrRow {
    fn cell(&self, cx: &StringsCtx, col: usize, out: &mut String) {
        out.clear();
        match col {
            STR_COL_ADDR => {
                let _ = write!(out, "{:0w$X}", self.addr, w = va_digits(cx.bits));
            }
            STR_COL_SEG => out.push_str(&self.segment),
            STR_COL_LEN => {
                let _ = write!(out, "{:X}", self.len);
            }
            STR_COL_KIND => out.push_str(cx.kind_label(self)),
            STR_COL_TEXT => out.push_str(&self.text),
            _ => {}
        }
    }

    fn cell_style(&self, _cx: &StringsCtx, col: usize) -> Option<CellStyle> {
        // Текст — «яркий» (без dim); остальное — приглушённое, как в других
        // каталожных окнах.
        if col == STR_COL_TEXT { None } else { dim_cell() }
    }

    /// Ничьи — по адресу: последовательное появление в секции.
    fn compare(&self, _cx: &StringsCtx, other: &Self, col: usize) -> Ordering {
        let (a, b) = (self, other);
        let by_addr = a.addr.cmp(&b.addr);
        match col {
            STR_COL_SEG => cmp_ignore_ascii_case(&a.segment, &b.segment).then(by_addr),
            STR_COL_LEN => a.len.cmp(&b.len).then(by_addr),
            STR_COL_KIND => (a.kind as u8).cmp(&(b.kind as u8)).then(by_addr),
            STR_COL_TEXT => cmp_ignore_ascii_case(&a.text, &b.text).then(by_addr),
            _ => by_addr,
        }
    }

    /// Фильтр по тексту, сегменту или hex-адресу.
    fn matches(&self, _cx: &StringsCtx, needle: &str) -> bool {
        let r = self;
        filter_matches(&r.text, needle)
            || filter_matches(&r.segment, needle)
            || hex_matches(r.addr, needle)
    }
}

#[cfg(test)]
mod tests {
    use egui_vtable::TableRow;

    use super::*;
    use crate::i18n::Locale;
    use crate::theme::accent;
    use crate::view::{ExportRow, LocalTypeKind, TypeRow};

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

    // Строит `ImportsTree` и печатает флаг `имя (count) +/-` для каждого
    // корня в порядке отрисовки (свёрнутая группа — с `-`, развёрнутая — с `+`).
    fn tree_summary(tree: &crate::catalog_rows::ImportsTree) -> Vec<String> {
        tree.arena
            .roots()
            .iter()
            .filter_map(|&root| {
                let node = tree.arena.get(root)?;
                let ImportNode::Library { name, count, .. } = node.data() else { return None };
                let mark = if node.expanded() { "+" } else { "-" };
                Some(format!("{name}({count}){mark}"))
            })
            .collect()
    }

    fn child_names(tree: &crate::catalog_rows::ImportsTree, root: usize) -> Vec<String> {
        let root_id = tree.arena.roots()[root];
        tree.arena
            .get(root_id)
            .map(|n| {
                n.children()
                    .iter()
                    .filter_map(|&c| tree.arena.get(c))
                    .filter_map(|c| match c.data() {
                        ImportNode::Import { name, .. } => Some(name.clone()),
                        ImportNode::Library { .. } => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn imp_row(addr: u64, name: &str, lib: &str, ord: Option<u16>) -> crate::view::ImportRow {
        crate::view::ImportRow {
            iat_addr: addr,
            ordinal: ord,
            name: name.into(),
            library: lib.into(),
            delay: false,
            importer: None,
        }
    }

    #[test]
    fn imports_tree_groups_by_dll_and_marks_expand_state() {
        // Дерево — корни-DLL по имени, дети-импорты по IAT: то, что раньше
        // делал `flatten_imports`, теперь строит `build_arena`, а виджет
        // `egui-vtree` показывает как настоящее дерево.
        let rows = vec![
            imp_row(0x30, "C", "ntdll.dll", None),
            imp_row(0x20, "B", "KERNEL32.dll", None),
            imp_row(0x10, "A", "ntdll.dll", None),
        ];
        let mut tree = crate::catalog_rows::ImportsTree::default();
        tree.ensure(&rows, 1, "", Some((IMP_COL_NAME, true)), 64, Locale::Ru);
        assert_eq!(tree_summary(&tree), ["KERNEL32.dll(1)+", "ntdll.dll(2)+"]);
        assert_eq!(child_names(&tree, 1), ["A", "C"]);
        assert_eq!(tree.shown(), 3);
    }

    /// R2: у дампа одна DLL у двух модулей — две группы «модуль → DLL»; у
    /// PE (`importer: None`) подпись прежняя.
    #[test]
    fn dump_imports_group_by_importer_and_library() {
        let from = |addr, name: &str, importer: &str| crate::view::ImportRow {
            importer: Some(importer.into()),
            ..imp_row(addr, name, "KERNEL32.dll", None)
        };
        let rows = vec![
            from(0x10, "A", "app.exe"),
            from(0x20, "B", "helper.dll"),
            from(0x30, "C", "app.exe"),
            imp_row(0x40, "D", "ntdll.dll", None),
        ];
        let mut tree = crate::catalog_rows::ImportsTree::default();
        tree.ensure(&rows, 1, "", None, 64, Locale::Ru);
        assert_eq!(
            tree_summary(&tree),
            [
                "app.exe \u{2192} KERNEL32.dll(2)+",
                "helper.dll \u{2192} KERNEL32.dll(1)+",
                "ntdll.dll(1)+"
            ]
        );
        // Фильтр по имени модуля-импортёра.
        tree.ensure(&rows, 1, "helper", None, 64, Locale::Ru);
        assert_eq!(tree_summary(&tree), ["helper.dll \u{2192} KERNEL32.dll(1)+"]);
    }

    #[test]
    fn imports_tree_collapses_by_library_name_and_survives_rebuild() {
        // Свёрнутая библиотека переживает смену сортировки/фильтра: имя
        // (не id арены) — ключ, по которому восстанавливаем экспанд.
        let rows =
            vec![imp_row(0x10, "A", "ntdll.dll", None), imp_row(0x20, "B", "KERNEL32.dll", None)];
        let mut tree = crate::catalog_rows::ImportsTree::default();
        // По умолчанию — сортировка по IAT ↑: ntdll (0x10) первой, K32 (0x20) второй.
        tree.ensure(&rows, 1, "", None, 64, Locale::Ru);
        assert_eq!(tree_summary(&tree), ["ntdll.dll(1)+", "KERNEL32.dll(1)+"]);
        let ntdll = tree.arena.roots()[0];
        tree.toggle_library(ntdll);
        assert_eq!(tree_summary(&tree), ["ntdll.dll(1)-", "KERNEL32.dll(1)+"]);
        // Пересобрали при смене сортировки — свёрнутость `ntdll` осталась.
        tree.ensure(&rows, 1, "", Some((IMP_COL_NAME, true)), 64, Locale::Ru);
        // По имени ↑ — KERNEL32.dll первой (ASCII: K < n).
        assert_eq!(tree_summary(&tree), ["KERNEL32.dll(1)+", "ntdll.dll(1)-"]);
        // Фильтр по имени `A` — раскрывает всё (совпадения не прячем).
        tree.ensure(&rows, 1, "a", Some((IMP_COL_NAME, true)), 64, Locale::Ru);
        assert_eq!(tree_summary(&tree), ["ntdll.dll(1)+"]);
        assert_eq!(child_names(&tree, 0), ["A"]);
    }

    #[test]
    fn import_node_cells_use_bits_for_iat_and_dim_group_ordinal_column() {
        // Ячейки узла — то, что видит `virtual_tree` через `TreeNode::cell`.
        // Группа: только колонка Имя непустая. Импорт: Имя, IAT (по bits),
        // Ординал. Стили: библиотека — акцентом, ячейки импорта (не Имя) —
        // приглушены.
        let node = ImportNode::Library {
            name: "kernel32.dll".into(),
            count: 3,
            bits: 64,
            loc: Locale::Ru,
        };
        let mut out = String::new();
        node.cell(IMP_COL_NAME, &mut out);
        assert_eq!(out, "kernel32.dll  (3)");
        node.cell(IMP_COL_IAT, &mut out);
        assert!(out.is_empty());
        assert_eq!(node.row_style().and_then(|s| s.fg), Some(accent()));
        let item = ImportNode::Import {
            library: "kernel32.dll".into(),
            iat_addr: 0x1_4000_3000,
            ordinal: Some(7),
            name: "GetProcAddress".into(),
            delay: false,
            bits: 64,
            loc: Locale::Ru,
        };
        item.cell(IMP_COL_IAT, &mut out);
        assert_eq!(out, "0000000140003000");
        item.cell(IMP_COL_ORDINAL, &mut out);
        assert_eq!(out, "7");
        item.cell(IMP_COL_NAME, &mut out);
        assert_eq!(out, "GetProcAddress");
        // Отложенный импорт — с меткой после имени, на языке интерфейса.
        let delayed = match item.clone() {
            ImportNode::Import { library, iat_addr, ordinal, name, bits, .. } => {
                ImportNode::Import {
                    library,
                    iat_addr,
                    ordinal,
                    name,
                    delay: true,
                    bits,
                    loc: Locale::En,
                }
            }
            ImportNode::Library { .. } => unreachable!(),
        };
        delayed.cell(IMP_COL_NAME, &mut out);
        assert_eq!(out, "GetProcAddress  [delay-load]");
        assert!(item.row_style().is_none());
        assert!(item.cell_style(IMP_COL_NAME).is_none(), "name keeps theme colour");
        assert!(item.cell_style(IMP_COL_IAT).is_some_and(|s| s.fg.is_some()), "numbers dimmed");
        // hover_text: у импорта — «Перейти к IAT…», у библиотеки — свернуть.
        assert!(item.hover_text(0).unwrap().starts_with("Перейти к IAT-слоту 0000000140003000"));
        assert!(node.hover_text(0).unwrap().contains("свернуть/развернуть"));
    }

    #[test]
    fn imports_tree_filter_keeps_matching_items_by_name_lib_iat_or_ordinal() {
        // Совпадение — по имени импорта, имени библиотеки, hex IAT, ординалу.
        let rows = vec![
            imp_row(0x10, "ExAllocatePool", "ntdll.dll", None),
            imp_row(0x20, "CreateFileW", "KERNEL32.dll", Some(12)),
        ];
        let mut tree = crate::catalog_rows::ImportsTree::default();
        tree.ensure(&rows, 1, "exalloc", Some((IMP_COL_NAME, true)), 64, Locale::Ru);
        assert_eq!(tree_summary(&tree), ["ntdll.dll(1)+"]);
        assert_eq!(tree.shown(), 1);
        tree.ensure(&rows, 1, "kernel", None, 64, Locale::Ru);
        assert_eq!(tree_summary(&tree), ["KERNEL32.dll(1)+"]);
        tree.ensure(&rows, 1, "20", None, 64, Locale::Ru);
        assert_eq!(tree.shown(), 1, "hex IAT match");
        tree.ensure(&rows, 1, "12", None, 64, Locale::Ru);
        assert_eq!(tree.shown(), 1, "ordinal match");
        tree.ensure(&rows, 1, "zzz", None, 64, Locale::Ru);
        assert!(tree.arena.is_empty());
    }

    /// The `[delay-load]` / `[отложенный]` tag shown after the name is
    /// matchable: "delay" finds the `/DELAYLOAD` imports in either UI
    /// language, the Russian tag in the Russian UI, and never an eager import.
    #[test]
    fn imports_filter_matches_the_delay_load_tag() {
        let mut delayed = imp_row(0x30, "MessageBoxW", "USER32.dll", None);
        delayed.delay = true;
        let rows = vec![imp_row(0x10, "CreateFileW", "KERNEL32.dll", None), delayed];
        let mut tree = crate::catalog_rows::ImportsTree::default();
        for (needle, loc) in [
            ("delay", Locale::En),
            ("[DELAY-LOAD]", Locale::En),
            ("delay", Locale::Ru),
            ("отложен", Locale::Ru),
        ] {
            tree.ensure(&rows, 1, needle, None, 64, loc);
            assert_eq!(tree_summary(&tree), ["USER32.dll(1)+"], "{needle:?} {loc:?}");
            assert_eq!(child_names(&tree, 0), ["MessageBoxW"]);
        }
        // The Russian tag is not a keyword of the English UI.
        tree.ensure(&rows, 1, "отложен", None, 64, Locale::En);
        assert!(tree.arena.is_empty());
    }

    #[test]
    fn imports_tree_rebuilds_only_on_key_change() {
        let rows = vec![imp_row(0x10, "A", "ntdll.dll", None)];
        let mut tree = crate::catalog_rows::ImportsTree::default();
        tree.ensure(&rows, 1, "", None, 64, Locale::Ru);
        let gen0 = tree.rebuilt_gen();
        tree.ensure(&rows, 1, "", None, 64, Locale::Ru);
        assert_eq!(tree.rebuilt_gen(), gen0, "same key — no rebuild");
        tree.ensure(&rows, 2, "", None, 64, Locale::Ru);
        assert!(tree.rebuilt_gen() > gen0, "new catalog version — rebuild");
        tree.ensure(&rows, 2, "a", None, 64, Locale::Ru);
        assert_eq!(tree.rebuilt_gen(), gen0 + 2, "filter changed — rebuild");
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

    /// UI-V-4: строки окна «Строки» — сами `StrRow` с контекстом таблицы.
    #[test]
    fn strings_rows_print_and_match_through_the_table_context() {
        use egui_vtable::TableRowCtx;
        let row = StrRow {
            addr: 0x1_4000_3000,
            segment: ".rdata".into(),
            len: 0x1a,
            kind: vect_db::StringKind::Utf16,
            text: "Hello World".into(),
        };
        let cx = StringsCtx::new(64, Locale::En);
        let mut out = String::new();
        row.cell(&cx, STR_COL_ADDR, &mut out);
        assert_eq!(out, "0000000140003000");
        row.cell(&cx, STR_COL_LEN, &mut out);
        assert_eq!(out, "1A");
        row.cell(&cx, STR_COL_KIND, &mut out);
        assert_eq!(out, Locale::En.t(Key::StringKindUtf16));
        assert!(row.matches(&cx, "world"));
        assert!(row.matches(&cx, "rdata"));
        assert!(row.matches(&cx, "3000"));
        assert!(!row.matches(&cx, "qqq"));
        assert!(row.cell_style(&cx, STR_COL_TEXT).is_none());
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
        // Ширины теперь через `Sizing::Chars(digits)` — крейт сам считает
        // glyph_width из темы, потребитель ни `Ui`, ни `TableTheme` не
        // передаёт.
        let imports = import_columns(Locale::Ru, 64);
        let exports = export_columns(Locale::Ru, 64);
        let types = type_columns(Locale::Ru);
        assert_eq!(imports.len(), 3);
        assert_eq!(exports.len(), 3);
        assert_eq!(types.len(), 2);
        for c in imports.iter().chain(&exports).chain(&types) {
            assert!(!c.hideable, "{}: no column menu", c.name);
            assert!(c.sortable, "{}: the header is the sort control", c.name);
        }
        assert_eq!(imports[IMP_COL_IAT].name, "IAT");
        assert!(
            imports[IMP_COL_IAT].mono && imports[IMP_COL_IAT].align == egui_vtable::Align::Right
        );
        assert!(matches!(imports[IMP_COL_NAME].sizing, egui_vtable::Sizing::Stretch(_)));
        assert!(matches!(exports[EXP_COL_NAME].sizing, egui_vtable::Sizing::Stretch(_)));
        assert!(matches!(types[TYPE_COL_NAME].sizing, egui_vtable::Sizing::Stretch(_)));
        assert!(matches!(imports[IMP_COL_IAT].sizing, egui_vtable::Sizing::Chars(16)));
        // `[main entry]` стоит в колонке ординала — она не уже этой подписи
        // (`max(5, len("[main entry]"))` = 12).
        assert!(
            matches!(exports[EXP_COL_ORDINAL].sizing, egui_vtable::Sizing::Chars(n) if n >= 12)
        );
        let x86 = import_columns(Locale::Ru, 32);
        assert!(matches!(x86[IMP_COL_IAT].sizing, egui_vtable::Sizing::Chars(8)));
    }
}
