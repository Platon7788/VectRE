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
use egui_vtable::{Borders, CellStyle, ColumnDef, Selection, TableConfig, TableRow, TableState};

use crate::catalog_rows::{EXP_COL_NAME, IMP_COL_IAT, ImportsTree, TYPE_COL_NAME};
use crate::i18n::{Key, Locale};
use crate::sample_probe::SectionInfo;
use crate::theme::muted;
use crate::view::FunctionRow;

/// Case-insensitive substring match (ASCII-aware, no per-row allocation beyond
/// the needle).
#[must_use]
///
/// UI-V-17 (аудит 2026-09-23): без аллокаций — раньше две строчные копии
/// на каждую строку каждого кадра (50k функций × кадр). ASCII-регистр
/// игнорируется, прочие байты сравниваются как есть (как и раньше).
pub fn filter_matches(hay: &str, needle: &str) -> bool {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    if n.is_empty() {
        return true;
    }
    n.len() <= h.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Фильтр по числу в нижнем hex без ведущих нулей (как `{:x}`), без
/// `format!` на строку.
pub fn hex_matches(value: impl Into<u64>, needle: &str) -> bool {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 16];
    let mut v: u64 = value.into();
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = DIGITS[(v & 0xF) as usize];
        v >>= 4;
        if v == 0 {
            break;
        }
    }
    let hex = std::str::from_utf8(&buf[i..]).unwrap_or_default();
    filter_matches(hex, needle)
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

/// Колонка VA/чисел: моноширинная, вправо, ширина под `digits` символов
/// mono-шрифта (см. [`egui_vtable::Sizing::Chars`]). Крейт сам берёт шрифт из
/// темы и считает glyph_width — потребитель больше не копирует
/// `CELL_PAD_X`/`SORT_ARROW_W` и не тянет за собой `Ui`/`TableTheme` в API
/// колонок. Подпись колонки печатается пропорциональным шрифтом; на
/// коротких VA (8 hex-цифр) заголовок вроде «Ordinal» шире данных, поэтому
/// берём максимум длины подписи и `digits` — иначе виджет обрезал бы
/// заголовок в «Or…».
///
/// `.min(...)` — страховка на случай, если тестовый `Context` без наших
/// шрифтов измерит `0` как узкий глиф и колонка схлопнется. Оценка сверху
/// по мнемонической ширине ~7 px на моно-цифру: не изменит поведения в
/// прод-рендере, где `Chars` даст более точное число.
pub(crate) fn hex_column(name: &str, digits: usize) -> ColumnDef {
    let width = digits.max(name.chars().count());
    let chars = u16::try_from(width).unwrap_or(u16::MAX);
    let min_px = 7.0 * width as f32 + 24.0;
    ColumnDef::new(name)
        .chars(chars)
        .align(egui_vtable::Align::Right)
        .mono(true)
        .hideable(false)
        .min(min_px)
}

/// Колонки Сегментов: Имя тянется, Старт — по разрядности образа. Порядок
/// секций — порядок в образе: заголовки без сортировки.
pub fn segment_columns(loc: Locale, bits: u32) -> [ColumnDef; 2] {
    [
        ColumnDef::new(loc.t(Key::ColName)).stretch(1.0).min(80.0).sortable(false).hideable(false),
        hex_column(loc.t(Key::ColStart), crate::shell::va_digits(bits)).sortable(false),
    ]
}

/// Колонки Функций: Имя тянется (не уже 140 — в узкой панели она
/// схлопывалась в ноль), Старт — по разрядности образа; сортировка по любой.
pub fn function_columns(loc: Locale, bits: u32) -> [ColumnDef; 2] {
    [
        ColumnDef::new(loc.t(Key::ColName)).stretch(1.0).min(140.0).hideable(false),
        hex_column(loc.t(Key::ColStart), crate::shell::va_digits(bits)),
    ]
}

/// Конфиг всех таблиц на `virtual_table`: без внешней рамки (она у
/// `pane_box` или у рамы окна), линии между строками, одиночное выделение,
/// клавиатура и Ctrl+C.
/// Follow-newest выключен: список функций растёт во время discovery, и
/// таблица не должна уезжать к последней строке. Крейт живой — новые поля
/// берём из `Default`, а не ломаем сборку.
#[must_use]
#[allow(clippy::field_reassign_with_default)] // TableConfig — non_exhaustive
pub fn table_config() -> TableConfig {
    // `TableConfig` теперь `#[non_exhaustive]` (крейт живой, поля
    // добавляются) — литерал с `..Default::default()` из внешнего крейта
    // запрещён. Стартуем из дефолта и перезаписываем свои поля.
    let mut c = TableConfig::default();
    c.row_h = VT_ROW_H;
    c.borders = Borders { outer: false, inner_h: true, inner_v: false };
    c.selection = Selection::Single;
    c.auto_scroll_on_append = false;
    c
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
            || hex_matches(self.addr, needle)
            || hex_matches(self.rva, needle)
    }

    /// Устойчивый ключ строки — адрес функции: разный у любых двух функций и
    /// не зависит от их номера в списке. Крейт переносит по нему выделение и
    /// курсор при смене `rows_version` (autodiscovery подгружает функции,
    /// список растёт и переупорядочивается) — выделение не уезжает на чужую
    /// строку.
    fn key(&self) -> Option<u64> {
        Some(self.addr)
    }
}

/// Контекст таблицы Сегментов: разрядность образа для VA и язык подсказок
/// (UI-V-20). RV-H H4 (31): строки таблицы — сами секции пробы
/// ([`TableRowCtx`]); прежде на каждый кадр собирался `Vec` обёрток — у
/// дампа 10^4–10^5 регионов.
#[derive(Debug, Clone, Copy)]
pub struct SegmentCtx {
    pub bits: u32,
    pub loc: crate::i18n::Locale,
}

/// Есть ли у секции адреса: заголовочные «секции» дампа их не имеют — у
/// такой строки нет VA и перехода.
#[must_use]
pub fn section_has_va(section: &SectionInfo) -> bool {
    section.start != 0 || section.end != 0
}

impl egui_vtable::TableRowCtx<SegmentCtx> for SectionInfo {
    fn cell(&self, ctx: &SegmentCtx, col: usize, out: &mut String) {
        out.clear();
        match col {
            SEG_COL_NAME => out.push_str(&self.name),
            SEG_COL_START if section_has_va(self) => {
                let _ = write!(out, "{:0w$X}", self.start, w = crate::shell::va_digits(ctx.bits));
            }
            SEG_COL_START => out.push('—'),
            _ => {}
        }
    }

    fn cell_style(&self, _ctx: &SegmentCtx, col: usize) -> Option<CellStyle> {
        if col == SEG_COL_NAME { None } else { dim_cell() }
    }

    fn compare(&self, _ctx: &SegmentCtx, other: &Self, col: usize) -> Ordering {
        match col {
            SEG_COL_NAME => cmp_ignore_ascii_case(&self.name, &other.name),
            _ => self.start.cmp(&other.start),
        }
    }

    fn matches(&self, _ctx: &SegmentCtx, needle: &str) -> bool {
        filter_matches(&self.name, needle)
    }

    /// Ключ строки — начало секции: у секций без адреса (`— `) он `0`, но
    /// секции без адреса всегда одна на дамп (`headers`), и коллизий не
    /// бывает. Крейт переносит по нему выделение при пересборке списка.
    fn key(&self, _ctx: &SegmentCtx) -> Option<u64> {
        Some(self.start)
    }

    /// Tooltip колонок: у клика по строке — переход к началу секции в
    /// листинге, у ячейки VA — сам VA как подпись. Пустое hover_text у
    /// «headers»-строки без адреса — там переходить некуда.
    fn hover_text(&self, ctx: &SegmentCtx, col: usize) -> Option<String> {
        if !section_has_va(self) {
            return None;
        }
        use crate::i18n::Key;
        Some(match col {
            SEG_COL_NAME => ctx
                .loc
                .t(Key::SegmentTipGoto)
                .replace("{name}", &self.name)
                .replace("{addr}", &crate::shell::format_va(self.start, ctx.bits)),
            SEG_COL_START => ctx.loc.t(Key::SegmentTipStart).replace("{name}", &self.name),
            _ => return None,
        })
    }
}

/// Строка с контекстом как обычная [`TableRow`] — для проверок сортировки и
/// ячеек в тестах (виджет получает контекст сам, `virtual_table_with`).
#[cfg(test)]
pub(crate) struct Bound<'a, R, C>(pub &'a R, pub C);

#[cfg(test)]
impl<R: egui_vtable::TableRowCtx<C>, C> TableRow for Bound<'_, R, C> {
    fn cell(&self, col: usize, out: &mut String) {
        R::cell(self.0, &self.1, col, out);
    }
    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        R::cell_style(self.0, &self.1, col)
    }
    fn compare(&self, other: &Self, col: usize) -> Ordering {
        R::compare(self.0, &self.1, other.0, col)
    }
    fn matches(&self, needle: &str) -> bool {
        R::matches(self.0, &self.1, needle)
    }
    fn key(&self) -> Option<u64> {
        R::key(self.0, &self.1)
    }
    fn hover_text(&self, col: usize) -> Option<String> {
        R::hover_text(self.0, &self.1, col)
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
    /// Окно «Строки» образца (STR-UI): открыто ли, фильтр, сортировка,
    /// прокрутка, выделение, порядок показа. Своё у каждой вкладки;
    /// закрытие вкладки отпускает его вместе с этими таблицами.
    pub strings: crate::strings_window::StringsWindow,
    /// Дерево Импортов: арена `egui-vtree` (DLL→импорт) + `TreeState` +
    /// множество свёрнутых библиотек по имени, чтобы экспанды переживали
    /// смену фильтра/сортировки. `imports: TableState` больше не хранит
    /// строки, а только маркер сортировки для заголовка (клик — внешняя,
    /// арена пересобирается).
    pub imports_tree: ImportsTree,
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
    /// CFG текущей функции на `egui-graph`: камера, выделение, история.
    /// Своя у каждой вкладки, чтобы при переключении образа возвращаться в
    /// ту же камеру. При смене функции — `state.reset()` / `fit_all()` (в
    /// панели по факту).
    pub cfg_graph: egui_graph::GraphState,
    /// Настройки CFG-графа: колесо-zoom, миникарта, T/F, пульс, стиль
    /// рёбер — переключаются из тулбара графа. Своя у образа: настройки
    /// сохраняются, пока вкладка открыта.
    pub cfg_config: egui_graph::GraphConfig,
    /// Кэш построенного `Graph<u64>` для CFG ([`GraphKey`]: адрес
    /// entry-блока и содержимое снимка). Раньше `Graph::new()` строился
    /// **каждый кадр** — `instance_id` рос, `ensure_layout` делал полный
    /// re-layout, а `fit_on_change` затирал камеру пользователя. Кэш
    /// убирает это ретригерение и делает зум/панораму стабильными между
    /// кадрами.
    pub cfg_graph_cache: Option<(GraphKey, egui_graph::Graph<u64>)>,
    /// Flow xrefs: центр = функция, слева `to`, справа `from`. Своя у
    /// каждой вкладки — камера сохраняется до закрытия.
    pub xref_graph: egui_graph::GraphState,
    /// Настройки Flow-графа: Editor-preset (n8n), LeftRight, curved,
    /// пульс включён (n8n «поток данных») — тоже переключаются из тулбара.
    pub xref_config: egui_graph::GraphConfig,
    /// Кэш построенного flow-графа xrefs ([`GraphKey`]: адрес функции и
    /// версии имён — её собственного и снимка с именами соседей). См.
    /// комментарий у `cfg_graph_cache` — та же логика.
    pub xref_graph_cache: Option<(GraphKey, egui_graph::Graph<u64>)>,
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

/// Ключ кэша построенного графа (RV-H H3, находка 17). `func` — функция:
/// другая функция — новый граф и камера «показать всё». `content` — то,
/// что из снимка попало в узлы (light/full, версия имён, с которой снимок
/// напечатан): перепечатанный после переименования снимок той же функции
/// даёт новый граф с новыми подписями, камера пользователя остаётся.
/// Прежде ключом был один адрес — пересобранный снимок с новыми именами
/// показывался старым графом.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphKey {
    pub func: u64,
    pub content: u64,
}

impl GraphKey {
    /// Ключ из функции и любых частей содержимого (хеш).
    #[must_use]
    pub fn new(func: u64, content: impl std::hash::Hash) -> Self {
        use std::hash::{BuildHasher as _, BuildHasherDefault, DefaultHasher};
        Self { func, content: BuildHasherDefault::<DefaultHasher>::default().hash_one(content) }
    }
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
            strings: crate::strings_window::StringsWindow::default(),
            imports_tree: ImportsTree::default(),
            synced_pos: None,
            synced_rva: None,
            selected_type: None,
            synced_type: None,
            cfg_graph: egui_graph::GraphState::default(),
            cfg_config: crate::graph::cfg_config(),
            cfg_graph_cache: None,
            xref_graph: egui_graph::GraphState::default(),
            xref_config: crate::graph::xref_config(),
            xref_graph_cache: None,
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

    /// UI-V-17: сравнение без аллокаций ведёт себя как прежнее
    /// `to_ascii_lowercase().contains(...)`.
    #[test]
    fn filter_and_hex_matching_is_case_insensitive_and_alloc_free() {
        assert!(filter_matches("CreateFileW", "filew"));
        assert!(filter_matches("CreateFileW", "FILEW"));
        assert!(filter_matches("anything", ""));
        assert!(!filter_matches("ab", "abc"));
        assert!(filter_matches("Строка", "рок"), "non-ASCII bytes compare as is");
        assert!(hex_matches(0x1400_1000u64, "14001"));
        assert!(hex_matches(0u64, "0"));
        assert!(hex_matches(0xABCu32, "abc"));
        assert!(!hex_matches(0x10u64, "010"), "no leading zeros, like {{:x}}");
    }

    fn frow(name: &str, rva: u64) -> crate::view::FunctionRow {
        crate::view::FunctionRow::folded(0x1_4000_0000 + rva, 0x1_4000_0000, Some(name), None)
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
        // моно, вправо, ширина под 16 hex-цифр (x64) или 8 (x86) через
        // `Sizing::Chars` (крейт сам считает glyph_width из темы); обе
        // сортируемые, ни одной скрываемой.
        let cols = function_columns(Locale::Ru, 64);
        let names: Vec<&str> = cols.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, [Locale::Ru.t(Key::ColName), Locale::Ru.t(Key::ColStart)]);
        assert!(!names.iter().any(|n| *n == "Длина" || *n == "Length"), "{names:?}");
        for c in &cols {
            assert!(c.sortable, "{}: the header is the sort control", c.name);
            assert!(!c.hideable, "{}: no column menu", c.name);
        }
        assert!(matches!(cols[FN_COL_NAME].sizing, egui_vtable::Sizing::Stretch(_)));
        assert_eq!(cols[FN_COL_NAME].min, 140.0);
        assert!(cols[FN_COL_START].mono && cols[FN_COL_START].align == egui_vtable::Align::Right);
        assert!(
            matches!(cols[FN_COL_START].sizing, egui_vtable::Sizing::Chars(16)),
            "x64: 16 hex digits",
        );
        let x86 = function_columns(Locale::En, 32);
        assert!(matches!(x86[FN_COL_START].sizing, egui_vtable::Sizing::Chars(8)), "x86: 8 digits",);
        assert_eq!(x86[FN_COL_START].name, "Start");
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

        let x86 =
            crate::view::FunctionRow::folded(0x40_1000, 0x40_0000, Some("f"), None).with_bits(32);
        x86.cell(FN_COL_START, &mut out);
        assert_eq!(out, "00401000", "8 hex digits for a 32-bit image");
    }

    #[test]
    fn segment_rows_print_the_start_by_image_bits_and_dash_without_a_va() {
        let text = crate::sample_probe::SectionInfo {
            name: ".text".into(),
            start: 0x40_1000,
            end: 0x41_0000,
            executable: true,
        };
        let no_va = crate::sample_probe::SectionInfo {
            name: "hdr".into(),
            start: 0,
            end: 0,
            executable: false,
        };
        let ctx = SegmentCtx { bits: 32, loc: crate::i18n::Locale::Ru };
        let rows = [Bound(&text, ctx), Bound(&no_va, ctx)];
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
    fn image_tables_default_to_the_old_sorts() {
        // Сортировка стартует с той же колонки, что и раньше, чтобы
        // раскладка сессии не менялась: подсказка `shown / total` теперь
        // берётся не из своего кэша, а из `TableState::visible_len()` —
        // виджет сам держит эту цифру после каждого кадра, `ShownCount`
        // удалён.
        let t = ImageTables::default();
        assert_eq!(t.functions.sort(), Some((FN_COL_START, true)), "как до A8: по старту");
        assert_eq!(t.imports.sort(), Some((IMP_COL_IAT, true)), "как до A8b: по IAT");
        assert_eq!(t.exports.sort(), Some((EXP_COL_NAME, true)), "по имени");
        assert_eq!(t.types.sort(), Some((TYPE_COL_NAME, true)), "по имени");
        assert_eq!(t.segments.sort(), None, "порядок образа");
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
