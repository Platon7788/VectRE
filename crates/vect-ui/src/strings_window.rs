//! Окно «Строки» образца (STR-UI, владелец 2026-09-29): инструментальное
//! окно `egui-window` со встроенной `egui-vtable` — строки **одного**
//! образца. Открывается чипом «Строки» на панели инструментов; у каждой
//! вкладки образца своё окно (своё место, размер, фильтр, сортировка,
//! прокрутка и выделение — в [`crate::vtable::ImageTables::strings`]),
//! закрытие вкладки отпускает его вместе с остальными таблицами образа.
//! Рисуется окно только текущей вкладки: переход из окна идёт в листинг
//! именно этого образца.
//!
//! **Колонки:** адрес (VA тем же форматом, что листинг), секция, вид, длина
//! (байты, hex), текст (управляющие символы экранированы, длинный текст
//! обрезан — целиком в подсказке), XREF (число ссылок).
//!
//! **Вид — из данных.** Подписи видов даёт [`kind_label`], флажки фильтра
//! видов строятся по видам, что есть в строках образа, сортировка по виду —
//! [`kind_rank`]. Новый вид `vect_db::StringKind` (ANSI с кодовой
//! страницей, UTF-8, UTF-16BE, UTF-32 — стадия STR) добавляет одну ветку в
//! эти две функции; окно, фильтр и колонки не меняются.
//!
//! **Масштаб 10⁵–10⁶ строк.** Таблица получает не сами строки, а порядок
//! показа — срез индексов [`StrIx`] (сортировка у всех колонок внешняя,
//! фильтра у виджета нет): за кадр виджет делает только свою работу над
//! видимыми строками. Порядок (фильтр + сортировка) считает
//! [`compute_order`] один раз на ключ `(строки, счёт ссылок, фильтр,
//! сортировка)`: до [`SYNC_LIMIT`] строк — сразу, больше — фоновым потоком
//! с отменой устаревшего расчёта; пока он идёт, на экране прежний порядок и
//! «фильтрация…» в строке состояния.
//!
//! **XREF.** Счёт — одним заданием пула на все строки (`Job::StringXrefs`):
//! три набора ссылок на данные — memo salsa, на строку три двоичных поиска
//! (см. `worker::string_xref_counts`; mshtml.dll, 275 тыс. строк — 74 мс).
//! Пока discovery не кончилась, счёта нет: колонка пуста, в строке состояния
//! — почему.
//!
//! Замер — `strings_window_measure` (`#[ignore]`, release): кадр окна
//! 0,1 мс в покое и 0,5–0,6 мс при прокрутке и на 275 тыс., и на 10⁶ строк;
//! порядок на 10⁶ — 30–100 мс фильтр, 0,2–0,65 с сортировка (в фоне).

use std::cmp::Ordering;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use egui_vtable::{CellStyle, ColumnDef, TableRowCtx, TableState, virtual_table_with};
use vect_db::StringKind;

use crate::i18n::{Key, Locale};
use crate::shell::va_digits;
use crate::theme::{danger, muted};
use crate::view::{LoadState, StrRow};
use crate::vtable::{cmp_ignore_ascii_case, dim_cell, hex_column};
use crate::windows::{WindowSpec, tool_window};

pub(crate) const COL_ADDR: usize = 0;
pub(crate) const COL_SEG: usize = 1;
pub(crate) const COL_KIND: usize = 2;
pub(crate) const COL_LEN: usize = 3;
pub(crate) const COL_TEXT: usize = 4;
pub(crate) const COL_XREFS: usize = 5;

/// До стольких строк порядок считается сразу, на потоке UI (≤ единиц мс);
/// больше — фоновым потоком.
pub(crate) const SYNC_LIMIT: usize = 20_000;
/// Текст ячейки — не длиннее (дальше `…`): галея шире окна не нужна.
const TEXT_CELL_MAX: usize = 512;
/// Текст подсказки — не длиннее.
const TEXT_TIP_MAX: usize = 4096;
/// Подсказка у текста — с этой длины (короче виден целиком).
const TEXT_TIP_FROM: usize = 40;
/// Предел скомпилированного выражения: опечатка вида `a{100000}` —
/// ошибка в строке фильтра, а не гигабайт памяти.
const REGEX_SIZE_LIMIT: usize = 4 << 20;
/// Как часто фоновый расчёт проверяет отмену.
const CANCEL_STRIDE: usize = 8192;

pub(crate) const STRINGS_WINDOW: WindowSpec =
    WindowSpec::sized([140.0, 90.0], [900.0, 540.0], [480.0, 260.0], [1800.0, 1200.0])
        .collapsible();

/// Подпись вида строки.
#[must_use]
pub(crate) fn kind_label(kind: StringKind, loc: Locale) -> &'static str {
    match kind {
        StringKind::Ascii => loc.t(Key::StringKindAscii),
        StringKind::Utf16 => loc.t(Key::StringKindUtf16),
    }
}

/// Порядок видов в сортировке и во флажках фильтра.
#[must_use]
pub(crate) fn kind_rank(kind: StringKind) -> u8 {
    match kind {
        StringKind::Ascii => 0,
        StringKind::Utf16 => 1,
    }
}

/// Фильтр окна: текст (подстрока без учёта регистра или регулярное
/// выражение — по тексту строки), скрытые виды, наименьшая длина в
/// символах.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StringsFilter {
    pub text: String,
    pub regex: bool,
    pub hidden_kinds: Vec<StringKind>,
    pub min_len: u32,
}

/// Ключ сортировки таблицы: `(колонка, по возрастанию)`.
pub(crate) type Sort = Option<(usize, bool)>;

/// Сопоставитель текста фильтра. Подстрока — то же выражение из
/// экранированного текста: регистр сравнивается по Unicode, поиск —
/// быстрый поиск литерала крейта `regex`.
pub(crate) struct Matcher(Option<regex::Regex>);

impl Matcher {
    /// `Err` — неверное регулярное выражение (текст ошибки — пользователю).
    pub(crate) fn new(f: &StringsFilter) -> Result<Self, String> {
        let pattern = if f.regex { f.text.clone() } else { regex::escape(f.text.trim()) };
        if pattern.is_empty() {
            return Ok(Self(None));
        }
        regex::RegexBuilder::new(&pattern)
            .case_insensitive(true)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map(|r| Self(Some(r)))
            .map_err(|e| e.to_string())
    }

    fn is_match(&self, text: &str) -> bool {
        self.0.as_ref().is_none_or(|r| r.is_match(text))
    }
}

/// Строка проходит фильтр.
fn passes(row: &StrRow, f: &StringsFilter, m: &Matcher) -> bool {
    !f.hidden_kinds.contains(&row.kind)
        && (f.min_len == 0 || row.text.chars().count() >= f.min_len as usize)
        && m.is_match(&row.text)
}

fn xref_at(xrefs: Option<&[u32]>, i: u32) -> Option<u32> {
    xrefs.and_then(|x| x.get(i as usize).copied())
}

/// Порядок двух строк по колонке; ничьи — по адресу (порядок появления),
/// затем по индексу: порядок полный.
fn cmp_rows(rows: &[StrRow], xrefs: Option<&[u32]>, col: usize, a: u32, b: u32) -> Ordering {
    let (x, y) = (&rows[a as usize], &rows[b as usize]);
    let by_addr = x.addr.cmp(&y.addr).then(a.cmp(&b));
    match col {
        COL_SEG => cmp_ignore_ascii_case(&x.segment, &y.segment).then(by_addr),
        COL_KIND => kind_rank(x.kind).cmp(&kind_rank(y.kind)).then(by_addr),
        COL_LEN => x.len.cmp(&y.len).then(by_addr),
        COL_TEXT => cmp_ignore_ascii_case(&x.text, &y.text).then(by_addr),
        COL_XREFS => xref_at(xrefs, a).cmp(&xref_at(xrefs, b)).then(by_addr),
        _ => by_addr,
    }
}

/// Порядок показа: индексы строк, прошедших фильтр, в порядке сортировки.
/// `Ok(None)` — расчёт отменён (`cancelled`), `Err` — неверное выражение.
/// Строки образа уже по адресу: сортировка «адрес ↑» — без сортировки.
pub(crate) fn compute_order(
    rows: &[StrRow],
    xrefs: Option<&[u32]>,
    filter: &StringsFilter,
    sort: Sort,
    cancelled: &dyn Fn() -> bool,
) -> Result<Option<Vec<u32>>, String> {
    let m = Matcher::new(filter)?;
    let mut order = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        if i % CANCEL_STRIDE == 0 && cancelled() {
            return Ok(None);
        }
        if passes(row, filter, &m) {
            // Строк больше u32::MAX в образе не бывает (каждая ≥ 4 байт).
            order.push(u32::try_from(i).unwrap_or(u32::MAX));
        }
    }
    match sort {
        None | Some((COL_ADDR, true)) => {}
        Some((COL_ADDR, false)) => order.reverse(),
        Some((col, asc)) => {
            if cancelled() {
                return Ok(None);
            }
            order.sort_unstable_by(|&a, &b| {
                let o = cmp_rows(rows, xrefs, col, a, b);
                if asc { o } else { o.reverse() }
            });
        }
    }
    Ok(Some(order))
}

/// Текст для показа: `\n \r \t \0` и прочие управляющие — escape-
/// последовательностями, не длиннее `max` символов (дальше `…`).
#[must_use]
pub(crate) fn escape_text(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max + 8));
    for (n, c) in s.chars().enumerate() {
        if n >= max {
            out.push('…');
            break;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// Строка таблицы — индекс строки образа.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StrIx(pub u32);

/// Контекст таблицы: строки образа, их счёт ссылок, разрядность, язык.
pub(crate) struct StrCtx<'a> {
    pub rows: &'a [StrRow],
    pub xrefs: Option<&'a [u32]>,
    pub bits: u32,
    pub loc: Locale,
}

impl StrCtx<'_> {
    fn row(&self, ix: StrIx) -> Option<&StrRow> {
        self.rows.get(ix.0 as usize)
    }
}

impl<'a> TableRowCtx<StrCtx<'a>> for StrIx {
    fn cell(&self, cx: &StrCtx<'a>, col: usize, out: &mut String) {
        out.clear();
        let Some(r) = cx.row(*self) else {
            return;
        };
        match col {
            COL_ADDR => {
                let _ = write!(out, "{:0w$X}", r.addr, w = va_digits(cx.bits));
            }
            COL_SEG => out.push_str(&r.segment),
            COL_KIND => out.push_str(kind_label(r.kind, cx.loc)),
            COL_LEN => {
                let _ = write!(out, "{:X}", r.len);
            }
            COL_TEXT => out.push_str(&escape_text(&r.text, TEXT_CELL_MAX)),
            COL_XREFS => {
                if let Some(n) = xref_at(cx.xrefs, self.0) {
                    let _ = write!(out, "{n}");
                }
            }
            _ => {}
        }
    }

    fn cell_style(&self, _cx: &StrCtx<'a>, col: usize) -> Option<CellStyle> {
        if col == COL_TEXT { None } else { dim_cell() }
    }

    /// Сортировка внешняя ([`compute_order`]); виджет порядок не строит.
    fn compare(&self, _cx: &StrCtx<'a>, other: &Self, _col: usize) -> Ordering {
        self.0.cmp(&other.0)
    }

    /// Фильтр внешний ([`compute_order`]).
    fn matches(&self, _cx: &StrCtx<'a>, _needle: &str) -> bool {
        true
    }

    /// Индекс строки образа: выделение переживает новый порядок показа.
    fn key(&self, _cx: &StrCtx<'a>) -> Option<u64> {
        Some(u64::from(self.0))
    }

    fn hover_text(&self, cx: &StrCtx<'a>, col: usize) -> Option<String> {
        let r = cx.row(*self)?;
        (col == COL_TEXT && (r.text.len() >= TEXT_TIP_FROM || r.text.chars().any(char::is_control)))
            .then(|| escape_text(&r.text, TEXT_TIP_MAX))
    }
}

/// Колонки окна. Сортировка у всех — внешняя: клик по заголовку меняет
/// ключ в `TableState`, порядок пересчитывает [`compute_order`].
pub(crate) fn columns(loc: Locale, bits: u32) -> [ColumnDef; 6] {
    [
        hex_column(loc.t(Key::ColAddr), va_digits(bits)).sort_external(true),
        ColumnDef::new(loc.t(Key::ColSegment)).min(70.0).sort_external(true),
        ColumnDef::new(loc.t(Key::ColKind)).min(60.0).sort_external(true),
        hex_column(loc.t(Key::ColLength), 6).sort_external(true),
        ColumnDef::new(loc.t(Key::ColText))
            .stretch(1.0)
            .min(160.0)
            .hideable(false)
            .sort_external(true),
        ColumnDef::new(loc.t(Key::ColXrefs))
            .min(52.0)
            .align(egui_vtable::Align::Right)
            .mono(true)
            .sort_external(true),
    ]
}

/// Для чего посчитан порядок показа. Строки и счёт ссылок сверяются по
/// указателю `Arc` (сам `Arc` держится ключом — адрес не переиспользуется).
/// Счёт ссылок входит в ключ только при сортировке по XREF.
#[derive(Clone)]
struct ViewKey {
    rows: Arc<[StrRow]>,
    xrefs: Option<Arc<[u32]>>,
    filter: StringsFilter,
    sort: Sort,
}

impl ViewKey {
    fn same(
        &self,
        rows: &Arc<[StrRow]>,
        xrefs: Option<&Arc<[u32]>>,
        filter: &StringsFilter,
        sort: Sort,
    ) -> bool {
        Arc::ptr_eq(&self.rows, rows)
            && match (&self.xrefs, xrefs) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
            && self.sort == sort
            && self.filter == *filter
    }
}

/// Итог расчёта порядка.
struct ViewDone {
    order: Result<Arc<[StrIx]>, String>,
    took: Duration,
}

/// Фоновый расчёт: флаг отмены и ячейка для ответа.
struct ViewJob {
    key: ViewKey,
    cancel: Arc<AtomicBool>,
    slot: Arc<Mutex<Option<ViewDone>>>,
}

/// Порядок на экране.
struct Shown {
    key: ViewKey,
    order: Arc<[StrIx]>,
    generation: u64,
}

/// Контекстное меню строки.
struct Menu {
    row: u32,
    pos: egui::Pos2,
    fresh: bool,
}

/// Состояние окна строк одной вкладки (живёт в `ImageTables`).
pub(crate) struct StringsWindow {
    pub open: bool,
    /// Поднять окно наверх на следующем кадре (чип нажат при открытом окне).
    pub raise: bool,
    pub filter: StringsFilter,
    pub table: TableState,
    shown: Option<Shown>,
    pending: Option<ViewJob>,
    /// Ошибка выражения для этого ключа — инлайн под полем фильтра.
    error: Option<(ViewKey, String)>,
    generation: u64,
    /// Сколько занял последний расчёт порядка (строка состояния, замер).
    pub last_took: Option<Duration>,
    menu: Option<Menu>,
    /// Виды, что есть в строках (для флажков): считаются раз на строки.
    kinds: Option<(Arc<[StrRow]>, Vec<StringKind>)>,
}

impl Default for StringsWindow {
    fn default() -> Self {
        let mut table = TableState::new();
        // Как выведены строки из образа: по адресу.
        table.set_sort(Some((COL_ADDR, true)));
        Self {
            open: false,
            raise: false,
            filter: StringsFilter::default(),
            table,
            shown: None,
            pending: None,
            error: None,
            generation: 0,
            last_took: None,
            menu: None,
            kinds: None,
        }
    }
}

impl Drop for StringsWindow {
    fn drop(&mut self) {
        if let Some(job) = self.pending.take() {
            job.cancel.store(true, AtomicOrdering::Relaxed);
        }
    }
}

impl StringsWindow {
    /// Порядок показа для текущих строк, фильтра и сортировки: принять
    /// готовый фоновый ответ, при смене ключа — начать новый расчёт
    /// (устаревший отменить). `repaint` — будильник UI для фонового ответа.
    pub(crate) fn sync_view(
        &mut self,
        rows: &Arc<[StrRow]>,
        xrefs: Option<&Arc<[u32]>>,
        repaint: impl Fn() + Send + 'static,
    ) {
        let sort = self.table.sort();
        let xrefs = if sort.is_some_and(|(c, _)| c == COL_XREFS) { xrefs } else { None };
        let done = self.pending.as_ref().and_then(|j| j.slot.lock().ok()?.take());
        if let Some(done) = done
            && let Some(job) = self.pending.take()
        {
            self.apply(job.key, done);
        }
        let current = |k: &ViewKey| k.same(rows, xrefs, &self.filter, sort);
        if self.pending.as_ref().is_some_and(|j| current(&j.key))
            || self.shown.as_ref().is_some_and(|s| current(&s.key))
            || self.error.as_ref().is_some_and(|(k, _)| current(k))
        {
            return;
        }
        if let Some(job) = self.pending.take() {
            job.cancel.store(true, AtomicOrdering::Relaxed);
        }
        let key = ViewKey {
            rows: Arc::clone(rows),
            xrefs: xrefs.cloned(),
            filter: self.filter.clone(),
            sort,
        };
        if rows.len() <= SYNC_LIMIT {
            let done = run_view(&key, &|| false);
            if let Some(done) = done {
                self.apply(key, done);
            }
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let slot = Arc::new(Mutex::new(None));
        let spawned = std::thread::Builder::new().name("vect-ui-strings-view".into()).spawn({
            let key = key.clone();
            let cancel = Arc::clone(&cancel);
            let slot = Arc::clone(&slot);
            move || {
                let _prof = prof_core::profile_scope!("strings::view", category = "ui");
                if let Some(done) = run_view(&key, &|| cancel.load(AtomicOrdering::Relaxed))
                    && let Ok(mut s) = slot.lock()
                {
                    *s = Some(done);
                    drop(s);
                    repaint();
                }
            }
        });
        match spawned {
            Ok(_) => self.pending = Some(ViewJob { key, cancel, slot }),
            Err(err) => {
                tracing::warn!(%err, "strings view thread did not start; computing inline");
                if let Some(done) = run_view(&key, &|| false) {
                    self.apply(key, done);
                }
            }
        }
    }

    fn apply(&mut self, key: ViewKey, done: ViewDone) {
        self.last_took = Some(done.took);
        match done.order {
            Ok(order) => {
                self.generation += 1;
                self.shown = Some(Shown { key, order, generation: self.generation });
                self.error = None;
            }
            // Прежний порядок остаётся на экране, ошибка — под полем.
            Err(err) => self.error = Some((key, err)),
        }
    }

    /// Идёт фоновый расчёт порядка.
    pub(crate) fn filtering(&self) -> bool {
        self.pending.is_some()
    }

    /// Порядок на экране: индексы строк образа (для тестов и копирования).
    #[cfg(test)]
    pub(crate) fn shown_order(&self) -> Option<&[StrIx]> {
        self.shown.as_ref().map(|s| &*s.order)
    }

    /// Ошибка выражения текущего фильтра.
    pub(crate) fn error(&self) -> Option<&str> {
        self.error.as_ref().map(|(_, e)| e.as_str())
    }

    /// Дождаться фонового расчёта (тесты, замер): до `limit`.
    #[cfg(test)]
    pub(crate) fn wait_view(
        &mut self,
        rows: &Arc<[StrRow]>,
        xrefs: Option<&Arc<[u32]>>,
        limit: Duration,
    ) {
        let deadline = Instant::now() + limit;
        loop {
            self.sync_view(rows, xrefs, || {});
            if self.pending.is_none() || Instant::now() > deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn kinds_of(&mut self, rows: &Arc<[StrRow]>) -> &[StringKind] {
        if !self.kinds.as_ref().is_some_and(|(r, _)| Arc::ptr_eq(r, rows)) {
            let mut kinds: Vec<StringKind> = Vec::new();
            for r in rows.iter() {
                if !kinds.contains(&r.kind) {
                    kinds.push(r.kind);
                }
            }
            kinds.sort_by_key(|k| kind_rank(*k));
            self.kinds = Some((Arc::clone(rows), kinds));
        }
        self.kinds.as_ref().map_or(&[], |(_, k)| k.as_slice())
    }
}

fn run_view(key: &ViewKey, cancelled: &dyn Fn() -> bool) -> Option<ViewDone> {
    let t0 = Instant::now();
    let order = compute_order(&key.rows, key.xrefs.as_deref(), &key.filter, key.sort, cancelled);
    let order = match order {
        Ok(Some(o)) => Ok(o.into_iter().map(StrIx).collect()),
        Ok(None) => return None,
        Err(e) => Err(e),
    };
    Some(ViewDone { order, took: t0.elapsed() })
}

/// Что окно просит сделать у приложения.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StringsAction {
    /// Перейти в листинг на адрес строки.
    Listing(u64),
    /// Показать строку в Hex: адрес и длина в байтах (выделение).
    Hex(u64, u64),
    /// Показать перекрёстные ссылки на адрес.
    Xrefs(u64),
}

/// Что окно знает об образе за кадр.
pub(crate) struct StringsFrame<'a> {
    pub image_id: u64,
    pub title: &'a str,
    pub loc: Locale,
    pub bits: u32,
    /// Анализ образца разблокирован (иначе — подсказка «заблокировано»).
    pub analysis_open: bool,
    pub state: Option<&'a LoadState<Arc<[StrRow]>>>,
    pub xrefs: Option<&'a Arc<[u32]>>,
    /// Почему колонки XREF ещё нет (`None` — счёт есть или не нужен).
    pub xrefs_note: Option<&'a str>,
}

/// Id окна вкладки: своё место и размер у каждого образа.
pub(crate) fn window_id(image_id: u64) -> (&'static str, u64) {
    ("vect_strings_v1", image_id)
}

/// Нарисовать окно строк вкладки. Крестик окна опускает `win.open`.
pub(crate) fn show(
    ctx: &egui::Context,
    fr: &StringsFrame<'_>,
    win: &mut StringsWindow,
) -> Option<StringsAction> {
    if !win.open {
        return None;
    }
    if std::mem::take(&mut win.raise) {
        egui_window::WindowPanel::bring_to_front(ctx, window_id(fr.image_id));
    }
    let mut open = true;
    let mut action = None;
    tool_window(
        window_id(fr.image_id),
        fr.title,
        egui_material_icons::icons::ICON_ABC,
        &mut open,
        STRINGS_WINDOW,
    )
    .show(ctx, |ui| action = body(ui, fr, win));
    if !open {
        win.open = false;
        win.menu = None;
    }
    action
}

fn state_line(ui: &mut Ui, text: &str, color: egui::Color32) {
    ui.label(RichText::new(text).color(color));
}

fn body(ui: &mut Ui, fr: &StringsFrame<'_>, win: &mut StringsWindow) -> Option<StringsAction> {
    let loc = fr.loc;
    let rows = match fr.state {
        Some(LoadState::Ready(rows)) => Arc::clone(rows),
        Some(LoadState::Failed(err)) => {
            state_line(ui, err, danger());
            return None;
        }
        None if !fr.analysis_open => {
            state_line(ui, loc.t(Key::SampleLockedHint), muted());
            return None;
        }
        None | Some(LoadState::Loading) => {
            state_line(ui, loc.t(Key::StringsLoading), muted());
            return None;
        }
    };
    if rows.is_empty() {
        state_line(ui, loc.t(Key::StringsEmpty), muted());
        return None;
    }
    controls(ui, loc, win, &rows);
    let ctx = ui.ctx().clone();
    win.sync_view(&rows, fr.xrefs, move || ctx.request_repaint());
    if let Some(err) = win.error() {
        state_line(ui, &loc.t(Key::StringsRegexError).replace("{err}", err), danger());
    }
    let Some(shown) = win.shown.as_ref() else {
        // Первый порядок ещё считается (или первое же выражение неверно —
        // ошибка уже под полем).
        if win.filtering() {
            state_line(ui, loc.t(Key::StringsFiltering), muted());
        }
        return None;
    };
    // Порядок — для тех строк, по которым он посчитан (новые строки
    // покажутся с новым порядком).
    let shown_rows = Arc::clone(&shown.key.rows);
    let order = Arc::clone(&shown.order);
    let generation = shown.generation;
    let xrefs = fr.xrefs.filter(|x| x.len() == shown_rows.len()).map(|x| &**x);
    let cx = StrCtx { rows: &shown_rows, xrefs, bits: fr.bits, loc };

    let status_h = ui.text_style_height(&egui::TextStyle::Body) + ui.spacing().item_spacing.y;
    let table_h = (ui.available_height() - status_h).max(0.0);
    let table_id = egui::Id::new(("vect_strings_table", fr.image_id));
    let cols = columns(loc, fr.bits);
    let mut cfg = crate::vtable::table_config();
    cfg.selection = egui_vtable::Selection::Multi;
    // Ctrl+C — адрес и текст, не все колонки (ниже).
    cfg.copy_to_clipboard = false;
    let theme = crate::theme::table_theme();
    let events = ui
        .allocate_ui(egui::vec2(ui.available_width(), table_h), |ui| {
            ui.set_min_height(table_h);
            virtual_table_with(
                ui,
                table_id,
                &order,
                &cx,
                generation,
                &cols,
                &cfg,
                &theme,
                &mut win.table,
            )
        })
        .inner;
    status_line(ui, fr, win, order.len(), shown_rows.len());

    let addr_of = |pos: usize| order.get(pos).and_then(|ix| cx.row(*ix)).map(|r| r.addr);
    let mut action =
        events.double_clicked.or(events.activated).and_then(addr_of).map(StringsAction::Listing);
    if let Some((pos, at)) = events.context
        && let Some(ix) = order.get(pos)
    {
        if !win.table.is_selected(pos) {
            win.table.select(pos);
        }
        win.menu = Some(Menu { row: ix.0, pos: at, fresh: true });
    }
    let focused = ui.memory(|m| m.has_focus(table_id));
    if focused {
        let (copy, xref) = ui.input(|i| {
            let copy = i.events.iter().any(|e| matches!(e, egui::Event::Copy))
                || (i.modifiers.command && i.key_pressed(egui::Key::C));
            let xref = i.modifiers.is_none() && i.key_pressed(egui::Key::X);
            (copy, xref)
        });
        if copy {
            copy_selection(ui.ctx(), &cx, &order, &win.table);
        }
        if xref && let Some(addr) = win.table.cursor().and_then(addr_of) {
            action = Some(StringsAction::Xrefs(addr));
        }
    }
    if let Some(a) = context_menu(ui, &cx, &order, win) {
        action = Some(a);
    }
    action
}

/// Поле фильтра, переключатель regex, наименьшая длина, флажки видов.
fn controls(ui: &mut Ui, loc: Locale, win: &mut StringsWindow, rows: &Arc<[StrRow]>) {
    let kinds = win.kinds_of(rows).to_vec();
    ui.horizontal(|ui| {
        // Правая часть — справа налево, поле фильтра забирает остаток.
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            for kind in kinds.iter().rev() {
                let label = kind_label(*kind, loc);
                let mut shown = !win.filter.hidden_kinds.contains(kind);
                if ui
                    .toggle_value(&mut shown, label)
                    .on_hover_text(loc.t(Key::StringsKindTip).replace("{kind}", label))
                    .changed()
                {
                    if shown {
                        win.filter.hidden_kinds.retain(|k| k != kind);
                    } else {
                        win.filter.hidden_kinds.push(*kind);
                    }
                }
            }
            ui.add(egui::DragValue::new(&mut win.filter.min_len).range(0..=4096))
                .on_hover_text(loc.t(Key::StringsMinLenTip));
            ui.label(RichText::new(loc.t(Key::StringsMinLen)).color(muted()));
            ui.toggle_value(&mut win.filter.regex, RichText::new(".*").monospace())
                .on_hover_text(loc.t(Key::StringsRegexTip));
            let hint =
                if win.filter.regex { Key::StringsRegexHint } else { Key::StringsFilterHint };
            ui.add(
                egui::TextEdit::singleline(&mut win.filter.text)
                    .hint_text(loc.t(hint))
                    .desired_width(ui.available_width()),
            );
        });
    });
}

fn status_line(
    ui: &mut Ui,
    fr: &StringsFrame<'_>,
    win: &StringsWindow,
    shown: usize,
    total: usize,
) {
    let loc = fr.loc;
    let mut text = loc
        .t(Key::StringsShown)
        .replace("{shown}", &shown.to_string())
        .replace("{total}", &total.to_string());
    if win.filtering() {
        text.push_str(" · ");
        text.push_str(loc.t(Key::StringsFiltering));
    }
    if let Some(note) = fr.xrefs_note {
        text.push_str(" · ");
        text.push_str(note);
    }
    state_line(ui, &text, muted());
}

/// Выделенные строки — «адрес<TAB>текст» по строке, в порядке показа.
fn copy_selection(ctx: &egui::Context, cx: &StrCtx<'_>, order: &[StrIx], table: &TableState) {
    let mut sel: Vec<usize> = table.selected().collect();
    if sel.is_empty() {
        return;
    }
    sel.sort_unstable();
    let mut out = String::new();
    for pos in sel {
        if let Some(r) = order.get(pos).and_then(|ix| cx.row(*ix)) {
            let _ = writeln!(
                out,
                "{:0w$X}\t{}",
                r.addr,
                escape_text(&r.text, usize::MAX),
                w = va_digits(cx.bits)
            );
        }
    }
    ctx.copy_text(out);
}

fn context_menu(
    ui: &Ui,
    cx: &StrCtx<'_>,
    order: &[StrIx],
    win: &mut StringsWindow,
) -> Option<StringsAction> {
    let menu = win.menu.as_mut()?;
    let set = std::mem::take(&mut menu.fresh).then_some(egui::SetOpenCommand::Bool(true));
    let (row, pos) = (menu.row, menu.pos);
    let r = cx.row(StrIx(row))?;
    let (addr, len, text) = (r.addr, r.len, r.text.clone());
    let loc = cx.loc;
    let bits = cx.bits;
    let mut action = None;
    let mut copy: Option<String> = None;
    let mut copy_rows = false;
    let shown = egui::Popup::new(
        egui::Id::new(("vect_strings_menu", row)),
        ui.ctx().clone(),
        egui::PopupAnchor::Position(pos),
        ui.layer_id(),
    )
    .kind(egui::PopupKind::Menu)
    .layout(egui::Layout::top_down_justified(egui::Align::Min))
    .style(egui::containers::menu::menu_style)
    .open_memory(set)
    .close_behavior(egui::PopupCloseBehavior::CloseOnClick)
    .show(|ui| {
        ui.set_min_width(220.0);
        let item = |ui: &mut Ui, text: &str, key: &str| {
            ui.add(egui::Button::new(text).shortcut_text(key)).clicked()
        };
        if item(ui, loc.t(Key::StringsGoListing), "Enter") {
            action = Some(StringsAction::Listing(addr));
        }
        if item(ui, loc.t(Key::StringsGoHex), "") {
            action = Some(StringsAction::Hex(addr, len));
        }
        if item(ui, loc.t(Key::StringsShowXrefs), "X") {
            action = Some(StringsAction::Xrefs(addr));
        }
        ui.separator();
        if item(ui, loc.t(Key::StringsCopyAddr), "") {
            copy = Some(crate::shell::format_va(addr, bits));
        }
        if item(ui, loc.t(Key::StringsCopyText), "") {
            copy = Some(text.clone());
        }
        if item(ui, loc.t(Key::StringsCopyRows), "Ctrl+C") {
            copy_rows = true;
        }
    });
    if let Some(text) = copy {
        ui.ctx().copy_text(text);
    }
    if copy_rows {
        copy_selection(ui.ctx(), cx, order, &win.table);
    }
    if shown.is_none() || action.is_some() {
        win.menu = None;
    }
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(addr: u64, kind: StringKind, seg: &str, text: &str) -> StrRow {
        let unit = if kind == StringKind::Utf16 { 2 } else { 1 };
        StrRow {
            addr,
            segment: seg.into(),
            len: text.chars().count() as u64 * unit,
            kind,
            text: text.into(),
        }
    }

    fn sample() -> Vec<StrRow> {
        vec![
            row(0x1000, StringKind::Ascii, ".rdata", "Hello World"),
            row(0x1010, StringKind::Utf16, ".rdata", "kernel32.dll"),
            row(0x1040, StringKind::Ascii, ".data", "GetProcAddress"),
            row(0x1060, StringKind::Ascii, ".rdata", "abc\tdef"),
            row(0x1080, StringKind::Utf16, ".rsrc", "Привет, МИР"),
        ]
    }

    fn order(rows: &[StrRow], f: &StringsFilter, sort: Sort) -> Vec<u32> {
        compute_order(rows, None, f, sort, &|| false).expect("valid").expect("not cancelled")
    }

    fn text(t: &str) -> StringsFilter {
        StringsFilter { text: t.into(), ..StringsFilter::default() }
    }

    #[test]
    fn substring_is_case_insensitive_and_literal() {
        let rows = sample();
        assert_eq!(order(&rows, &text("WORLD"), None), [0]);
        assert_eq!(order(&rows, &text("  dll "), None), [1], "the substring is trimmed");
        // Не выражение: точка — точка, а не «любой символ».
        assert_eq!(order(&rows, &text("l32."), None), [1]);
        assert_eq!(order(&rows, &text("32.d"), None), [1]);
        assert!(order(&rows, &text("l3."), None).is_empty());
        // Регистр — по Unicode, не только ASCII.
        assert_eq!(order(&rows, &text("мир"), None), [4]);
        assert_eq!(order(&rows, &text(""), None), [0, 1, 2, 3, 4]);
    }

    #[test]
    fn regex_filters_and_a_bad_one_is_an_error_not_a_panic() {
        let rows = sample();
        let re =
            |t: &str| StringsFilter { text: t.into(), regex: true, ..StringsFilter::default() };
        assert_eq!(order(&rows, &re(r"^get\w+address$"), None), [2]);
        assert_eq!(order(&rows, &re(r"\.dll$|world"), None), [0, 1]);
        let err = compute_order(&rows, None, &re("(unclosed"), None, &|| false);
        assert!(err.is_err(), "{err:?}");
        // Огромное повторение — ошибка предела, не гигабайты.
        assert!(compute_order(&rows, None, &re("a{100000}{100000}"), None, &|| false).is_err());
    }

    #[test]
    fn kind_and_min_length_filters_combine_with_the_text() {
        let rows = sample();
        let f = StringsFilter { hidden_kinds: vec![StringKind::Utf16], ..StringsFilter::default() };
        assert_eq!(order(&rows, &f, None), [0, 2, 3]);
        let f = StringsFilter { min_len: 12, ..StringsFilter::default() };
        assert_eq!(order(&rows, &f, None), [1, 2], "length in characters, not bytes");
        let f = StringsFilter { min_len: 11, hidden_kinds: vec![StringKind::Ascii], ..text("п") };
        assert_eq!(order(&rows, &f, None), [4]);
    }

    #[test]
    fn every_column_sorts_both_ways_with_address_ties() {
        let rows = sample();
        let all = StringsFilter::default();
        assert_eq!(order(&rows, &all, Some((COL_ADDR, true))), [0, 1, 2, 3, 4]);
        assert_eq!(order(&rows, &all, Some((COL_ADDR, false))), [4, 3, 2, 1, 0]);
        assert_eq!(order(&rows, &all, Some((COL_SEG, true))), [2, 0, 1, 3, 4]);
        assert_eq!(order(&rows, &all, Some((COL_KIND, true))), [0, 2, 3, 1, 4]);
        assert_eq!(order(&rows, &all, Some((COL_KIND, false))), [4, 1, 3, 2, 0]);
        assert_eq!(order(&rows, &all, Some((COL_LEN, true))), [3, 0, 2, 4, 1]);
        assert_eq!(order(&rows, &all, Some((COL_TEXT, true))), [3, 2, 0, 1, 4]);
        let xrefs = [3, 0, 7, 0, 1];
        let by_x = |asc| {
            compute_order(&rows, Some(&xrefs), &all, Some((COL_XREFS, asc)), &|| false)
                .unwrap()
                .unwrap()
        };
        assert_eq!(by_x(true), [1, 3, 4, 0, 2]);
        assert_eq!(by_x(false), [2, 0, 4, 3, 1]);
    }

    #[test]
    fn a_cancelled_computation_answers_nothing() {
        let rows = sample();
        let out = compute_order(&rows, None, &StringsFilter::default(), None, &|| true);
        assert_eq!(out, Ok(None));
    }

    #[test]
    fn control_characters_are_escaped_and_long_text_is_cut() {
        assert_eq!(escape_text("a\tb\nc\r\0\u{7}", 100), "a\\tb\\nc\\r\\0\\x07");
        assert_eq!(escape_text("abcdef", 3), "abc…");
        assert_eq!(escape_text("Привет", 100), "Привет");
    }

    #[test]
    fn cells_print_the_va_by_bits_and_the_kind_from_the_data() {
        let rows = sample();
        let xrefs = [5u32, 0, 0, 0, 0];
        let cx = StrCtx { rows: &rows, xrefs: Some(&xrefs), bits: 64, loc: Locale::En };
        let mut out = String::new();
        StrIx(0).cell(&cx, COL_ADDR, &mut out);
        assert_eq!(out, "0000000000001000");
        StrIx(1).cell(&cx, COL_KIND, &mut out);
        assert_eq!(out, Locale::En.t(Key::StringKindUtf16));
        StrIx(1).cell(&cx, COL_LEN, &mut out);
        assert_eq!(out, "18");
        StrIx(3).cell(&cx, COL_TEXT, &mut out);
        assert_eq!(out, "abc\\tdef");
        StrIx(0).cell(&cx, COL_XREFS, &mut out);
        assert_eq!(out, "5");
        let cx32 = StrCtx { rows: &rows, xrefs: None, bits: 32, loc: Locale::Ru };
        StrIx(0).cell(&cx32, COL_ADDR, &mut out);
        assert_eq!(out, "00001000");
        StrIx(0).cell(&cx32, COL_XREFS, &mut out);
        assert_eq!(out, "", "no count yet — an empty cell, not a zero");
        assert!(StrIx(3).hover_text(&cx, COL_TEXT).is_some(), "escaped text gets the tooltip");
        assert!(StrIx(0).hover_text(&cx, COL_TEXT).is_none());
    }

    #[test]
    fn the_window_view_follows_filter_sort_and_new_rows() {
        let rows: Arc<[StrRow]> = sample().into();
        let mut w = StringsWindow::default();
        w.sync_view(&rows, None, || {});
        assert_eq!(w.shown_order().unwrap().len(), 5);
        w.filter.text = "dll".into();
        w.sync_view(&rows, None, || {});
        assert_eq!(w.shown_order().unwrap(), [StrIx(1)]);
        // Неверное выражение: ошибка, прежний порядок остаётся.
        w.filter = StringsFilter { text: "(".into(), regex: true, ..StringsFilter::default() };
        w.sync_view(&rows, None, || {});
        assert!(w.error().is_some());
        assert_eq!(w.shown_order().unwrap(), [StrIx(1)]);
        w.filter = StringsFilter::default();
        w.table.set_sort(Some((COL_ADDR, false)));
        w.sync_view(&rows, None, || {});
        assert!(w.error().is_none());
        assert_eq!(w.shown_order().unwrap()[0], StrIx(4));
        // Счёт ссылок меняет порядок, только когда сортируют по нему.
        let xrefs: Arc<[u32]> = vec![1, 2, 3, 4, 0].into();
        let generation = w.generation;
        w.sync_view(&rows, Some(&xrefs), || {});
        assert_eq!(w.generation, generation, "no re-sort for counts under an address sort");
        w.table.set_sort(Some((COL_XREFS, true)));
        w.sync_view(&rows, Some(&xrefs), || {});
        assert_eq!(w.shown_order().unwrap()[0], StrIx(4));
    }

    #[test]
    fn a_big_image_is_filtered_off_the_ui_thread() {
        let rows: Arc<[StrRow]> = (0..SYNC_LIMIT as u64 + 10)
            .map(|i| row(i * 16, StringKind::Ascii, ".rdata", &format!("string number {i}")))
            .collect::<Vec<_>>()
            .into();
        let mut w = StringsWindow::default();
        w.filter.text = "number 7".into();
        w.sync_view(&rows, None, || {});
        assert!(w.filtering(), "a big set is computed in the background");
        w.wait_view(&rows, None, Duration::from_secs(60));
        assert!(!w.filtering());
        let shown = w.shown_order().unwrap();
        assert!(!shown.is_empty());
        assert!(shown.iter().all(|ix| rows[ix.0 as usize].text.contains("number 7")));
    }

    /// Кадр окна в headless-контексте: время `run_ui`.
    fn frame_time(ctx: &egui::Context, fr: &StringsFrame<'_>, win: &mut StringsWindow) -> Duration {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1600.0, 1000.0),
            )),
            ..Default::default()
        };
        let t0 = Instant::now();
        let mut out = ctx.run_ui(input, |ui| {
            let _ = show(ui.ctx(), fr, win);
        });
        let took = t0.elapsed();
        let _ = std::mem::take(&mut out.shapes);
        out.drop_without_applying_deltas();
        took
    }

    fn ms(d: Duration) -> String {
        format!("{:.2} ms", d.as_secs_f64() * 1e3)
    }

    /// Замер STR-UI (таблица, без порогов): строки настоящего большого
    /// образа (`VECTRE_STRINGS_IMAGE`, по умолчанию `mshtml.dll`) через пул
    /// — загрузка, счёт ссылок — и 10⁶ синтетических: порядок показа
    /// (фильтры, сортировки) и кадр окна (покой и прокрутка).
    /// `cargo test -p vect-ui --release --lib strings_window_measure -- --ignored --nocapture`
    #[test]
    #[ignore = "measurement"]
    fn strings_window_measure() {
        use crate::worker::{Job, Msg, Worker};
        let image = std::env::var("VECTRE_STRINGS_IMAGE")
            .unwrap_or_else(|_| r"C:\Windows\System32\mshtml.dll".to_owned());
        // (имя, строки, счёт ссылок)
        type Set = (String, Arc<[StrRow]>, Option<Arc<[u32]>>);
        let mut sets: Vec<Set> = Vec::new();
        if std::path::Path::new(&image).is_file() {
            let worker = Worker::spawn(|| {});
            let id = crate::SCRATCH_IMAGE_ID;
            worker.send(Job::LoadFunctions {
                image_id: id,
                path: image.clone().into(),
                pdb: None,
                overlay: std::collections::BTreeMap::new(),
                project: None,
                sha: None,
            });
            let recv = |want: &dyn Fn(&Msg) -> bool| loop {
                let (_, m) = worker.recv_tagged_within(Duration::from_secs(1800)).expect("reply");
                if want(&m) {
                    return m;
                }
            };
            let t0 = Instant::now();
            let _ = recv(&|m| matches!(m, Msg::Functions { .. }));
            println!("discovery {image}: {}", ms(t0.elapsed()));
            let t0 = Instant::now();
            worker.send(Job::LoadStrings { image_id: id });
            let Msg::Strings { rows, .. } = recv(&|m| matches!(m, Msg::Strings { .. })) else {
                unreachable!()
            };
            println!("Job::LoadStrings: {} rows, {}", rows.len(), ms(t0.elapsed()));
            let t0 = Instant::now();
            worker.send(Job::StringXrefs { image_id: id, functions_version: 0 });
            let Msg::StringXrefs { counts, .. } = recv(&|m| matches!(m, Msg::StringXrefs { .. }))
            else {
                unreachable!()
            };
            let counts = counts.expect("counts after discovery");
            let referenced = counts.iter().filter(|&&n| n > 0).count();
            println!(
                "Job::StringXrefs, first (builds data_refs memo): {} ({} of {} strings referenced)",
                ms(t0.elapsed()),
                referenced,
                counts.len()
            );
            // Второй раз: наборы ссылок уже в memo — цена самого счёта.
            let t0 = Instant::now();
            worker.send(Job::StringXrefs { image_id: id, functions_version: 0 });
            let _ = recv(&|m| matches!(m, Msg::StringXrefs { .. }));
            println!("Job::StringXrefs again (memoized ref sets): {}", ms(t0.elapsed()));
            sets.push((image.clone(), rows.into(), Some(counts.into())));
        } else {
            println!("{image}: not present — only the synthetic set");
        }
        let n = 1_000_000u64;
        let synth: Arc<[StrRow]> = (0..n)
            .map(|i| {
                let kind = if i % 3 == 0 { StringKind::Utf16 } else { StringKind::Ascii };
                row(
                    0x1_4000_0000 + i * 24,
                    kind,
                    ".rdata",
                    &format!("Synthetic string #{i} of the set"),
                )
            })
            .collect::<Vec<_>>()
            .into();
        let synth_x: Arc<[u32]> = (0..n).map(|i| (i % 7) as u32).collect::<Vec<_>>().into();
        sets.push(("synthetic 10^6".into(), synth, Some(synth_x)));

        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
        for (name, rows, xrefs) in &sets {
            println!("\n== {name}: {} rows", rows.len());
            let cases: [(&str, StringsFilter, Sort); 7] = [
                ("no filter, addr asc", StringsFilter::default(), Some((COL_ADDR, true))),
                ("substring 'string'", text("string"), Some((COL_ADDR, true))),
                ("substring 'zzqq' (none)", text("zzqq"), Some((COL_ADDR, true))),
                (
                    "regex '^[a-z]+\\.dll$'",
                    StringsFilter {
                        text: r"^[a-z]+\.dll$".into(),
                        regex: true,
                        ..Default::default()
                    },
                    Some((COL_ADDR, true)),
                ),
                ("min len 20", StringsFilter { min_len: 20, ..Default::default() }, None),
                ("sort text asc", StringsFilter::default(), Some((COL_TEXT, true))),
                ("sort xrefs desc", StringsFilter::default(), Some((COL_XREFS, false))),
            ];
            for (label, f, sort) in cases {
                let t0 = Instant::now();
                let out =
                    compute_order(rows, xrefs.as_deref(), &f, sort, &|| false).unwrap().unwrap();
                println!("  order {label:<28} {:>10}  shown {}", ms(t0.elapsed()), out.len());
            }
            let mut win = StringsWindow::default();
            win.open = true;
            let state = LoadState::Ready(Arc::clone(rows));
            let fr = StringsFrame {
                image_id: 1,
                title: "Строки — measure",
                loc: Locale::Ru,
                bits: 64,
                analysis_open: true,
                state: Some(&state),
                xrefs: xrefs.as_ref(),
                xrefs_note: None,
            };
            win.wait_view(rows, xrefs.as_ref(), Duration::from_secs(120));
            for _ in 0..5 {
                let _ = frame_time(&ctx, &fr, &mut win);
            }
            let frames = 60;
            let idle: Duration = (0..frames).map(|_| frame_time(&ctx, &fr, &mut win)).sum();
            let len = rows.len() as f64;
            let scroll: Duration = (0..frames)
                .map(|k| {
                    win.table.set_scroll_row_debug(len * f64::from(k) / f64::from(frames));
                    frame_time(&ctx, &fr, &mut win)
                })
                .sum();
            println!(
                "  frame: idle {} / scrolling {} (mean of {frames})",
                ms(idle / frames),
                ms(scroll / frames)
            );
            // Кадр, в котором ключ сменился (набран фильтр): только запуск
            // фонового расчёта.
            win.filter.text = "string 12".into();
            let t = frame_time(&ctx, &fr, &mut win);
            println!("  frame with a new filter key: {} (background: {})", ms(t), win.filtering());
            win.wait_view(rows, xrefs.as_ref(), Duration::from_secs(120));
            println!("  background order took {}", win.last_took.map_or_else(String::new, ms));
        }
    }

    #[test]
    fn kinds_for_the_checkboxes_come_from_the_rows() {
        let rows: Arc<[StrRow]> = sample().into();
        let mut w = StringsWindow::default();
        assert_eq!(w.kinds_of(&rows), [StringKind::Ascii, StringKind::Utf16]);
        let only: Arc<[StrRow]> = vec![row(1, StringKind::Utf16, ".x", "abcd")].into();
        assert_eq!(w.kinds_of(&only), [StringKind::Utf16]);
    }
}
