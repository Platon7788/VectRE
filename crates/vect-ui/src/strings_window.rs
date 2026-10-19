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
//! обрезан — целиком в подсказке), XREF (число ссылок), «Найдена» (STR-2:
//! сканом или ссылкой — короткие, в коде, иероглифы без каны; такие
//! строки окно получает после анализа вместе со счётом ссылок).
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

mod body;
mod copy;
mod filter;
mod table;

use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use egui_vtable::TableState;
use vect_db::StringKind;

use crate::i18n::Locale;
use crate::view::{LoadState, StrRow};
use crate::windows::{WindowSpec, tool_window};
use body::body;
use filter::{Sort, StringsFilter, compute_order, kind_rank};
use table::StrIx;

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use filter::kind_label;

pub(crate) const COL_ADDR: usize = 0;
pub(crate) const COL_SEG: usize = 1;
pub(crate) const COL_KIND: usize = 2;
pub(crate) const COL_LEN: usize = 3;
pub(crate) const COL_TEXT: usize = 4;
pub(crate) const COL_XREFS: usize = 5;
/// STR-2: чем найдена строка — сканом или ссылкой.
pub(crate) const COL_SOURCE: usize = 6;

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
        .collapsible()
        .escape_closes();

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
    /// UI-4: предел копирования (крейта по умолчанию; сцена снимков
    /// `strings-copy-truncated` ставит малый).
    pub(crate) copy_limits: egui_vtable::CopyLimits,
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
            copy_limits: egui_vtable::CopyLimits::default(),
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
        egui_icons::icons::ICON_ABC,
        &mut open,
        STRINGS_WINDOW,
        fr.loc,
    )
    .show(ctx, |ui| action = body(ui, fr, win));
    if !open {
        win.open = false;
        win.menu = None;
    }
    action
}

/// UI-6: кадр экспорта таблицы строк — тот же порядок показа, те же строки
/// и контекст ячеек, что у таблицы ([`crate::export::table_frame`]).
/// Строки — поколение порядка (`data_stale` крейта), отметка — счёт ссылок
/// (пришёл новый — ячейки XREF другие). `None` — порядок ещё не посчитан.
pub(crate) fn export_frame(
    win: &mut StringsWindow,
    xrefs: Option<&Arc<[u32]>>,
    bits: u32,
    loc: Locale,
    what: &str,
    plan: bool,
    f: &mut dyn FnMut(&dyn crate::export::RowSource, crate::export::Frame<'_>),
) -> Option<Option<crate::export::Plan>> {
    let shown = win.shown.as_ref()?;
    let (order, rows, generation) =
        (Arc::clone(&shown.order), Arc::clone(&shown.key.rows), shown.generation);
    let xrefs = xrefs.filter(|x| x.len() == rows.len());
    // Строки — поколение порядка (данные крейта); ячейки XREF — счёт ссылок.
    let stamp = crate::export::stamp(&[xrefs.map_or(0, |x| x.as_ptr() as u64)]);
    let cx = table::StrCtx { rows: &rows, xrefs: xrefs.map(|x| &**x), bits, loc };
    let cols = table::columns(loc, bits);
    Some(crate::export::table_frame(
        &mut win.table,
        &order,
        &cx,
        generation,
        &cols,
        stamp,
        what,
        plan,
        f,
    ))
}
#[cfg(test)]
mod tests;
