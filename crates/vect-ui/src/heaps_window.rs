//! Окно «Кучи» вкладки минидампа (UI-5, UIB-7; макет координатора,
//! одобрен владельцем): инструментальное окно `egui-window`. Слева —
//! дерево куч на `egui-vtree` (кучи → отказы, сегменты, зазоры; отказы мира
//! и заметки обхода — корнями, каждый со своим кодом rdex), справа —
//! таблица блоков выбранной кучи на `egui-vtable` (виртуальная, внешние
//! фильтр и сортировка, общий счёт «N из M», копирование с пределом UI-4),
//! под ней — блок: состояние, размеры, доказательство, CRT debug, объект
//! по RTTI и действия (Hex, Листинг, Ссылки на блок, Копировать). Над всем
//! — строка итогов с числом отказов: ответ с отказами помечен частичным.
//!
//! **Данные** (вердикт UI-5, reframing): запрос `vect_db::dump_heaps` —
//! раз на образ, общий с баннером листинга и MCP `heaps` — заданием пула
//! (`Job::Heaps`), с остановкой окна: на дампе L2Reborn 1,6 ГБ обход
//! 2,0 с, кадр его не ждёт. Ответ — `Arc<DumpHeaps>` без копии; «где этот
//! адрес» (`place_at`, O(log n)) идёт по нему же на потоке UI.
//!
//! **Объект блока** (вердикт UI-5): перепись rdex K2 (`Census::object_at`),
//! когда пользователь её запустил (≈ 29 с на том же дампе), иначе слово
//! vptr против vftable'ов RTTI модуля — `worker::heaps`.
//!
//! **Масштаб.** Одна куча L2Reborn — 197 880 блоков: порядок показа до
//! [`SYNC_LIMIT`] блоков считается сразу, больше — фоновым потоком с отменой
//! устаревшего (как у окна «Строки»).

mod blocks;
mod body;
mod detail;
mod model;
#[cfg(any(test, feature = "test-harness"))]
pub(crate) mod synthetic;
mod tree;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use egui_vtable::TableState;
use rdex::facts::DumpHeaps;

pub(crate) use blocks::{BlockFilter, state_text as state_label};
pub(crate) use model::{
    CensusData, HeapObject, HeapsData, HeapsReply, ObjectAnswer, ObjectTier, Totals,
};
use tree::HeapTree;

use crate::i18n::Locale;
use crate::windows::{WindowSpec, tool_window};

/// До стольких блоков порядок считается на потоке UI.
pub(crate) const SYNC_LIMIT: usize = 20_000;

pub(crate) const HEAPS_WINDOW: WindowSpec =
    WindowSpec::sized([120.0, 80.0], [1100.0, 620.0], [640.0, 360.0], [2000.0, 1400.0])
        .collapsible()
        .escape_closes();

/// Для чего посчитан порядок: ответ обхода (по адресу `Arc`), куча,
/// фильтр, сортировка.
#[derive(Clone)]
struct OrderKey {
    heaps: Arc<DumpHeaps>,
    heap: u32,
    filter: BlockFilter,
    sort: Option<(usize, bool)>,
}

impl OrderKey {
    fn same(&self, other: &OrderKey) -> bool {
        Arc::ptr_eq(&self.heaps, &other.heaps)
            && self.heap == other.heap
            && self.filter == other.filter
            && self.sort == other.sort
    }
}

struct OrderJob {
    key: OrderKey,
    cancel: Arc<AtomicBool>,
    slot: Arc<Mutex<Option<Vec<u32>>>>,
}

struct Shown {
    key: OrderKey,
    order: Arc<[blocks::BlockIx]>,
    generation: u64,
}

/// Что окно просит у приложения.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeapsAction {
    /// Начать (или повторить) обход.
    Walk,
    StopWalk,
    Census,
    StopCensus,
    /// Прочитать объект блока: начало польз. данных и ширина указателя.
    Object {
        addr: u64,
        width: u64,
    },
    Listing(u64),
    /// Hex: начало и длина выделения.
    Hex(u64, u64),
    /// Поиск указателя на `addr` шириной `width` по памяти дампа.
    Refs {
        addr: u64,
        width: u64,
    },
}

/// Окно «Кучи» одной вкладки (живёт в `ImageTables`).
pub(crate) struct HeapsWindow {
    pub open: bool,
    pub raise: bool,
    pub data: HeapsData,
    pub census: CensusData,
    /// Объекты блоков по началу польз. данных; `pending` — запрошены.
    pub objects: HashMap<u64, HeapObject>,
    pub pending_objects: HashSet<u64>,
    tree: HeapTree,
    totals: Option<(usize, Totals)>,
    /// Выбранная куча (индекс в `DumpHeaps::heaps`).
    pub heap: Option<u32>,
    pub filter: BlockFilter,
    pub table: TableState,
    shown: Option<Shown>,
    pending: Option<OrderJob>,
    generation: u64,
    /// Выбранный блок (индекс в куче `heap`).
    pub block: Option<u32>,
    /// Показать блок с этим адресом, когда кучи будут (из «где этот адрес»).
    pub focus: Option<u64>,
    pub(crate) copy_limits: egui_vtable::CopyLimits,
}

impl Default for HeapsWindow {
    fn default() -> Self {
        let mut table = TableState::new();
        table.set_sort(Some((blocks::COL_ADDR, true)));
        Self {
            open: false,
            raise: false,
            data: HeapsData::Idle,
            census: CensusData::Idle,
            objects: HashMap::new(),
            pending_objects: HashSet::new(),
            tree: HeapTree::default(),
            totals: None,
            heap: None,
            filter: BlockFilter::default(),
            table,
            shown: None,
            pending: None,
            generation: 0,
            block: None,
            focus: None,
            copy_limits: egui_vtable::CopyLimits::default(),
        }
    }
}

impl Drop for HeapsWindow {
    fn drop(&mut self) {
        if let Some(job) = self.pending.take() {
            job.cancel.store(true, AtomicOrdering::Relaxed);
        }
        if let HeapsData::Walking { stop, .. } = &self.data {
            stop.stop();
        }
        if let CensusData::Running { stop, .. } = &self.census {
            stop.stop();
        }
    }
}

impl HeapsWindow {
    /// Итоги обхода (считаются раз на ответ).
    pub(crate) fn totals(&mut self, heaps: &Arc<DumpHeaps>) -> Totals {
        let key = Arc::as_ptr(heaps) as usize;
        match self.totals {
            Some((k, t)) if k == key => t,
            _ => {
                let t = Totals::of(heaps);
                self.totals = Some((key, t));
                t
            }
        }
    }

    /// Порядок показа блоков текущей кучи: принять фоновый ответ, на новый
    /// ключ — новый расчёт (устаревший отменить).
    fn sync_order(&mut self, heaps: &Arc<DumpHeaps>, repaint: impl Fn() + Send + 'static) {
        let Some(heap) = self.heap.filter(|&h| (h as usize) < heaps.heaps.len()) else {
            return;
        };
        let key = OrderKey {
            heaps: Arc::clone(heaps),
            heap,
            filter: self.filter.clone(),
            sort: self.table.sort(),
        };
        let done = self.pending.as_ref().and_then(|j| j.slot.lock().ok()?.take());
        if let Some(order) = done
            && let Some(job) = self.pending.take()
        {
            self.apply(job.key, order);
        }
        if self.pending.as_ref().is_some_and(|j| j.key.same(&key))
            || self.shown.as_ref().is_some_and(|s| s.key.same(&key))
        {
            return;
        }
        if let Some(job) = self.pending.take() {
            job.cancel.store(true, AtomicOrdering::Relaxed);
        }
        let blocks_n = heaps.heaps[heap as usize].blocks.len();
        if blocks_n <= SYNC_LIMIT {
            let h = &heaps.heaps[heap as usize];
            if let Some(order) = blocks::compute_order(h, &key.filter, key.sort, &|| false) {
                self.apply(key, order);
            }
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let slot = Arc::new(Mutex::new(None));
        let spawned = std::thread::Builder::new().name("vect-ui-heaps-order".into()).spawn({
            let key = key.clone();
            let cancel = Arc::clone(&cancel);
            let slot = Arc::clone(&slot);
            move || {
                let _prof = prof_core::profile_scope!("heaps::order", category = "ui");
                let h = &key.heaps.heaps[key.heap as usize];
                let stop = || cancel.load(AtomicOrdering::Relaxed);
                if let Some(order) = blocks::compute_order(h, &key.filter, key.sort, &stop)
                    && let Ok(mut s) = slot.lock()
                {
                    *s = Some(order);
                    drop(s);
                    repaint();
                }
            }
        });
        match spawned {
            Ok(_) => self.pending = Some(OrderJob { key, cancel, slot }),
            Err(err) => {
                tracing::warn!(%err, "heaps order thread did not start; computing inline");
                let h = &heaps.heaps[heap as usize];
                if let Some(order) = blocks::compute_order(h, &key.filter, key.sort, &|| false) {
                    self.apply(key, order);
                }
            }
        }
    }

    fn apply(&mut self, key: OrderKey, order: Vec<u32>) {
        self.generation += 1;
        let order: Arc<[blocks::BlockIx]> = order.into_iter().map(blocks::BlockIx).collect();
        self.shown = Some(Shown { key, order, generation: self.generation });
    }

    /// Идёт фоновый расчёт порядка.
    pub(crate) fn sorting(&self) -> bool {
        self.pending.is_some()
    }

    /// Дождаться порядка текущей кучи (тесты, замер).
    #[cfg(test)]
    pub(crate) fn wait_order(&mut self, heaps: &Arc<DumpHeaps>) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            self.sync_order(heaps, || {});
            if self.pending.is_none() || std::time::Instant::now() > deadline {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Порядок на экране (тесты).
    #[cfg(test)]
    pub(crate) fn shown_order(&self) -> Option<Vec<u32>> {
        self.shown.as_ref().map(|s| s.order.iter().map(|b| b.0).collect())
    }

    /// Выбрать кучу (дерево): блок и порядок — заново.
    pub(crate) fn select_heap(&mut self, heap: u32) {
        if self.heap != Some(heap) {
            self.heap = Some(heap);
            self.block = None;
            self.table.clear_selection();
        }
    }

    /// Показать блок, которому принадлежит `addr` (из «где этот адрес»):
    /// куча, блок, выделение строки и прокрутка к ней. Фильтр сбрасывается,
    /// если блок им скрыт. `false` — адрес не в блоке.
    pub(crate) fn focus_block(&mut self, heaps: &Arc<DumpHeaps>, addr: u64) -> bool {
        let Some((h, b)) = heaps.block_at(addr) else { return false };
        let Some(hi) = heaps.heaps.iter().position(|x| std::ptr::eq(x, h)) else { return false };
        let Some(bi) = h.blocks.iter().position(|x| std::ptr::eq(x, b)) else { return false };
        self.select_heap(hi as u32);
        self.block = Some(bi as u32);
        self.sync_order(heaps, || {});
        let visible = |w: &Self| {
            w.shown
                .as_ref()
                .filter(|s| s.key.heap == hi as u32)
                .is_none_or(|s| s.order.iter().any(|x| x.0 == bi as u32))
        };
        if !visible(self) {
            self.filter = BlockFilter::default();
            self.sync_order(heaps, || {});
        }
        self.reveal_block();
        if let Some(node) = self.tree.arena.roots().iter().copied().find(|&id| {
            self.tree.arena.get(id).is_some_and(|n| *n.data() == tree::HeapNode::Heap(hi as u32))
        }) {
            self.tree.state.select(node);
            self.tree.state.scroll_to_node(node);
        }
        true
    }

    /// Выделить и прокрутить строку выбранного блока, если порядок готов.
    fn reveal_block(&mut self) {
        let (Some(block), Some(shown)) = (self.block, self.shown.as_ref()) else { return };
        if let Some(pos) = shown.order.iter().position(|x| x.0 == block) {
            self.table.replace_selection([pos]);
            self.table.scroll_to_row(pos);
        }
    }
}

/// Что окно знает об образе за кадр.
pub(crate) struct HeapsFrame<'a> {
    pub image_id: u64,
    pub title: &'a str,
    pub loc: Locale,
    pub bits: u32,
}

/// Id окна вкладки.
pub(crate) fn window_id(image_id: u64) -> (&'static str, u64) {
    ("vect_heaps_v1", image_id)
}

/// Нарисовать окно куч вкладки. Крестик опускает `win.open`.
pub(crate) fn show(
    ctx: &egui::Context,
    fr: &HeapsFrame<'_>,
    win: &mut HeapsWindow,
) -> Vec<HeapsAction> {
    if !win.open {
        return Vec::new();
    }
    if std::mem::take(&mut win.raise) {
        egui_window::WindowPanel::bring_to_front(ctx, window_id(fr.image_id));
    }
    let mut open = true;
    let mut actions = Vec::new();
    tool_window(
        window_id(fr.image_id),
        fr.title,
        egui_material_icons::icons::ICON_MEMORY,
        &mut open,
        HEAPS_WINDOW,
        fr.loc,
    )
    .show(ctx, |ui| body::body(ui, fr, win, &mut actions));
    if !open {
        win.open = false;
    }
    actions
}

/// UI-6: кадр экспорта таблицы блоков выбранной кучи — тот же порядок
/// показа (фильтр, сортировка), те же ячейки, что у таблицы. Строки —
/// поколение порядка (`data_stale` крейта), отметка — выбранная куча.
/// `None` — порядок ещё не посчитан.
pub(crate) fn export_frame(
    win: &mut HeapsWindow,
    bits: u32,
    loc: Locale,
    what: &str,
    plan: bool,
    f: &mut dyn FnMut(&dyn crate::export::RowSource, crate::export::Frame<'_>),
) -> Option<Option<crate::export::Plan>> {
    let shown = win.shown.as_ref()?;
    let (order, heaps, hi, generation) =
        (Arc::clone(&shown.order), Arc::clone(&shown.key.heaps), shown.key.heap, shown.generation);
    let heap = heaps.heaps.get(hi as usize)?;
    let cx = blocks::BlockCtx { heap, bits, loc };
    let cols = blocks::columns(loc, bits);
    // Строки — поколение порядка (данные крейта); ячейки — выбранной кучи.
    let stamp = u64::from(hi);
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
