//! Дерево куч на `egui-vtree` (UI-5): корни — отказы мира и заметки обхода
//! (каждый со своим кодом rdex), затем кучи; дети кучи — её отказы,
//! сегменты и зазоры (у зазора, который обход не доказал, — код и фраза
//! rdex). Узел хранит только индексы; текст — из ответа обхода.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui_vtable::{Align, ColumnDef, RowStyle};
use egui_vtree::{TreeArena, TreeNodeCtx, TreeState};
use rdex::facts::{BlockState, DumpHeaps, Heap};
use vect_image::heap_words::{discovery_word, front_end_word, gap_words, kind_word};
use vect_image::width_bits;

use crate::i18n::{Key, Locale};
use crate::theme::{danger, warn};

/// Узел дерева.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeapNode {
    /// Отказ уровня мира (`DumpHeaps::refusals`).
    World(u32),
    /// Заметка обхода (`DumpHeaps::notes`).
    Note(u32),
    Heap(u32),
    Refusal {
        heap: u32,
        r: u32,
    },
    Segment {
        heap: u32,
        seg: u32,
    },
    Gap {
        heap: u32,
        gap: u32,
    },
}

impl HeapNode {
    /// Куча узла (у корней мира и заметок — нет).
    pub(crate) fn heap(self) -> Option<u32> {
        match self {
            Self::World(_) | Self::Note(_) => None,
            Self::Heap(h)
            | Self::Refusal { heap: h, .. }
            | Self::Segment { heap: h, .. }
            | Self::Gap { heap: h, .. } => Some(h),
        }
    }

    /// Адрес, куда ведёт узел (листинг): база кучи, начало сегмента или
    /// зазора, место отказа.
    pub(crate) fn addr(self, d: &DumpHeaps) -> Option<u64> {
        let h = |i: u32| d.heaps.get(i as usize);
        match self {
            Self::World(i) => d.refusals.get(i as usize).and_then(|(_, r)| r.at),
            Self::Note(_) => None,
            Self::Heap(i) => h(i).map(|h| h.base),
            Self::Refusal { heap, r } => h(heap)?.refusals.get(r as usize)?.at,
            Self::Segment { heap, seg } => h(heap)?.segments.get(seg as usize).map(|s| s.base),
            Self::Gap { heap, gap } => h(heap)?.gaps.get(gap as usize).map(|g| g.start),
        }
    }
}

/// Дерево и его состояние (у вкладки).
#[derive(Default)]
pub(crate) struct HeapTree {
    pub arena: TreeArena<HeapNode>,
    pub state: TreeState,
    /// Для какого ответа построено (адрес `Arc`).
    built: Option<usize>,
}

impl HeapTree {
    /// Построить дерево, если ответ обхода другой. Кучи с отказами
    /// раскрыты — отказ виден сразу.
    pub(crate) fn ensure(&mut self, d: &std::sync::Arc<DumpHeaps>) {
        let key = std::sync::Arc::as_ptr(d) as usize;
        if self.built == Some(key) {
            return;
        }
        let mut arena = TreeArena::new();
        for i in 0..d.refusals.len() {
            arena.add_root(HeapNode::World(i as u32));
        }
        for i in 0..d.notes.iter().count() {
            arena.add_root(HeapNode::Note(i as u32));
        }
        for (hi, heap) in d.heaps.iter().enumerate() {
            let h = hi as u32;
            let root = arena.add_root(HeapNode::Heap(h));
            for r in 0..heap.refusals.len() {
                let _ = arena.add_child(root, HeapNode::Refusal { heap: h, r: r as u32 });
            }
            for seg in 0..heap.segments.len() {
                let _ = arena.add_child(root, HeapNode::Segment { heap: h, seg: seg as u32 });
            }
            for gap in 0..heap.gaps.len() {
                let _ = arena.add_child(root, HeapNode::Gap { heap: h, gap: gap as u32 });
            }
            let children = heap.refusals.len() + heap.segments.len() + heap.gaps.len();
            let _ = arena.set_expandable(root, children > 0);
            let _ = arena.set_expanded(root, !heap.refusals.is_empty());
        }
        self.arena = arena;
        self.state = TreeState::default();
        self.built = Some(key);
    }
}

/// Контекст ячеек дерева.
pub(crate) struct TreeCtx<'a> {
    pub heaps: &'a DumpHeaps,
    pub loc: Locale,
}

const COL_NODE: usize = 0;
const COL_INFO: usize = 1;

/// Подпись кучи: база, вид, ширина; найденная не в списке — с пометкой.
pub(crate) fn heap_title(heap: &Heap, loc: Locale, out: &mut String) {
    let _ = write!(
        out,
        "{:#X} {} {}-bit",
        heap.base,
        match heap.kind {
            rdex::facts::HeapKind::Nt => "NT".into(),
            other => kind_word(other),
        },
        width_bits(heap.width)
    );
    if !discovery_word(heap.discovery).1 {
        let _ = write!(out, " ({})", loc.t(Key::HeapsNotListed));
    }
}

fn heap_info(heap: &Heap, loc: Locale, out: &mut String) {
    let (mut busy, mut free, mut internal) = (0usize, 0usize, 0usize);
    for b in &heap.blocks {
        match b.state {
            BlockState::Busy => busy += 1,
            BlockState::Free => free += 1,
            _ => internal += 1,
        }
    }
    let _ = write!(
        out,
        "{} · {} · {}",
        front_end_word(heap.front_end).to_uppercase(),
        loc.t(Key::HeapsSegments).replace("{n}", &heap.segments.len().to_string()),
        loc.t(Key::HeapsCounts)
            .replace("{busy}", &busy.to_string())
            .replace("{free}", &free.to_string())
            .replace("{internal}", &internal.to_string())
    );
    if let Some(layout) = heap.layout {
        let _ = write!(out, " · {}", layout.name());
    }
}

impl<'a> TreeNodeCtx<TreeCtx<'a>> for HeapNode {
    fn cell(&self, cx: &TreeCtx<'a>, col: usize, out: &mut String) {
        out.clear();
        let d = cx.heaps;
        let loc = cx.loc;
        let heap = |i: u32| d.heaps.get(i as usize);
        match (*self, col) {
            (Self::World(i), COL_NODE) => {
                if let Some((w, r)) = d.refusals.get(i as usize) {
                    let bits = width_bits(*w).to_string();
                    let _ = write!(
                        out,
                        "{} {}",
                        loc.t(Key::HeapsWorldRefusal).replace("{bits}", &bits),
                        r.code()
                    );
                }
            }
            (Self::World(i), COL_INFO) => {
                if let Some((_, r)) = d.refusals.get(i as usize) {
                    let _ = write!(out, "{}", r.reason);
                }
            }
            (Self::Note(i), COL_NODE) => {
                if let Some(n) = d.notes.iter().nth(i as usize) {
                    let _ = write!(out, "{} {}", loc.t(Key::HeapsNote), n.code);
                }
            }
            (Self::Note(i), COL_INFO) => {
                if let Some(n) = d.notes.iter().nth(i as usize) {
                    out.push_str(&n.message);
                }
            }
            (Self::Heap(i), COL_NODE) => {
                if let Some(h) = heap(i) {
                    heap_title(h, loc, out);
                }
            }
            (Self::Heap(i), COL_INFO) => {
                if let Some(h) = heap(i) {
                    heap_info(h, loc, out);
                }
            }
            (Self::Refusal { heap: h, r }, c) => {
                if let Some(r) = heap(h).and_then(|h| h.refusals.get(r as usize)) {
                    if c == COL_NODE {
                        let _ = write!(out, "{} {}", loc.t(Key::HeapsRefusal), r.code());
                        if let Some(at) = r.at {
                            let _ = write!(out, " @{at:X}");
                        }
                    } else {
                        let _ = write!(out, "{}", r.reason);
                    }
                }
            }
            (Self::Segment { heap: h, seg }, c) => {
                if let Some(s) = heap(h).and_then(|h| h.segments.get(seg as usize)) {
                    if c == COL_NODE {
                        out.push_str(&loc.t(Key::HeapsSegment).replace("{i}", &seg.to_string()));
                    } else {
                        let _ = write!(out, "{:X}–{:X}", s.base, s.end);
                    }
                }
            }
            (Self::Gap { heap: h, gap }, c) => {
                if let Some(g) = heap(h).and_then(|h| h.gaps.get(gap as usize)) {
                    let (kind, sentence) = gap_words(&g.kind);
                    if c == COL_NODE {
                        let _ = write!(out, "{} {kind}", loc.t(Key::HeapsGap));
                        if let Some(code) = g.kind.code() {
                            let _ = write!(out, " {code}");
                        }
                    } else {
                        let _ = write!(out, "{:X}–{:X}", g.start, g.end);
                        if let Some(s) = sentence {
                            let _ = write!(out, ": {s}");
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn row_style(&self, cx: &TreeCtx<'a>) -> Option<RowStyle> {
        let fg = match *self {
            Self::World(_) | Self::Refusal { .. } => Some(danger()),
            Self::Gap { heap, gap } => cx
                .heaps
                .heaps
                .get(heap as usize)
                .and_then(|h| h.gaps.get(gap as usize))
                .and_then(|g| g.kind.code())
                .map(|_| warn()),
            Self::Heap(i) => cx
                .heaps
                .heaps
                .get(i as usize)
                .filter(|h| !discovery_word(h.discovery).1 || !h.refusals.is_empty())
                .map(|_| warn()),
            _ => None,
        };
        fg.map(|fg| RowStyle { fg: Some(fg), ..RowStyle::default() })
    }

    /// Порядок обхода: узлы сравниваются по своим индексам.
    fn compare(&self, _cx: &TreeCtx<'a>, other: &Self, _col: usize) -> Ordering {
        format!("{self:?}").cmp(&format!("{other:?}"))
    }

    fn matches(&self, cx: &TreeCtx<'a>, needle: &str) -> bool {
        let mut cell = String::new();
        (0..2).any(|c| {
            self.cell(cx, c, &mut cell);
            crate::vtable::filter_matches(&cell, needle)
        })
    }

    fn hover_text(&self, cx: &TreeCtx<'a>, col: usize) -> Option<String> {
        let mut s = String::new();
        self.cell(cx, col, &mut s);
        (s.chars().count() > 40).then_some(s)
    }
}

pub(crate) fn columns(loc: Locale) -> [ColumnDef; 2] {
    [
        ColumnDef::new(loc.t(Key::HeapsColNode)).min(190.0).sortable(false).hideable(false),
        ColumnDef::new(loc.t(Key::HeapsColInfo))
            .stretch(1.0)
            .min(160.0)
            .align(Align::Left)
            .sortable(false),
    ]
}
