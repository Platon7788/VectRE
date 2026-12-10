//! Нити окна «Отладка» на `egui-vtree` (UI-4, UIB-6): нить — узел, кадры
//! её стека — дети (`#N  RIP  модуль!функция`). Данные уже в дампе, так что
//! дети строятся сразу, без `load_requested`. Нить с исключением отмечена
//! `†`, раскрыта и окрашена; Enter или двойной клик по нити или кадру —
//! в листинг на RIP. До UI-4 — `CollapsingHeader` и `egui::Grid` на нить.
//!
//! Узел хранит только индексы ([`ThreadNode`]); текст ячеек — из дампа и
//! имён функций через контекст, поэтому новые имена (discovery дошла)
//! видны без пересборки дерева.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui_vtable::{Align, ColumnDef, RowStyle};
use egui_vtree::{TreeArena, TreeNodeCtx, TreeState};
use vect_image::DumpMeta;

use super::frame_symbol;
use super::tables::DbgCtx;
use crate::i18n::{Key, Locale};
use crate::shell::format_va;
use crate::theme::{danger, muted};

/// Узел: нить (индекс в `thread_ids`, индекс стека) или кадр стека.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ThreadNode {
    Thread { thread: u32, stack: Option<u32> },
    Frame { stack: u32, frame: u32 },
}

/// Дерево нитей и его состояние (у вкладки).
#[derive(Default)]
pub(crate) struct ThreadsTree {
    pub arena: TreeArena<ThreadNode>,
    pub state: TreeState,
    /// Для какого дампа построено: `(нитей, стеков)`.
    built: Option<(usize, usize)>,
}

impl ThreadsTree {
    /// Построить дерево, если дамп другой (нити — корни, кадры — дети).
    pub(super) fn ensure(&mut self, meta: &DumpMeta) {
        let key = (meta.thread_ids.len(), meta.call_stacks.len());
        if self.built == Some(key) {
            return;
        }
        let fault = meta.exception.as_ref().map(|e| e.thread_id);
        let mut arena = TreeArena::new();
        for (ti, &tid) in meta.thread_ids.iter().enumerate() {
            let stack = meta.call_stacks.iter().position(|(t, _)| *t == tid);
            let root = arena
                .add_root(ThreadNode::Thread { thread: ti as u32, stack: stack.map(|s| s as u32) });
            let frames = stack.map_or(0, |s| meta.call_stacks[s].1.len());
            for f in 0..frames {
                let _ = arena.add_child(
                    root,
                    ThreadNode::Frame { stack: stack.unwrap_or(0) as u32, frame: f as u32 },
                );
            }
            let _ = arena.set_expandable(root, frames > 0);
            let _ = arena.set_expanded(root, fault == Some(tid) && frames > 0);
        }
        self.arena = arena;
        self.built = Some(key);
    }
}

const COL_WHAT: usize = 0;
const COL_RIP: usize = 1;
const COL_SYMBOL: usize = 2;

impl ThreadNode {
    fn tid(self, m: &DumpMeta) -> Option<u32> {
        match self {
            Self::Thread { thread, .. } => m.thread_ids.get(thread as usize).copied(),
            Self::Frame { stack, .. } => m.call_stacks.get(stack as usize).map(|(t, _)| *t),
        }
    }

    /// Кадр — догадка (цепочка EBP x86, скан): «≈» и приглушённый цвет.
    fn likely(self, m: &DumpMeta) -> bool {
        matches!(self, Self::Frame { .. }) && self.frame(m).is_some_and(|f| f.how.is_heuristic())
    }

    fn frame(self, m: &DumpMeta) -> Option<&rdex::facts::Frame> {
        let (stack, frame) = match self {
            Self::Thread { stack, .. } => (stack?, 0),
            Self::Frame { stack, frame } => (stack, frame),
        };
        m.call_stacks.get(stack as usize)?.1.get(frame as usize)
    }

    /// Куда ведёт узел: RIP кадра (у нити — верхнего).
    pub(super) fn rip(self, m: &DumpMeta) -> Option<u64> {
        self.frame(m).map(|f| f.rip)
    }

    fn faulting(self, m: &DumpMeta) -> bool {
        let fault = m.exception.as_ref().map(|e| e.thread_id);
        fault.is_some() && self.tid(m) == fault
    }
}

impl<'a> TreeNodeCtx<DbgCtx<'a>> for ThreadNode {
    fn cell(&self, cx: &DbgCtx<'a>, col: usize, out: &mut String) {
        out.clear();
        let m = cx.meta;
        match (*self, col) {
            (Self::Thread { .. }, COL_WHAT) => {
                let mark = if self.faulting(m) { "† " } else { "" };
                let tid = self.tid(m).unwrap_or(0);
                let _ = write!(out, "{mark}{tid}");
                if let Some(name) = cx.thread_name(tid) {
                    let _ = write!(out, " \"{name}\"");
                }
            }
            (Self::Frame { frame, .. }, COL_WHAT) => {
                let _ = write!(out, "#{frame:02}");
                if self.likely(m) {
                    out.push_str(" ≈");
                }
            }
            (_, COL_RIP) => match self.frame(m) {
                Some(f) => out.push_str(&format_va(f.rip, cx.bits)),
                None => out.push('—'),
            },
            (_, COL_SYMBOL) => match self.frame(m) {
                Some(f) => out.push_str(&frame_symbol(f, cx.symbols)),
                None => out.push_str(cx.loc.t(Key::DebugNoStack)),
            },
            _ => {}
        }
    }

    fn row_style(&self, cx: &DbgCtx<'a>) -> Option<RowStyle> {
        if matches!(self, Self::Thread { .. }) && self.faulting(cx.meta) {
            return Some(RowStyle { fg: Some(danger()), ..RowStyle::default() });
        }
        self.likely(cx.meta).then(|| RowStyle { fg: Some(muted()), ..RowStyle::default() })
    }

    fn compare(&self, cx: &DbgCtx<'a>, other: &Self, col: usize) -> Ordering {
        match (self, other) {
            (Self::Frame { frame: a, .. }, Self::Frame { frame: b, .. }) if col == COL_WHAT => {
                a.cmp(b)
            }
            _ if col == COL_RIP => self.rip(cx.meta).cmp(&other.rip(cx.meta)),
            _ if col == COL_WHAT => self.tid(cx.meta).cmp(&other.tid(cx.meta)),
            _ => {
                let (mut a, mut b) = (String::new(), String::new());
                self.cell(cx, col, &mut a);
                other.cell(cx, col, &mut b);
                a.cmp(&b)
            }
        }
    }

    fn matches(&self, cx: &DbgCtx<'a>, needle: &str) -> bool {
        let mut cell = String::new();
        (0..3).any(|c| {
            self.cell(cx, c, &mut cell);
            crate::vtable::filter_matches(&cell, needle)
        })
    }

    fn hover_text(&self, cx: &DbgCtx<'a>, _col: usize) -> Option<String> {
        let key = if self.likely(cx.meta) { Key::DebugFrameLikelyTip } else { Key::DebugJumpTip };
        self.rip(cx.meta).map(|_| cx.loc.t(key).to_owned())
    }
}

pub(super) fn columns(loc: Locale) -> [ColumnDef; 3] {
    [
        ColumnDef::new(loc.t(Key::DebugColThreadFrame)).min(150.0).sortable(true),
        ColumnDef::new(loc.t(Key::DebugColRip))
            .min(130.0)
            .mono(true)
            .align(Align::Right)
            .sortable(true),
        ColumnDef::new(loc.t(Key::DebugColSymbol)).stretch(1.0).min(160.0).sortable(true),
    ]
}
