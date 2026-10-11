//! Таблица блоков выбранной кучи (UI-5): строка — индекс блока в
//! `Heap::blocks`, фильтр и сортировка — внешние ([`compute_order`]), как у
//! окна «Строки»: на куче L2Reborn 197 880 блоков виджет за кадр видит
//! только видимые строки.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui_vtable::{CellStyle, ColumnDef, TableRowCtx};
use rdex::facts::{BlockOrigin, BlockState, Heap, HeapBlock};
use vect_image::heap_words::{internal_word, origin_words, proof_word};

use crate::i18n::{Key, Locale};
use crate::shell::va_digits;
use crate::vtable::{dim_cell, filter_matches, hex_column, hex_matches};

pub(crate) const COL_ADDR: usize = 0;
pub(crate) const COL_SIZE: usize = 1;
pub(crate) const COL_STATE: usize = 2;
pub(crate) const COL_USER: usize = 3;
pub(crate) const COL_WHERE: usize = 4;
pub(crate) const COL_PROOF: usize = 5;
pub(crate) const COLS: usize = 6;

/// Какие состояния показывать.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum StateFilter {
    #[default]
    All,
    Busy,
    Free,
    Internal,
}

impl StateFilter {
    pub(crate) const ALL: [Self; 4] = [Self::All, Self::Busy, Self::Free, Self::Internal];

    pub(crate) fn label(self, loc: Locale) -> &'static str {
        loc.t(match self {
            Self::All => Key::HeapsStateAll,
            Self::Busy => Key::HeapsStateBusy,
            Self::Free => Key::HeapsStateFree,
            Self::Internal => Key::HeapsStateInternal,
        })
    }

    fn admits(self, state: BlockState) -> bool {
        match self {
            Self::All => true,
            Self::Busy => state == BlockState::Busy,
            Self::Free => state == BlockState::Free,
            Self::Internal => !matches!(state, BlockState::Busy | BlockState::Free),
        }
    }
}

/// Фильтр таблицы блоков.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BlockFilter {
    pub text: String,
    pub state: StateFilter,
    /// Наименьший размер блока, байт.
    pub min_size: u64,
    /// Только блоки с заголовком отладочной CRT.
    pub crt_only: bool,
}

/// Строка таблицы — индекс блока в куче.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockIx(pub u32);

/// Контекст ячеек: куча, разрядность адресов, язык.
pub(crate) struct BlockCtx<'a> {
    pub heap: &'a Heap,
    pub bits: u32,
    pub loc: Locale,
}

impl BlockCtx<'_> {
    pub(crate) fn block(&self, ix: BlockIx) -> Option<&HeapBlock> {
        self.heap.blocks.get(ix.0 as usize)
    }
}

/// Состояние блока на языке интерфейса (у внутреннего — и его вид).
pub(crate) fn state_text(state: BlockState, loc: Locale, out: &mut String) {
    match state {
        BlockState::Busy => out.push_str(loc.t(Key::HeapsStateBusy)),
        BlockState::Free => out.push_str(loc.t(Key::HeapsStateFree)),
        BlockState::Internal(kind) => {
            let _ = write!(out, "{} ({})", loc.t(Key::HeapsStateInternal), internal_word(kind));
        }
        other => {
            let _ = write!(out, "{}", vect_image::heap_words::state_words(other).0);
        }
    }
}

/// «Где» блока: часть аллокатора, сегмент или подсегмент.
pub(crate) fn where_text(origin: BlockOrigin, out: &mut String) {
    let (word, segment, subsegment) = origin_words(origin);
    out.push_str(&word);
    if let Some(s) = segment {
        let _ = write!(out, " #{s}");
    }
    if let Some(s) = subsegment {
        let _ = write!(out, " @{s:X}");
    }
}

impl<'a> TableRowCtx<BlockCtx<'a>> for BlockIx {
    fn cell(&self, cx: &BlockCtx<'a>, col: usize, out: &mut String) {
        out.clear();
        let Some(b) = cx.block(*self) else {
            return;
        };
        match col {
            COL_ADDR => {
                let _ = write!(out, "{:0w$X}", b.address, w = va_digits(cx.bits));
            }
            COL_SIZE => {
                let _ = write!(out, "{:X}", b.block_size);
            }
            COL_STATE => state_text(b.state, cx.loc, out),
            COL_USER => match (b.user_address, b.user_size) {
                (Some(a), Some(s)) => {
                    let _ = write!(out, "{a:X}+{s:X}");
                }
                (Some(a), None) => {
                    let _ = write!(out, "{a:X}");
                }
                _ => out.push('—'),
            },
            COL_WHERE => {
                where_text(b.origin, out);
                if cx.heap.crt_debug_block(b).is_some() {
                    out.push_str(" · CRT");
                }
            }
            COL_PROOF => out.push_str(&proof_word(b.proof)),
            _ => {}
        }
    }

    fn cell_style(&self, _cx: &BlockCtx<'a>, col: usize) -> Option<CellStyle> {
        if col == COL_STATE || col == COL_USER { None } else { dim_cell() }
    }

    /// Сортировка внешняя ([`compute_order`]).
    fn compare(&self, _cx: &BlockCtx<'a>, other: &Self, _col: usize) -> Ordering {
        self.0.cmp(&other.0)
    }

    /// Фильтр внешний ([`compute_order`]).
    fn matches(&self, _cx: &BlockCtx<'a>, _needle: &str) -> bool {
        true
    }

    /// Индекс блока: выделение переживает новый порядок.
    fn key(&self, _cx: &BlockCtx<'a>) -> Option<u64> {
        Some(u64::from(self.0))
    }
}

/// Колонки таблицы блоков; сортировка у всех — внешняя.
pub(crate) fn columns(loc: Locale, bits: u32) -> [ColumnDef; COLS] {
    [
        hex_column(loc.t(Key::ColAddr), va_digits(bits)).sort_external(true),
        hex_column(loc.t(Key::HeapsColSize), 6).sort_external(true),
        ColumnDef::new(loc.t(Key::HeapsColState)).min(90.0).sort_external(true),
        ColumnDef::new(loc.t(Key::HeapsColUser)).min(150.0).mono(true).sort_external(true),
        ColumnDef::new(loc.t(Key::HeapsColWhere)).min(110.0).sort_external(true),
        ColumnDef::new(loc.t(Key::HeapsColProof)).stretch(1.0).min(110.0).sort_external(true),
    ]
}

/// Ранг состояния для сортировки: занят, свободен, внутренний.
fn state_rank(state: BlockState) -> u8 {
    match state {
        BlockState::Busy => 0,
        BlockState::Free => 1,
        _ => 2,
    }
}

/// Блок проходит фильтр (`needle` — уже в нижнем регистре).
fn admits(heap: &Heap, b: &HeapBlock, f: &BlockFilter, needle: &str, buf: &mut String) -> bool {
    if !f.state.admits(b.state) || b.block_size < f.min_size {
        return false;
    }
    if f.crt_only && heap.crt_debug_block(b).is_none() {
        return false;
    }
    if needle.is_empty() {
        return true;
    }
    let hex = needle.trim_start_matches("0x");
    if hex_matches(b.address, hex) || b.user_address.is_some_and(|a| hex_matches(a, hex)) {
        return true;
    }
    buf.clear();
    let (state, internal) = vect_image::heap_words::state_words(b.state);
    buf.push_str(&state);
    if let Some(k) = internal {
        buf.push(' ');
        buf.push_str(&k);
    }
    buf.push(' ');
    where_text(b.origin, buf);
    buf.push(' ');
    buf.push_str(&proof_word(b.proof));
    filter_matches(buf, needle)
}

/// Как часто расчёт проверяет отмену.
const CANCEL_STRIDE: usize = 8192;

/// Порядок показа блоков кучи: фильтр, затем сортировка по колонке
/// (`None` — по адресу, как отдал обход). `None` — отменено.
pub(crate) fn compute_order(
    heap: &Heap,
    filter: &BlockFilter,
    sort: Option<(usize, bool)>,
    cancelled: &dyn Fn() -> bool,
) -> Option<Vec<u32>> {
    let needle = crate::vtable::normalize_filter(&filter.text);
    let mut buf = String::new();
    let mut out = Vec::new();
    for (i, b) in heap.blocks.iter().enumerate() {
        if i % CANCEL_STRIDE == 0 && cancelled() {
            return None;
        }
        if admits(heap, b, filter, &needle, &mut buf) {
            out.push(i as u32);
        }
    }
    let Some((col, asc)) = sort else { return Some(out) };
    let blocks = &heap.blocks;
    let at = |i: u32| &blocks[i as usize];
    match col {
        COL_SIZE => out.sort_by_key(|&i| (at(i).block_size, i)),
        COL_STATE => out.sort_by_key(|&i| (state_rank(at(i).state), i)),
        COL_USER => out.sort_by_key(|&i| (at(i).user_size, at(i).user_address, i)),
        COL_WHERE | COL_PROOF => {
            if cancelled() {
                return None;
            }
            let mut keys: Vec<(String, u32)> = out
                .iter()
                .map(|&i| {
                    let mut s = String::new();
                    if col == COL_WHERE {
                        where_text(at(i).origin, &mut s);
                    } else {
                        s.push_str(&proof_word(at(i).proof));
                    }
                    (s, i)
                })
                .collect();
            keys.sort();
            out = keys.into_iter().map(|(_, i)| i).collect();
        }
        _ => out.sort_by_key(|&i| (at(i).address, i)),
    }
    if !asc {
        out.reverse();
    }
    Some(out)
}
