//! Ответ rdex о кучах (`rdex::facts::DumpHeaps`, K1) — в структуры `heaps`.
//!
//! Перечисления rdex — `#[non_exhaustive]`: у каждого сопоставления есть
//! ветка на вариант, которого VectRE ещё не знает (слово из `Debug`), так
//! что новый вариант rdex виден агенту, а не роняет сборку.

use rdex::facts::{
    BlockState, DumpHeaps, Heap, HeapBlock, HeapGap, HeapGapKind, HeapPlace, HeapRefusal,
};
use vect_image::heap_words::{
    crt_use_word, discovery_word, front_end_word, gap_words, kind_word, origin_words, proof_word,
    state_words,
};
use vect_image::width_bits;

/// Слово для варианта, которого VectRE ещё не знает.
fn unknown(v: &impl std::fmt::Debug) -> String {
    format!("{v:?}").to_lowercase()
}

use super::args::{
    CrtBlockOut, HeapBlockCounts, HeapBlockOut, HeapGapBytes, HeapGapOut, HeapNoteOut, HeapOut,
    HeapPlaceOut, HeapRefOut, HeapRefusalOut,
};

pub(super) fn refusal(width: Option<u64>, r: &HeapRefusal) -> HeapRefusalOut {
    HeapRefusalOut { width, code: r.code().to_owned(), at: r.at, sentence: r.reason.to_string() }
}

pub(super) fn world_refusals(heaps: &DumpHeaps) -> Vec<HeapRefusalOut> {
    heaps.refusals.iter().map(|(w, r)| refusal(Some(width_bits(*w)), r)).collect()
}

pub(super) fn notes(heaps: &DumpHeaps) -> Vec<HeapNoteOut> {
    heaps
        .notes
        .iter()
        .map(|n| HeapNoteOut { code: n.code.to_owned(), sentence: n.message.clone() })
        .collect()
}

pub(super) fn heap_ref(heap: &Heap) -> HeapRefOut {
    let (discovery, listed) = discovery_word(heap.discovery);
    HeapRefOut {
        base: heap.base,
        width: width_bits(heap.width),
        kind: kind_word(heap.kind).into_owned(),
        front_end: front_end_word(heap.front_end).into_owned(),
        discovery: discovery.into_owned(),
        listed,
        layout: heap.layout.map(|l| l.name().to_owned()),
    }
}

pub(super) fn heap(heap: &Heap) -> HeapOut {
    let mut blocks = HeapBlockCounts::default();
    for b in &heap.blocks {
        match b.state {
            BlockState::Busy => blocks.busy += 1,
            BlockState::Free => blocks.free += 1,
            _ => blocks.internal += 1,
        }
        blocks.containers += usize::from(b.is_container());
    }
    let mut gap_bytes = HeapGapBytes::default();
    for g in &heap.gaps {
        let len = g.end.saturating_sub(g.start);
        let slot = match g.kind {
            HeapGapKind::SegmentHeader => &mut gap_bytes.segment_header,
            HeapGapKind::Uncommitted => &mut gap_bytes.uncommitted,
            HeapGapKind::NotCaptured => &mut gap_bytes.not_captured,
            HeapGapKind::FreePages => &mut gap_bytes.free_pages,
            HeapGapKind::Unwalkable(_) => &mut gap_bytes.unwalkable,
            _ => &mut gap_bytes.other,
        };
        *slot = slot.saturating_add(len);
    }
    HeapOut {
        heap: heap_ref(heap),
        segments: heap.segments.len(),
        blocks,
        gap_bytes,
        crt_debug_blocks: heap.crt_debug_blocks.len(),
        refusals: heap.refusals.iter().map(|r| refusal(None, r)).collect(),
    }
}

pub(super) fn block(heap: &Heap, b: &HeapBlock) -> HeapBlockOut {
    let (state, internal) = state_words(b.state);
    let (origin, segment, subsegment) = origin_words(b.origin);
    let crt = heap.crt_debug_block(b).map(|c| CrtBlockOut {
        block_use: crt_use_word(c.block_use).into_owned(),
        user_addr: c.user_address,
        user_size: c.user_size,
        subtype: c.subtype,
        request: c.request,
        line: c.line,
    });
    HeapBlockOut {
        addr: b.address,
        heap: heap.base,
        width: width_bits(heap.width),
        block_size: b.block_size,
        user_addr: b.user_address,
        user_size: b.user_size,
        state: state.into_owned(),
        internal: internal.map(std::borrow::Cow::into_owned),
        container: b.is_container(),
        origin: origin.into_owned(),
        segment,
        subsegment,
        proof: proof_word(b.proof).into_owned(),
        crt,
    }
}

fn gap(g: &HeapGap) -> HeapGapOut {
    let (kind, sentence) = gap_words(&g.kind);
    HeapGapOut {
        start: g.start,
        end: g.end,
        kind: kind.into_owned(),
        code: g.kind.code().map(str::to_owned),
        sentence,
    }
}

pub(super) fn place(addr: u64, p: HeapPlace<'_>) -> HeapPlaceOut {
    let mut out = HeapPlaceOut {
        addr,
        kind: String::new(),
        heap: None,
        block: None,
        gap: None,
        refusal: None,
    };
    match p {
        HeapPlace::Block(h, b) => {
            out.kind = "block".to_owned();
            out.heap = Some(heap_ref(h));
            out.block = Some(block(h, b));
        }
        HeapPlace::Gap(h, g) => {
            out.kind = "gap".to_owned();
            out.heap = Some(heap_ref(h));
            out.gap = Some(gap(g));
        }
        HeapPlace::RefusedHeap(h, r) => {
            out.kind = "refused_heap".to_owned();
            out.heap = Some(heap_ref(h));
            out.refusal = Some(refusal(None, r));
        }
        HeapPlace::Outside => out.kind = "outside".to_owned(),
        other => out.kind = unknown(&other),
    }
    out
}
