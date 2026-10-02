//! Ответ rdex о кучах (`rdex::facts::DumpHeaps`, K1) — в структуры `heaps`.
//!
//! Перечисления rdex — `#[non_exhaustive]`: у каждого сопоставления есть
//! ветка на вариант, которого VectRE ещё не знает (слово из `Debug`), так
//! что новый вариант rdex виден агенту, а не роняет сборку.

use rdex::facts::{
    BlockOrigin, BlockProof, BlockState, CrtBlockUse, Discovery, DumpHeaps, FrontEnd, Heap,
    HeapBlock, HeapGap, HeapGapKind, HeapKind, HeapPlace, HeapRefusal, InternalKind,
};
use vect_image::width_bits;

use super::args::{
    CrtBlockOut, HeapBlockCounts, HeapBlockOut, HeapGapBytes, HeapGapOut, HeapNoteOut, HeapOut,
    HeapPlaceOut, HeapRefOut, HeapRefusalOut,
};

/// Слово для варианта, которого VectRE ещё не знает.
fn unknown(v: &impl std::fmt::Debug) -> String {
    format!("{v:?}").to_lowercase()
}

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

fn kind_word(kind: HeapKind) -> String {
    match kind {
        HeapKind::Nt => "nt".to_owned(),
        HeapKind::Segment => "segment".to_owned(),
        HeapKind::Unknown => "unknown".to_owned(),
        other => unknown(&other),
    }
}

fn front_end_word(front: FrontEnd) -> String {
    match front {
        FrontEnd::None => "none".to_owned(),
        FrontEnd::Lfh => "lfh".to_owned(),
        FrontEnd::Other(n) => format!("other({n})"),
        FrontEnd::NotApplicable => "n/a".to_owned(),
        other => unknown(&other),
    }
}

/// Слово способа находки и «в списке ли»: `signature_scan` — найдена, не
/// в списке (и всё, чего VectRE не знает, — тоже не в списке).
fn discovery_word(d: Discovery) -> (String, bool) {
    match d {
        Discovery::HeapList => ("heap_list".to_owned(), true),
        Discovery::ProcessHeap => ("process_heap".to_owned(), true),
        Discovery::SignatureScan => ("signature_scan".to_owned(), false),
        other => (unknown(&other), false),
    }
}

pub(super) fn heap_ref(heap: &Heap) -> HeapRefOut {
    let (discovery, listed) = discovery_word(heap.discovery);
    HeapRefOut {
        base: heap.base,
        width: width_bits(heap.width),
        kind: kind_word(heap.kind),
        front_end: front_end_word(heap.front_end),
        discovery,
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

fn internal_word(kind: InternalKind) -> String {
    match kind {
        InternalKind::LfhSubsegment => "lfh_subsegment".to_owned(),
        InternalKind::VsSubsegment => "vs_subsegment".to_owned(),
        InternalKind::Allocator => "allocator".to_owned(),
        InternalKind::Marker => "marker".to_owned(),
        other => unknown(&other),
    }
}

/// Состояние словом и вид внутреннего блока.
fn state_words(state: BlockState) -> (String, Option<String>) {
    match state {
        BlockState::Busy => ("busy".to_owned(), None),
        BlockState::Free => ("free".to_owned(), None),
        BlockState::Internal(kind) => ("internal".to_owned(), Some(internal_word(kind))),
        other => (unknown(&other), None),
    }
}

/// Источник блока словом, индекс сегмента и адрес подсегмента.
fn origin_words(origin: BlockOrigin) -> (String, Option<u32>, Option<u64>) {
    match origin {
        BlockOrigin::Backend { segment } => ("backend".to_owned(), Some(segment), None),
        BlockOrigin::Lfh { subsegment } => ("lfh".to_owned(), None, Some(subsegment)),
        BlockOrigin::VirtualAlloc => ("virtual_alloc".to_owned(), None, None),
        BlockOrigin::Vs { subsegment } => ("vs".to_owned(), None, Some(subsegment)),
        BlockOrigin::PageRange { segment } => ("page_range".to_owned(), Some(segment), None),
        BlockOrigin::Large => ("large".to_owned(), None, None),
        other => (unknown(&other), None, None),
    }
}

fn proof_word(proof: BlockProof) -> String {
    match proof {
        BlockProof::HeaderChecksum => "header_checksum".to_owned(),
        BlockProof::LfhBitmap => "lfh_bitmap".to_owned(),
        BlockProof::VirtualAllocList => "virtual_alloc_list".to_owned(),
        BlockProof::VsChunkHeader => "vs_chunk_header".to_owned(),
        BlockProof::PageRangeDescriptor => "page_range_descriptor".to_owned(),
        BlockProof::LargeAllocTree => "large_alloc_tree".to_owned(),
        BlockProof::SegmentLfhBitmap => "segment_lfh_bitmap".to_owned(),
        other => unknown(&other),
    }
}

fn crt_use_word(block_use: CrtBlockUse) -> String {
    match block_use {
        CrtBlockUse::Free => "free".to_owned(),
        CrtBlockUse::Normal => "normal".to_owned(),
        CrtBlockUse::Crt => "crt".to_owned(),
        CrtBlockUse::Ignore => "ignore".to_owned(),
        CrtBlockUse::Client => "client".to_owned(),
        other => unknown(&other),
    }
}

pub(super) fn block(heap: &Heap, b: &HeapBlock) -> HeapBlockOut {
    let (state, internal) = state_words(b.state);
    let (origin, segment, subsegment) = origin_words(b.origin);
    let crt = heap.crt_debug_block(b).map(|c| CrtBlockOut {
        block_use: crt_use_word(c.block_use),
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
        state,
        internal,
        container: b.is_container(),
        origin,
        segment,
        subsegment,
        proof: proof_word(b.proof),
        crt,
    }
}

fn gap(g: &HeapGap) -> HeapGapOut {
    let (kind, sentence) = match g.kind {
        HeapGapKind::SegmentHeader => ("segment_header".to_owned(), None),
        HeapGapKind::Uncommitted => ("uncommitted".to_owned(), None),
        HeapGapKind::NotCaptured => ("not_captured".to_owned(), None),
        HeapGapKind::FreePages => ("free_pages".to_owned(), None),
        HeapGapKind::Unwalkable(reason) => ("unwalkable".to_owned(), Some(reason.to_string())),
        other => (unknown(&other), None),
    };
    HeapGapOut {
        start: g.start,
        end: g.end,
        kind,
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
