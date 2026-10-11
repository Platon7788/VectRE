//! Слова для перечислений обхода куч rdex (K1): одно написание у агента
//! (MCP `heaps`) и у окна «Кучи» GUI (UI-5).
//!
//! Перечисления rdex — `#[non_exhaustive]`: у каждого сопоставления есть
//! ветка на вариант, которого VectRE ещё не знает (слово из `Debug`), так
//! что новый вариант rdex виден, а не роняет сборку.

use std::borrow::Cow;

use rdex::facts::{
    BlockOrigin, BlockProof, BlockState, CrtBlockUse, Discovery, FrontEnd, HeapGapKind, HeapKind,
    InternalKind,
};

/// Слово для варианта, которого VectRE ещё не знает.
fn unknown(v: &impl std::fmt::Debug) -> Cow<'static, str> {
    Cow::Owned(format!("{v:?}").to_lowercase())
}

/// `nt`, `segment`, `unknown`.
#[must_use]
pub fn kind_word(kind: HeapKind) -> Cow<'static, str> {
    match kind {
        HeapKind::Nt => "nt".into(),
        HeapKind::Segment => "segment".into(),
        HeapKind::Unknown => "unknown".into(),
        other => unknown(&other),
    }
}

/// `none`, `lfh`, `other(N)`, `n/a`.
#[must_use]
pub fn front_end_word(front: FrontEnd) -> Cow<'static, str> {
    match front {
        FrontEnd::None => "none".into(),
        FrontEnd::Lfh => "lfh".into(),
        FrontEnd::Other(n) => format!("other({n})").into(),
        FrontEnd::NotApplicable => "n/a".into(),
        other => unknown(&other),
    }
}

/// Слово способа находки и «в списке ли»: `signature_scan` — найдена, не
/// в списке (и всё, чего VectRE не знает, — тоже не в списке).
#[must_use]
pub fn discovery_word(d: Discovery) -> (Cow<'static, str>, bool) {
    match d {
        Discovery::HeapList => ("heap_list".into(), true),
        Discovery::ProcessHeap => ("process_heap".into(), true),
        Discovery::SignatureScan => ("signature_scan".into(), false),
        other => (unknown(&other), false),
    }
}

/// Вид внутреннего блока: `lfh_subsegment`, `vs_subsegment`, `allocator`,
/// `marker`.
#[must_use]
pub fn internal_word(kind: InternalKind) -> Cow<'static, str> {
    match kind {
        InternalKind::LfhSubsegment => "lfh_subsegment".into(),
        InternalKind::VsSubsegment => "vs_subsegment".into(),
        InternalKind::Allocator => "allocator".into(),
        InternalKind::Marker => "marker".into(),
        other => unknown(&other),
    }
}

/// Состояние словом (`busy`, `free`, `internal`) и вид внутреннего блока.
#[must_use]
pub fn state_words(state: BlockState) -> (Cow<'static, str>, Option<Cow<'static, str>>) {
    match state {
        BlockState::Busy => ("busy".into(), None),
        BlockState::Free => ("free".into(), None),
        BlockState::Internal(kind) => ("internal".into(), Some(internal_word(kind))),
        other => (unknown(&other), None),
    }
}

/// Источник блока словом, индекс сегмента и адрес подсегмента.
#[must_use]
pub fn origin_words(origin: BlockOrigin) -> (Cow<'static, str>, Option<u32>, Option<u64>) {
    match origin {
        BlockOrigin::Backend { segment } => ("backend".into(), Some(segment), None),
        BlockOrigin::Lfh { subsegment } => ("lfh".into(), None, Some(subsegment)),
        BlockOrigin::VirtualAlloc => ("virtual_alloc".into(), None, None),
        BlockOrigin::Vs { subsegment } => ("vs".into(), None, Some(subsegment)),
        BlockOrigin::PageRange { segment } => ("page_range".into(), Some(segment), None),
        BlockOrigin::Large => ("large".into(), None, None),
        other => (unknown(&other), None, None),
    }
}

/// Доказательство блока словом (`header_checksum`, `lfh_bitmap`, …).
#[must_use]
pub fn proof_word(proof: BlockProof) -> Cow<'static, str> {
    match proof {
        BlockProof::HeaderChecksum => "header_checksum".into(),
        BlockProof::LfhBitmap => "lfh_bitmap".into(),
        BlockProof::VirtualAllocList => "virtual_alloc_list".into(),
        BlockProof::VsChunkHeader => "vs_chunk_header".into(),
        BlockProof::PageRangeDescriptor => "page_range_descriptor".into(),
        BlockProof::LargeAllocTree => "large_alloc_tree".into(),
        BlockProof::SegmentLfhBitmap => "segment_lfh_bitmap".into(),
        other => unknown(&other),
    }
}

/// `_CrtMemBlockHeader.nBlockUse` словом.
#[must_use]
pub fn crt_use_word(block_use: CrtBlockUse) -> Cow<'static, str> {
    match block_use {
        CrtBlockUse::Free => "free".into(),
        CrtBlockUse::Normal => "normal".into(),
        CrtBlockUse::Crt => "crt".into(),
        CrtBlockUse::Ignore => "ignore".into(),
        CrtBlockUse::Client => "client".into(),
        other => unknown(&other),
    }
}

/// Вид зазора словом и, у недоказанного, фраза rdex о причине.
#[must_use]
pub fn gap_words(kind: &HeapGapKind) -> (Cow<'static, str>, Option<String>) {
    match kind {
        HeapGapKind::SegmentHeader => ("segment_header".into(), None),
        HeapGapKind::Uncommitted => ("uncommitted".into(), None),
        HeapGapKind::NotCaptured => ("not_captured".into(), None),
        HeapGapKind::FreePages => ("free_pages".into(), None),
        HeapGapKind::Unwalkable(reason) => ("unwalkable".into(), Some(reason.to_string())),
        other => (unknown(other), None),
    }
}
