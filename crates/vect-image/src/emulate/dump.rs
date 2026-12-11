//! A call in a dump's process: the guest sees the dump's modules, its
//! memory, the heaps the walk proved and the TEB of one of its threads. The
//! call frame is still fresh: no captured register is resumed, and every
//! register and stack word the caller does not set holds rdex's marker.
//!
//! The function's module image is read back out of the dump's memory, not
//! from a file: a protector's rewritten code is what runs. A pointer into the
//! dump (an object on its heap, a thread's ECX) is a plain word argument.

use std::sync::Arc;

use rdex::facts::{
    CancelProbe, DumpHeaps, OriginSet, PeImage, ProcessSnapshot, ProcessTrait, TebProof, TebWidth,
};

use super::budget::ValidatedLimits;
use super::report::ProcessContext;
use super::{Outcome, Place, Refusal, Request, admit, run_in};
use crate::cancel::Cancel;
use crate::pe::Inner;
use crate::{HeapWalk, Image};

/// What a dump run needs beside the call.
#[derive(Debug, Clone, Default)]
pub struct DumpRun {
    /// The thread whose TEB the guest sees; `None` takes the first thread
    /// whose TEB rdex proves in the call's world.
    pub thread: Option<u32>,
    /// The dump's heaps (`Image::dump_heaps`, cached by the caller). `None`:
    /// the image walks them on its first run and keeps the answer; a dump
    /// the walk cannot read (a folder) runs without them, and the heap API
    /// refuses the dump's own handles.
    pub heaps: Option<Arc<DumpHeaps>>,
    /// Stop at an import no model answers, as on a PE alone. Off by
    /// default: the call runs the dump's own code, the target the import
    /// slot held when the process was dumped (calls `captured`).
    pub stop_at_unmodelled: bool,
}

/// Run one function of `image`, a minidump or a dump folder, in the dump's
/// process. A raw region has no process and is refused.
pub fn run_dump_with_limits(
    image: &Image,
    dump: DumpRun,
    request: Request,
    limits: ValidatedLimits,
    cancel: Option<CancelProbe>,
) -> Result<Outcome, Refusal> {
    admit(&request, limits, cancel.as_ref())?;
    let snapshot = image.process_snapshot()?;
    let world = if image.bits() == 64 { TebWidth::Bits64 } else { TebWidth::Bits32 };
    // A thread view proves the TEB; the call source binds the same thread's
    // TEB and memory, so they cannot be mismatched.
    let open = |id: u32| {
        let (teb, _) =
            snapshot.thread_memory(id, world, OriginSet::CURRENT).map_err(|e| e.to_string())?;
        let source =
            snapshot.call_source(id, world, OriginSet::CURRENT).map_err(|e| e.to_string())?;
        Ok::<_, String>((source, teb))
    };
    let (source, teb) = match dump.thread {
        Some(thread) => open(thread).map_err(|why| Refusal::ThreadRefused { thread, why })?,
        None => snapshot
            .threads()
            .iter()
            .filter(|t| t.teb.is_some())
            .find_map(|t| open(t.id).ok())
            .ok_or(Refusal::NoProvenThread)?,
    };
    let module =
        image.module_at(request.entry).ok_or(Refusal::EntryOutsideModules { va: request.entry })?;
    let module_base = module.base;
    let memory = source.create_memory().map_err(|_| Refusal::EnvironmentSetup)?;
    let pe = PeImage::from_mapped_memory(&*memory, module_base)
        .map_err(|_| Refusal::ModuleHeaders { base: module_base })?;
    drop(memory);
    // The walk costs seconds on a large dump: after the cheap refusals.
    let heaps = match dump.heaps {
        Some(heaps) => Some(heaps),
        None => image.run_heaps(cancel.as_ref())?,
    };
    let heap_count = heaps.as_ref().map_or(0, |h| h.heaps.len() as u64);
    let place = Place {
        process: &source,
        image: &pe,
        heaps,
        run_captured: !dump.stop_at_unmodelled,
        vm_counters: image.vm_counters(),
        process_context: Some(ProcessContext {
            thread: teb.thread_id,
            teb: teb.address,
            teb_proof: proof_name(teb.proof),
            module_base,
            heaps: heap_count,
        }),
    };
    run_in(place, request, limits, cancel)
}

/// Stable name of a TEB proof, as the report shows it.
fn proof_name(proof: TebProof) -> &'static str {
    match proof {
        TebProof::Listed => "listed",
        TebProof::Wow64Sibling { .. } => "wow64_sibling",
        TebProof::ListedWidthProvenByOtherThreads { .. } => "listed_width_proven_by_other_threads",
        TebProof::DeclaredByProducer => "declared_by_producer",
        TebProof::Unverified => "unverified",
        _ => "unrecognised",
    }
}

impl Image {
    /// The dump's process as rdex sees it, for a run in its context. A PE is
    /// [`Refusal::NotADump`]; a raw region has no process.
    pub(crate) fn process_snapshot(&self) -> Result<ProcessSnapshot, Refusal> {
        let Inner::Dump(dump) = &self.inner else { return Err(Refusal::NotADump) };
        if let Some(snapshot) = dump.process.get() {
            return Ok(snapshot.clone());
        }
        let loader = dump.loader().ok_or(Refusal::NoProcess)?;
        let snapshot =
            loader.snapshot(loader.disk_images()).map_err(|_| Refusal::EnvironmentSetup)?;
        Ok(dump.process.get_or_init(|| snapshot).clone())
    }

    /// The process's memory counters the minidump's writer recorded
    /// (`ProcessVmCountersStream`); `None` for a dump without them or a
    /// dump folder.
    fn vm_counters(&self) -> Option<rdex::facts::ProcessVmCounters> {
        let Inner::Dump(dump) = &self.inner else { return None };
        dump.loader()?.process_vm_counters()
    }

    /// The dump's heaps for runs whose caller gave none: walked once and
    /// kept. A cancelled walk keeps nothing.
    fn run_heaps(&self, cancel: Option<&CancelProbe>) -> Result<Option<Arc<DumpHeaps>>, Refusal> {
        let Inner::Dump(dump) = &self.inner else { return Ok(None) };
        if let Some(heaps) = dump.run_heaps.get() {
            return Ok(heaps.clone());
        }
        let stop = cancel.map_or_else(Cancel::none, |probe| Cancel::with_probe(Arc::clone(probe)));
        let heaps = match self.dump_heaps(&stop).map_err(|_| Refusal::Cancelled)? {
            HeapWalk::Walked(heaps) => Some(heaps),
            HeapWalk::NotADump | HeapWalk::Unavailable(_) => None,
        };
        Ok(dump.run_heaps.get_or_init(|| heaps).clone())
    }
}
