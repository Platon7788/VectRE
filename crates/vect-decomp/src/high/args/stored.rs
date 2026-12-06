//! Reaching stores of outgoing stack arguments.

use super::*;

/// Optional x86 words are this call's own writes. Do not recover one by
/// crossing an earlier call, or from a store outside the preparation block.
pub(in super::super) fn locally_written_word(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    at: u64,
    place: ArgPlace,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> bool {
    let ArgPlace::Frame { offset, size: 4 } = place else { return false };
    let Some((bi, oi)) = sites.call_op(at) else { return false };
    let (slot, private) = frame_slot(ssa, frame, abi, sites, offset, 4);
    matches!(
        scan_block(ssa, frame, &ssa.blocks[bi], oi, slot, private, &|_| false, meter),
        Scan::Found(_)
    )
}

pub(in super::super) enum ReachingArg {
    One(Operand),
    Merged(Vec<(usize, Operand)>),
}

#[allow(clippy::too_many_arguments)]
pub(in super::super) fn reaching_at(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    bi: usize,
    oi: usize,
    place: ArgPlace,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> Option<ReachingArg> {
    operand_at_place(ssa, frame, abi, bi, oi, place, sites, meter).map(ReachingArg::One).or_else(
        || merged_at_place(ssa, frame, abi, bi, oi, place, sites, meter).map(ReachingArg::Merged),
    )
}

/// Reconstruct both words of an x86 eight-byte argument, high word first.
/// For Win64, widen a lone dword only when the upper half has no in-frame
/// store on any incoming path. Publish no reads for a partial pair.
#[allow(clippy::too_many_arguments)]
pub(in super::super) fn reaching_words(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    bi: usize,
    oi: usize,
    place: ArgPlace,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> Option<SmallVec<[(ArgPlace, ReachingArg); 2]>> {
    let ArgPlace::Frame { offset, size: 8 } = place else { return None };
    let offsets = if abi.bits == 32 { &[4, 0][..] } else { &[0] };
    let words: SmallVec<[_; 2]> = offsets
        .iter()
        .map(|&at| {
            let word = ArgPlace::Frame { offset: offset.checked_add(at)?, size: 4 };
            reaching_at(ssa, frame, abi, bi, oi, word, sites, meter).map(|value| (word, value))
        })
        .collect::<Option<_>>()?;
    if abi.bits == 64 {
        // Incoming stack bytes can already have an upper half written by
        // our caller. Entry only proves no in-frame write below the entry SP.
        if offset.checked_add(8)? > 0 {
            return None;
        }
        let is_dword = |v| operand_width(ssa, v) == Some(4);
        let (_, word) = words.first()?;
        let exact = match word {
            ReachingArg::One(v) => is_dword(*v),
            ReachingArg::Merged(values) => values.iter().all(|&(_, v)| is_dword(v)),
        };
        if !exact {
            return None;
        }
        let (upper, private) = frame_slot(ssa, frame, abi, sites, offset.checked_add(4)?, 4);
        let crossable =
            |at: u64| private && passing::above_arguments(frame, abi, sites, at, offset);
        // A newer low write does not clear an older upper write. Scan the
        // upper half independently; an overlapping qword, ambiguous barrier
        // or a path we cannot traverse also invalidates the compatibility case.
        visit_stores(
            ssa,
            frame,
            bi,
            oi,
            upper,
            private,
            &crossable,
            meter,
            Entry::MayBeEmpty,
            |_, _| None,
        )?;
    }
    Some(words)
}

#[allow(clippy::too_many_arguments)]
fn operand_at_place(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    bi: usize,
    oi: usize,
    place: ArgPlace,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> Option<Operand> {
    match place {
        // Several versions (paths joining with no φ: the call reads no
        // register in SSA) are no one operand — [`merged_versions`].
        ArgPlace::Reg(slot) => match reaching_in(sites, ssa, ssa.blocks[bi].id, oi, slot)[..] {
            [v] => Some(Operand::Value(v)),
            _ => None,
        },
        ArgPlace::Frame { offset, size } => {
            let (slot, private) = frame_slot(ssa, frame, abi, sites, offset, size);
            let crossable =
                |at: u64| private && passing::above_arguments(frame, abi, sites, at, offset);
            stored_at(ssa, frame, bi, oi, slot, private, &crossable, meter)
        }
        ArgPlace::Unknown(_) => None,
    }
}

/// The outgoing stack slot at `offset` and whether it is private: wholly
/// below every escaped frame address, so no store through a foreign pointer
/// touches it.
fn frame_slot(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    sites: &SiteCtx,
    offset: i64,
    size: u16,
) -> (Slot, bool) {
    let floor = *sites.escape_floor.get_or_init(|| escape_floor(ssa, frame, abi));
    let private = offset.checked_add(i64::from(size)).is_some_and(|end| end <= floor);
    (Slot { offset, size, word: abi.ptr }, private)
}

/// The value of `place` leaving each predecessor of block `bi`, when paths
/// joining before the call at `oi` set it differently and no one operand
/// reaches it ([`operand_at_place`]): a register ([`merged_versions`]) or an
/// outgoing stack slot ([`stack_merge`]). High writes a variable at the end
/// of each source block, like a φ's edge writes (`Builder::intern_reaching`).
#[allow(clippy::too_many_arguments)]
fn merged_at_place(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    bi: usize,
    oi: usize,
    place: ArgPlace,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> Option<Vec<(usize, Operand)>> {
    match place {
        ArgPlace::Reg(r) => Some(
            merged_versions(ssa, sites, bi, oi, r)?
                .into_iter()
                .map(|(p, v)| (p, Operand::Value(v)))
                .collect(),
        ),
        ArgPlace::Frame { offset, size } => {
            stack_merge(ssa, frame, abi, bi, oi, offset, size, sites, meter)
        }
        ArgPlace::Unknown(_) => None,
    }
}

/// The last stores of an outgoing argument, one per source block, where the
/// incoming paths disagree. Follow clear predecessors through nested joins
/// and use the same all-path, width and barrier proof as the one-value walk.
/// A producer must be at the exit of a distinct source block: it cannot be
/// assigned at the exit of the call block itself, after the consumer.
#[allow(clippy::too_many_arguments)]
fn stack_merge(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    bi: usize,
    oi: usize,
    offset: i64,
    size: u16,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> Option<Vec<(usize, Operand)>> {
    let (slot, private) = frame_slot(ssa, frame, abi, sites, offset, size);
    let crossable = |at: u64| private && passing::above_arguments(frame, abi, sites, at, offset);
    let mut out: Vec<(usize, Operand)> = Vec::new();
    visit_stores(
        ssa,
        frame,
        bi,
        oi,
        slot,
        private,
        &crossable,
        meter,
        Entry::NeedsStore,
        |p, value| {
            if p == bi {
                return None;
            }
            out.push((p, value));
            Some(())
        },
    )?;
    let first = out.first()?.1;
    if out.iter().all(|&(_, v)| v == first) {
        return None;
    }
    out.sort_unstable_by_key(|&(p, _)| p);
    Some(out)
}

/// Ниже какого смещения кадра запись по адресу, не связанному с SP
/// (`Rel::Top`, константа), ничего не задевает: наименьший утёкший адрес
/// ([`crate::frame::frame_escapes`]) — объект от него тянется вверх, а
/// ниже указатель на кадр взять неоткуда (арифметика ниже начала объекта в
/// C не определена). Утечки нет — `i64::MAX`; смещение потеряно (`Lost`) —
/// `i64::MIN`, граница не известна.
fn escape_floor(ssa: &SsaFunc, frame: &Frame, abi: &Abi) -> i64 {
    crate::frame::frame_escapes(ssa, abi, &frame.rel, &frame.choices).iter().fold(
        i64::MAX,
        |m, e| match *e {
            Rel::Known(k) | Rel::Indexed(k) => m.min(k),
            _ => i64::MIN,
        },
    )
}

/// An outgoing stack argument: its offset, the bytes the callee reads, and
/// the stack word it sits in.
#[derive(Clone, Copy)]
struct Slot {
    offset: i64,
    size: u16,
    word: u16,
}

/// Every predecessor must provide the same store of the argument: of its
/// own width, or of the whole stack word starting at it — a narrow parameter
/// passed in a word (`push 0` for a `char`), whose low bytes the callee reads
/// on a little-endian stack; the argument is that word, as a register
/// argument is ([`super::Builder::register_word`]). A clear loop adds no
/// store of its own: every path leaving it backwards still needs a proved
/// store. Unknown aliases stay unresolved; the walk never assumes a zero. A call
/// is crossed only when `crossable` proves it cannot reach the slot: no
/// escaped frame address covers it and it lies above the call's arguments
/// (x86: the early push of the next call's argument before a cleanup).
#[allow(clippy::too_many_arguments)]
fn stored_at(
    ssa: &SsaFunc,
    frame: &Frame,
    bi: usize,
    oi: usize,
    slot: Slot,
    private: bool,
    crossable: &dyn Fn(u64) -> bool,
    meter: &mut Meter,
) -> Option<Operand> {
    let mut result = None;
    visit_stores(
        ssa,
        frame,
        bi,
        oi,
        slot,
        private,
        crossable,
        meter,
        Entry::NeedsStore,
        |_, value| {
            if result.is_some_and(|old| old != value) {
                return None;
            }
            result = Some(value);
            Some(())
        },
    )?;
    result
}

/// Visit each last-store frontier. The consumer may reject a frontier (e.g.
/// a conflicting value); running out of proof on any path rejects the walk.
/// An upper-half absence proof permits entry, but not an opaque call or
/// memory barrier: a failed crossability check is not a storage boundary.
#[allow(clippy::too_many_arguments)]
fn visit_stores(
    ssa: &SsaFunc,
    frame: &Frame,
    bi: usize,
    oi: usize,
    slot: Slot,
    private: bool,
    crossable: &dyn Fn(u64) -> bool,
    meter: &mut Meter,
    entry: Entry,
    mut on_store: impl FnMut(usize, Operand) -> Option<()>,
) -> Option<()> {
    if slot.size == 0 {
        return None;
    }
    let mut pending = vec![(bi, oi, false)];
    let mut active = HashSet::new();
    let mut proven = HashSet::new();
    while let Some((bi, oi, finish)) = pending.pop() {
        meter.spend_ops(1).ok()?;
        if finish {
            active.remove(&(bi, oi));
            proven.insert((bi, oi));
            continue;
        }
        if proven.contains(&(bi, oi)) {
            continue;
        }
        if !active.insert((bi, oi)) {
            // The first visit is already checking all predecessor paths.
            // Closing a clear cycle contributes no value; its other paths
            // must still find a store (and agree with every other store).
            continue;
        }
        let block = ssa.blocks.get(bi)?;
        let found = match scan_block(ssa, frame, block, oi, slot, private, crossable, meter) {
            Scan::Found(value) => Some(value),
            Scan::Clear => None,
            Scan::Blocked => return None,
        };
        if let Some(value) = found {
            on_store(bi, value)?;
            active.remove(&(bi, oi));
            proven.insert((bi, oi));
        } else {
            if block.id == ssa.entry && matches!(entry, Entry::NeedsStore)
                || block.preds.is_empty() && block.id != ssa.entry
            {
                return None;
            }
            pending.push((bi, oi, true));
            for pred in &block.preds {
                let mut index = None;
                for (candidate, block) in ssa.blocks.iter().enumerate() {
                    meter.spend_ops(1).ok()?;
                    if block.id == *pred {
                        index = Some(candidate);
                        break;
                    }
                }
                let index = index?;
                pending.push((index, ssa.blocks[index].ops.len(), false));
            }
        }
    }
    Some(())
}

#[derive(Clone, Copy)]
enum Entry {
    NeedsStore,
    MayBeEmpty,
}

fn operand_width(ssa: &SsaFunc, value: Operand) -> Option<u16> {
    match value {
        Operand::Value(v) => ssa.values.get(v.index()).map(|v| v.size),
        Operand::Const { size, .. } => Some(size),
    }
}

/// What the ops of `block` before `oi` say about `slot`, read backwards.
enum Scan {
    /// The last store covering the slot, of an accepted width ([`stored_at`]).
    Found(Operand),
    /// Nothing touches the slot: the answer is in the predecessors.
    Clear,
    /// An alias, a barrier or a partial store: no answer.
    Blocked,
}

#[allow(clippy::too_many_arguments)]
fn scan_block(
    ssa: &SsaFunc,
    frame: &Frame,
    block: &vect_ir::SsaBlock,
    oi: usize,
    slot: Slot,
    private: bool,
    crossable: &dyn Fn(u64) -> bool,
    meter: &mut Meter,
) -> Scan {
    let Slot { offset, size, word } = slot;
    let Some(end) = offset.checked_add(i64::from(size)) else { return Scan::Blocked };
    let Some(ops) = block.ops.get(..oi) else { return Scan::Blocked };
    for op in ops.iter().rev() {
        if meter.spend_ops(1).is_err() {
            return Scan::Blocked;
        }
        if matches!(op.code, OpCode::Call | OpCode::CallInd) && crossable(op.addr) {
            continue;
        }
        if matches!(op.code, OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_))
            && !crate::precision::computes_float(op.code)
        {
            return Scan::Blocked;
        }
        if op.code != OpCode::Store {
            continue;
        }
        let address = match op.inputs.first() {
            Some(Operand::Value(v)) => match frame.rel.get(v.index()) {
                Some(Rel::Known(k)) => *k,
                // Не от SP, и адрес кадра не утекал — не наш слот.
                Some(Rel::Top) if private => continue,
                _ => return Scan::Blocked,
            },
            // Absolute stores cannot be proven disjoint from the stack —
            // unless no frame address ever escaped.
            Some(Operand::Const { .. }) if private => continue,
            _ => return Scan::Blocked,
        };
        let Some(&value) = op.inputs.get(1) else { return Scan::Blocked };
        let Some(width) = operand_width(ssa, value) else { return Scan::Blocked };
        let Some(stored_end) = address.checked_add(i64::from(width)) else {
            return Scan::Blocked;
        };
        if address < end && offset < stored_end {
            if address != offset || (width != size && (width < size || width > word)) {
                return Scan::Blocked;
            }
            return Scan::Found(value);
        }
    }
    Scan::Clear
}
