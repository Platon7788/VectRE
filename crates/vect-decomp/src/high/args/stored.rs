//! Reaching stores of outgoing stack arguments.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(in super::super) fn operand_at_place(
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
/// of each predecessor, as a φ's edge writes are (`Builder::merged_arg`).
#[allow(clippy::too_many_arguments)]
pub(in super::super) fn merged_at_place(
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

/// The store of an outgoing stack argument leaving each predecessor of
/// block `bi`, when they differ: x86 `f(c ? 1 : 2)` compiled as a `push` on
/// each branch before one `call`. The ops of `bi` before `oi` leave the slot
/// alone, and every predecessor has its own unique store ([`stored_at`],
/// with the same rules for aliases and crossed calls); at least two of them
/// differ (one store on every path is [`operand_at_place`]'s answer).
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
    let block = ssa.blocks.get(bi)?;
    if size == 0 || block.id == ssa.entry || block.preds.len() < 2 {
        return None;
    }
    let (slot, private) = frame_slot(ssa, frame, abi, sites, offset, size);
    let crossable = |at: u64| private && passing::above_arguments(frame, abi, sites, at, offset);
    if !matches!(scan_block(ssa, frame, block, oi, slot, private, &crossable, meter), Scan::Clear) {
        return None;
    }
    let mut out: Vec<(usize, Operand)> = Vec::new();
    for &pred in &block.preds {
        let p = pred.index();
        if p == bi || out.iter().any(|&(q, _)| q == p) {
            continue;
        }
        let end = ssa.blocks.get(p)?.ops.len();
        let value = stored_at(ssa, frame, p, end, slot, private, &crossable, meter)?;
        out.push((p, value));
    }
    let first = out.first()?.1;
    out.iter().any(|&(_, v)| v != first).then_some(out)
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
/// argument is ([`super::Builder::register_word`]). Unknown aliases
/// and loops remain unresolved; the bounded walk never assumes a zero. A call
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
    if slot.size == 0 {
        return None;
    }
    let mut pending = vec![(bi, oi, false)];
    let mut active = HashSet::new();
    let mut proven = HashSet::new();
    let mut result = None;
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
            return None;
        }
        let block = ssa.blocks.get(bi)?;
        let found = match scan_block(ssa, frame, block, oi, slot, private, crossable, meter) {
            Scan::Found(value) => Some(value),
            Scan::Clear => None,
            Scan::Blocked => return None,
        };
        if let Some(value) = found {
            if result.is_some_and(|old| old != value) {
                return None;
            }
            result = Some(value);
            active.remove(&(bi, oi));
            proven.insert((bi, oi));
        } else {
            if block.id == ssa.entry || block.preds.is_empty() {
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
    result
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
        let width = match value {
            Operand::Value(v) => match ssa.values.get(v.index()) {
                Some(v) => v.size,
                None => return Scan::Blocked,
            },
            Operand::Const { size, .. } => size,
        };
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
