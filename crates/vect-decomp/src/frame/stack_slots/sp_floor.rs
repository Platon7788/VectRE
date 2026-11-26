//! x86: the SP before each frame access, from entry — the floor of an
//! indexed object ([`super::reach::Reach::floor`]). No C object lies below
//! it: Windows (and the x86 SysV ABI) keeps nothing live under the stack
//! pointer — an exception, an APC or a debugger may overwrite it — so the
//! bytes there are no element of any array, only what earlier calls were
//! passed (popped since) or what later ones will be.
//!
//! Each value is a lower bound of the SP on every path, so a floor only
//! ever lets the walk go further down than the machine could: exact where
//! the block names its SP on entry (a φ, or the version its first SP use
//! reads from another block), otherwise the lowest SP any predecessor
//! leaves; then each SP write of the block. `None` — not known.
use super::*;

/// What a block says of its own SP: on entry, exactly (`Some`: a φ or the
/// version its first SP use reads from another block, before any SP write
/// of its own; the inner `None` — that version's offset is not known), and
/// on exit after its last SP write (`Some` likewise).
struct Local {
    entry: Option<Option<i64>>,
    exit: Option<Option<i64>>,
}

fn local(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    bi: usize,
) -> Local {
    let b = &ssa.blocks[bi];
    let is_sp = |v: ValueId| {
        ssa.values.get(v.index()).is_some_and(|d| d.location == Location::Slot(abi.sp))
    };
    let outside =
        |v: ValueId| defs.get(v.index()).copied().flatten().is_none_or(|(db, _)| db != bi);
    let first_write = b.ops.iter().position(|o| writes_sp(ssa, abi, o)).unwrap_or(b.ops.len());
    let live_in = b.phis.iter().map(|p| p.output).find(|&v| is_sp(v)).or_else(|| {
        let upto = (first_write + 1).min(b.ops.len());
        b.ops[..upto].iter().flat_map(|o| &o.inputs).find_map(|i| match *i {
            Operand::Value(v) if is_sp(v) && outside(v) => Some(v),
            _ => None,
        })
    });
    let last_write = b.ops.iter().rev().find(|o| writes_sp(ssa, abi, o));
    Local {
        entry: live_in.map(|v| rel_of(rel, v).known()),
        exit: last_write.map(|o| o.output.and_then(|v| rel_of(rel, v).known())),
    }
}

/// The SP on entry to each block: exact when the block names it
/// ([`Local::entry`]), otherwise the lowest any predecessor leaves — the
/// function's entry counts as one that leaves 0 — by a fixpoint from "not
/// yet seen"; unknown if any predecessor's is.
///
/// A worklist over successors: a block is evaluated again only when a
/// predecessor's exit went down. Every value only goes down (to another
/// block's exit or to "not known"), so the fixpoint is the same in any
/// order. Swept in block (address) order instead, a chain of blocks each
/// jumping back to the one before moved one block a sweep — quadratic in
/// the blocks, unmetered (`jmp L_n`, `L_i: jmp L_(i-1)`). Each evaluation
/// is charged to the frame's `meter`; out of budget, the caller has no
/// floor (`None`: no object is bounded below, the safe answer).
pub(super) fn sp_entries(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    meter: &mut Meter,
) -> Result<Vec<Option<i64>>, Exhausted> {
    let n = ssa.blocks.len();
    // `None` — not yet seen; `Some(None)` — not known.
    let locals: Vec<Local> = (0..n).map(|bi| local(ssa, abi, rel, defs, bi)).collect();
    let mut entry: Vec<Option<Option<i64>>> = locals.iter().map(|l| l.entry).collect();
    let start = ssa.entry.index();
    let exit = |entry: &[Option<Option<i64>>], bi: usize| locals[bi].exit.or(entry[bi]);
    // Successors by the predecessor lists the evaluation reads.
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        meter.spend_ops(1 + b.preds.len() as u64)?;
        for p in &b.preds {
            if let Some(s) = succs.get_mut(p.index()) {
                s.push(bi);
            }
        }
    }
    let mut queued: Vec<bool> = locals.iter().map(|l| l.entry.is_none()).collect();
    let mut work: std::collections::VecDeque<usize> = (0..n).filter(|&bi| queued[bi]).collect();
    while let Some(bi) = work.pop_front() {
        queued[bi] = false;
        let b = &ssa.blocks[bi];
        meter.spend_ops(1 + b.preds.len() as u64)?;
        // Predecessors not yet seen wait; "not known" absorbs.
        let mut met: Option<Option<i64>> = (bi == start).then_some(Some(0));
        for p in &b.preds {
            let Some(x) = exit(&entry, p.index()) else { continue };
            met = Some(match met {
                None => x,
                Some(a) => a.zip(x).map(|(a, x)| a.min(x)),
            });
        }
        let met = if b.preds.is_empty() && bi != start { Some(None) } else { met };
        if met.is_none() || met == entry[bi] {
            continue;
        }
        entry[bi] = met;
        // A block with an SP write of its own leaves the same exit.
        if locals[bi].exit.is_some() {
            continue;
        }
        for &s in &succs[bi] {
            if locals[s].entry.is_none() && !queued[s] {
                queued[s] = true;
                work.push_back(s);
            }
        }
    }
    Ok(entry.into_iter().map(Option::flatten).collect())
}

/// The SP before each op of block `bi`, from `entry` (its entry, from
/// [`sp_entries`]): each SP write sets it.
pub(super) fn sp_before(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    bi: usize,
    entry: Option<i64>,
) -> Vec<Option<i64>> {
    let b = &ssa.blocks[bi];
    let mut cur = entry;
    let mut out = Vec::with_capacity(b.ops.len());
    for o in &b.ops {
        out.push(cur);
        if writes_sp(ssa, abi, o) {
            cur = o.output.and_then(|v| rel_of(rel, v).known());
        }
    }
    out
}
