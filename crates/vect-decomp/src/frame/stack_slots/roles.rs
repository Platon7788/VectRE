//! What each slot is to an indexed object's walk ([`reach()`]): a wall, a
//! save, data, array bytes, a call's proven stack argument, or a slot no
//! proof settles ([`Role::Doubt`]).
//!
//! Conservative by construction: a slot named by an exact address and
//! written, never read, that lies in some call's argument area
//! ([`argument_area`]) may be that call's argument or a local the area
//! takes in. It is data only when every such call is proven not to take it,
//! an argument only when one call is proven to, and otherwise a doubt — the
//! object is [`IndexedObject::doubtful`] and the printer refuses, instead of
//! guessing a role and printing C that loses an argument or a local.
use std::collections::BTreeMap;

use super::*;

/// The role of a slot in an indexed object's walk ([`reach()`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    /// The return address or the /GS cookie: no object runs past it.
    Wall,
    /// A callee-saved register's save ([`Building::save`]).
    Save,
    /// Named by an exact address and proven no call's argument: read at an
    /// exact address, outside every call's argument area, or beyond the
    /// arguments of every call whose area holds it.
    Data,
    /// Named only by indexed or possible accesses: bytes of the array.
    Bytes,
    /// A call's stack argument, proven: every exact write is a `push`, and
    /// some call after it in its block is proven to take the slot — it lies
    /// within the bytes the call removes ([`exact_args`]). The call may be a
    /// later one than the push's own (MSVC pushes the next call's argument
    /// before this cleanup; a deferred cleanup frees two calls' arguments).
    /// No C object holds it.
    Arg,
    /// Maybe a call's argument, maybe a local: nothing tells.
    Doubt,
}

/// The argument area of the calls whose area starts at one offset (the
/// same SP at the call): its end, where the run of written positions from
/// its start ends ([`run_end`]), and the most argument bytes any of the
/// calls is proven to take — `None` if one of them has no proof.
struct Window {
    end: i64,
    run_end: i64,
    exact: Option<i64>,
    /// The calls (by index in `calls`), ascending.
    calls: Vec<usize>,
}

/// x86: the bytes the call is proven to take as arguments. The callee's
/// `ret N` removes exactly them — a caller's `add esp, N` after it is the
/// caller's own (a teardown, a deferred cleanup). Otherwise the caller's
/// `add esp, N` right after the call, unless the frame's teardown may be
/// merged into it ([`super::super::calls::teardown_cleanups`]). Win64 writes
/// its arguments like its locals, and nothing counts them.
fn exact_args(c: &CallSite, abi: &Abi, teardown: &[u64]) -> Option<i64> {
    if abi.bits != 32 {
        return None;
    }
    match (c.purge, c.cleanup) {
        (p, _) if p > 0 => Some(i64::from(p)),
        (_, n) if n > 0 && teardown.binary_search(&c.at).is_err() => Some(i64::from(n)),
        _ => None,
    }
}

/// Where the run of written argument positions from `start` ends: the first
/// position (`[start + ptr·i]`) no slot written at an exact address
/// overlaps, or one a save or a wall overlaps. A callee reads its arguments
/// from positions its caller wrote — by a `push` or a `mov` to the exact
/// place, never through an index — so a slot at or above the run's end is
/// no argument of a call at `start`.
fn run_end(building: &[Building], start: i64, end: i64, ptr: i64) -> i64 {
    let mut p = start;
    while p < end {
        let next = p.saturating_add(ptr);
        let from = building.partition_point(|b| b.end() <= p);
        let to = building.partition_point(|b| b.slot.offset < next);
        let over = &building[from..to.max(from)];
        let stop = over.is_empty()
            || over.iter().any(|b| {
                b.save() || matches!(b.slot.kind, SlotKind::Cookie | SlotKind::ReturnAddress)
            })
            || over.iter().all(|b| b.known_stored.is_empty());
        if stop {
            return p;
        }
        p = next;
    }
    end
}

/// The role of every slot of `building` ([`Role`]). `call_block`: the SSA
/// block of each call (by index in `calls`); `teardown`: the calls whose
/// cleanup proves nothing ([`super::super::calls::teardown_cleanups`]).
pub(super) fn roles(
    building: &mut [Building],
    calls: &[CallSite],
    call_block: &[usize],
    abi: &Abi,
    escapes: &[Rel],
    teardown: &[u64],
) {
    let ptr = i64::from(abi.ptr);
    let exact: Vec<Option<i64>> = calls.iter().map(|c| exact_args(c, abi, teardown)).collect();
    let mut windows: BTreeMap<i64, Window> = BTreeMap::new();
    for (c, call) in calls.iter().enumerate() {
        let area = argument_area(call, abi, escapes);
        if area.is_empty() {
            continue;
        }
        let w = windows.entry(area.start).or_insert_with(|| Window {
            end: area.end,
            run_end: run_end(building, area.start, area.end, ptr),
            exact: Some(0),
            calls: Vec::new(),
        });
        w.exact = w.exact.zip(exact[c]).map(|(x, y)| x.max(y));
        w.calls.push(c);
    }
    // The call `c` at `start` is proven to take `b`, written for the call
    // `o` (its first call after the write, in its block): `c` is `o` or a
    // later call of that block, and `b` lies within its proven bytes.
    let takes = |b: &Building, o: usize, (start, c): (i64, usize)| {
        let Some(a) = exact[c] else { return false };
        let rel = b.slot.offset - start;
        call_block[c] == call_block[o]
            && c >= o
            && rel >= 0
            && rel % ptr == 0
            && rel.saturating_add(i64::from(b.slot.size)) <= a
    };
    for b in building.iter_mut() {
        b.role = if matches!(b.slot.kind, SlotKind::Cookie | SlotKind::ReturnAddress) {
            Role::Wall
        } else if b.save() {
            Role::Save
        } else if !b.known {
            Role::Bytes
        } else if b.known_reads > 0 || b.known_stored.is_empty() {
            Role::Data
        } else {
            let (o, end) = (b.slot.offset, b.end());
            let over: Vec<(i64, &Window)> = windows
                .range(o.saturating_sub(8 * ptr).saturating_add(1)..end)
                .filter(|(_, w)| w.end > o)
                .map(|(&start, w)| (start, w))
                .collect();
            let beyond = |&(start, w): &(i64, &Window)| {
                o >= w.run_end || w.exact.is_some_and(|a| o >= start.saturating_add(a))
            };
            let pushed = abi.bits == 32 && b.pushed && !b.unowned && !b.owners.is_empty();
            if over.iter().all(beyond) {
                Role::Data
            } else if pushed
                && b.owners.iter().all(|&own| {
                    over.iter()
                        .any(|&(start, w)| w.calls.iter().any(|&c| takes(b, own, (start, c))))
                })
            {
                Role::Arg
            } else {
                Role::Doubt
            }
        };
    }
}
