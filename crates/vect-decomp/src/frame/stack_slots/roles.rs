//! What each slot is to an indexed object's walk ([`reach()`]): a wall, a
//! save, data, array bytes, a call's proven stack argument, or a slot no
//! proof settles ([`Role::Doubt`]).
//!
//! Conservative by construction. A slot named by an exact address and
//! written, never read, may be a call's argument or a local. x86 `push`:
//! an argument only when a callee's `ret N` takes it ([`ret_bytes`]) — the
//! caller's cleanup proves nothing, a teardown or the free of pushed locals
//! may be merged into it (`push 3; push 2; push 1; …; call f; add esp, 10h;
//! pop esi; ret`) — and otherwise a doubt, never data. Any other write
//! (`mov [esp+N]`, Win64): data when every call whose argument area
//! ([`full_area`]) holds it is proven not to take it, otherwise a doubt. A
//! doubt makes the object [`IndexedObject::doubtful`] and the printer
//! refuses, instead of guessing a role and printing C that loses an argument
//! or a local.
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
    /// exact address (a cleanup `pop` is no read), never written at one,
    /// or — not pushed — beyond the arguments of every call whose area holds
    /// it.
    Data,
    /// Named only by indexed or possible accesses: bytes of the array.
    Bytes,
    /// An x86 call's stack argument, proven: every exact write is a `push`,
    /// and for the call each push is made for (its first call after it),
    /// that call or a later one of its block takes the slot — it lies
    /// within the bytes the callee's `ret N` removes ([`ret_bytes`]). The
    /// later one: MSVC pushes the next call's argument before this call. No
    /// C object holds it.
    Arg,
    /// Maybe a call's argument, maybe a local: nothing tells.
    Doubt,
}

/// The argument area of the calls whose area starts at one offset (the
/// same SP at the call): its end, where the run of written positions from
/// its start ends ([`run_end`]), and the most argument bytes any of the
/// calls may take — `None` if one of them has no bound ([`arg_bound`]).
struct Window {
    end: i64,
    run_end: i64,
    bound: Option<i64>,
}

/// x86: the bytes the callee is proven to take as arguments — its `ret N`
/// removes exactly them. Nothing else proves an argument.
fn ret_bytes(c: &CallSite, abi: &Abi) -> Option<i64> {
    (abi.bits == 32 && c.purge > 0).then(|| i64::from(c.purge))
}

/// x86: at most how many argument bytes the call takes — its `ret N`, or
/// else the caller's cleanup after it ([`CallSite::cleanup`]): that frees
/// the arguments and maybe more (a merged teardown), never less. Win64
/// writes its arguments like its locals, and nothing bounds them.
fn arg_bound(c: &CallSite, abi: &Abi) -> Option<i64> {
    match (abi.bits, c.purge, c.cleanup) {
        (32, p, _) if p > 0 => Some(i64::from(p)),
        (32, _, n) if n > 0 => Some(i64::from(n)),
        _ => None,
    }
}

/// Where a call's stack arguments may lie: from its SP (past the shadow
/// space) up to the return address or the lowest escaped address above it
/// ([`argument_area`] without its eight-position cap — a call with ten
/// arguments takes the ninth too). Empty without a known SP or after an
/// escape with a lost offset.
fn full_area(c: &CallSite, abi: &Abi, escapes: &[Rel]) -> std::ops::Range<i64> {
    let Some(x) = c.sp else { return 0..0 };
    let start = x.saturating_add(abi.shadow);
    let mut area = start..0.max(start);
    for e in escapes {
        match *e {
            Rel::Known(k) | Rel::Indexed(k) if area.contains(&k) => area.end = k,
            Rel::Lost => area.end = area.start,
            _ => {}
        }
    }
    area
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
/// block of each call (by index in `calls`; the calls of one block are
/// consecutive, in order).
pub(super) fn roles(
    building: &mut [Building],
    calls: &[CallSite],
    call_block: &[usize],
    abi: &Abi,
    escapes: &[Rel],
) {
    let ptr = i64::from(abi.ptr);
    let areas: Vec<std::ops::Range<i64>> =
        calls.iter().map(|c| full_area(c, abi, escapes)).collect();
    let mut windows: BTreeMap<i64, Window> = BTreeMap::new();
    for (c, area) in calls.iter().zip(&areas) {
        if area.is_empty() {
            continue;
        }
        let w = windows.entry(area.start).or_insert_with(|| Window {
            end: area.end,
            run_end: run_end(building, area.start, area.end, ptr),
            bound: Some(0),
        });
        w.bound = w.bound.zip(arg_bound(c, abi)).map(|(x, y)| x.max(y));
    }
    let longest = windows.iter().map(|(&s, w)| w.end.saturating_sub(s)).max().unwrap_or(0);
    // The call `c` is proven to take `b`: its `ret N` bytes hold the slot.
    let takes = |b: &Building, c: usize| {
        let (Some(n), area) = (ret_bytes(&calls[c], abi), &areas[c]) else { return false };
        let rel = b.slot.offset - area.start;
        rel >= 0
            && rel % ptr == 0
            && rel.saturating_add(i64::from(b.slot.size)) <= n
            && b.end() <= area.end
    };
    // ... by the call `o` its push is made for, or a later call of the block.
    let taken_after = |b: &Building, o: usize| {
        (o..calls.len()).take_while(|&c| call_block[c] == call_block[o]).any(|c| takes(b, c))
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
        } else if abi.bits == 32 && b.pushed {
            let proven =
                !b.unowned && !b.owners.is_empty() && b.owners.iter().all(|&o| taken_after(b, o));
            if proven { Role::Arg } else { Role::Doubt }
        } else {
            let (o, end) = (b.slot.offset, b.end());
            let beyond = |(&start, w): (&i64, &Window)| {
                w.end <= o
                    || o >= w.run_end
                    || w.bound.is_some_and(|a| o >= start.saturating_add(a))
            };
            let from = o.saturating_sub(longest).saturating_add(1);
            if windows.range(from..end).all(beyond) { Role::Data } else { Role::Doubt }
        };
    }
}
