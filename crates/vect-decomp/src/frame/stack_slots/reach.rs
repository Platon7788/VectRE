//! How far an indexed frame access (`Rel::Indexed(k)`, `[esp+ecx*4+k]`)
//! reaches: the slots of its object, each counting it as a read or a write
//! ([`reach()`]), and the object's bounds for the printer
//! ([`IndexedObject`]), which holds the same C array.
use std::collections::BTreeMap;

use super::*;

/// The object of the indexed accesses based at one `k` (step 6): the slots
/// `reach` counted them in. The printer declares one C array over it
/// (`c_print` `indexed`), so the frame and the C agree on every byte an
/// element may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexedObject {
    /// `k` of `Rel::Indexed(k)`.
    pub base: i64,
    /// The lowest byte reached: the lowest slot reached below `base`, the
    /// slot holding `base`, or `base` itself.
    pub low: i64,
    /// One past the highest byte: the save, cookie or return address that
    /// ended the object, or its region's top; `None` — no top (the incoming
    /// arguments).
    pub top: Option<i64>,
    /// Every access at `base` has an index proven non-negative
    /// (`index_sign`): nothing below `base` is reached.
    pub above_only: bool,
    /// The walk met a slot it cannot place (a call may take it as a stack
    /// argument, and nothing proves it does or does not), a
    /// proven argument holding the base is overwritten by an indexed store,
    /// or the object holds nothing but proven arguments: the printer
    /// refuses.
    pub doubtful: bool,
}

/// One `Indexed(k)` access to walk ([`reach()`]).
pub(super) struct Reach {
    /// `k`.
    pub(super) base: i64,
    pub(super) write: bool,
    /// The index is proven non-negative ([`index_sign`]).
    pub(super) above_only: bool,
    /// x86: a lower bound of the SP before the access
    /// ([`super::sp_floor`]).
    pub(super) floor: Option<i64>,
}

/// An `Indexed(k)` access (`[esp+ecx*4+k]`) touches an unknown element of
/// the object at `k`: each slot it may reach counts it as a read or a write
/// and is `reached`, so none of them looks unread (`Outgoing`, a dead store,
/// a tail call's argument) or exactly written. Whether any slot changed,
/// and the object of each `k` ([`IndexedObject`], by ascending `k`).
///
/// Regions: the locals below the return address (0); in a realigned frame
/// the aligned region up to its end `a = base - align` inclusive — the
/// aligned SP itself is `Known(a)`, one past its top array, as the printer
/// counts it (`c_print` `var_stack_offset`) — and the entry region above
/// `a`; the incoming arguments, with no top.
///
/// Each slot met plays its [`Role`]. Above `k`, up to the region's top: a
/// wall ends the object; so does a save above a slot of data — no array
/// runs past a callee-saved save or the /GS cookie above it. Saves before
/// the first slot of data do not: MSVC x86 /O2 pushes callee-saved registers
/// after `sub esp, N`, below the locals, and folds a negative displacement
/// into the base (`buf[i-2]` is `[esp+ecx*4]`), so `k` lies in or under the
/// save area and the array above it. Below `k`, unless the index is proven
/// non-negative ([`index_sign`]): down to the region's bottom, stopping at a
/// save or a wall. Both ways a proven argument (`f(a, buf[i-5])`: pushed
/// under the saves) is skipped, not reached — no C object holds the
/// callee's arguments — and stays the argument; a doubt makes the object
/// [`IndexedObject::doubtful`] and is skipped too.
///
/// x86: a slot wholly below the SP at the access ([`Reach::floor`]) is no
/// byte of the object, both ways: an argument an earlier call was passed
/// (popped since) or one a later call will be (`mov eax, [esp+ecx*4+8];
/// push eax; call f`) — skipped, neither reached nor doubted.
///
/// A proven argument holding `k` (`push 9; mov eax, [esp+ecx*4]`: the base
/// folded onto it) gives back the indexed reads merged into it, so it stays
/// the call's argument; an indexed store into it makes the object doubtful.
/// So does an object that, besides proven arguments at or above `k`, holds
/// no slot of data and reaches no slot: an indexed read of what a callee
/// takes by its `ret N` reads no C object.
pub(super) fn reach(
    building: &mut [Building],
    indexed: &[Reach],
    realign: Option<&Realign>,
) -> (bool, Vec<IndexedObject>) {
    let mut changed = false;
    let mut objects: BTreeMap<i64, IndexedObject> = BTreeMap::new();
    let aligned_end = realign.map(|r| r.base - r.align);
    for &Reach { base: k, write, above_only, floor } in indexed {
        let below = |b: &Building| floor.is_some_and(|f| b.end() <= f);
        let (lo, hi) = match aligned_end {
            Some(a) if k <= a => (i64::MIN, a.saturating_add(1)),
            Some(a) if k < 0 => (a.saturating_add(1), 0),
            Some(a) => (a.saturating_add(1), i64::MAX),
            None if k < 0 => (i64::MIN, 0),
            None => (i64::MIN, i64::MAX),
        };
        let mut mark = |b: &mut Building| {
            b.slot.reached = true;
            if write {
                b.slot.writes += 1;
            } else {
                b.slot.reads += 1;
            }
            changed = true;
        };
        // The slot holding `k` (the access itself is one of its accesses).
        let first = building.partition_point(|b| b.slot.offset <= k);
        let own = first.checked_sub(1).filter(|&i| !below(&building[i]));
        let own_role = own.map(|i| (building[i].role, building[i].indexed_writes));
        let mut seen = matches!(own_role, Some((Role::Data, _)));
        let mut doubtful = matches!(own_role, Some((Role::Doubt, _) | (Role::Arg, 1..)));
        // A proven argument at or above `k` skipped, and some slot held.
        let mut skipped = matches!(own_role, Some((Role::Arg, _)));
        let mut held = seen;
        let mut top = (hi != i64::MAX).then_some(hi);
        for b in &mut building[first..] {
            if b.slot.offset >= hi {
                break;
            }
            if below(b) {
                continue;
            }
            match b.role {
                Role::Wall => {}
                Role::Save if seen => {}
                Role::Save => continue,
                Role::Arg => {
                    skipped = true;
                    continue;
                }
                Role::Doubt => {
                    doubtful = true;
                    continue;
                }
                Role::Data | Role::Bytes => {
                    seen |= b.role == Role::Data;
                    held = true;
                    mark(b);
                    continue;
                }
            }
            top = Some(b.slot.offset);
            break;
        }
        let mut low = k;
        if !above_only {
            low = own.map_or(k, |i| building[i].slot.offset.min(k));
            for b in building[..own.unwrap_or(0)].iter_mut().rev() {
                if b.slot.offset < lo || below(b) {
                    break;
                }
                match b.role {
                    Role::Wall | Role::Save => break,
                    Role::Arg => {}
                    Role::Doubt => doubtful = true,
                    Role::Data | Role::Bytes => {
                        held = true;
                        mark(b);
                        low = b.slot.offset;
                    }
                }
            }
        }
        doubtful |= skipped && !held;
        let o = objects.entry(k).or_insert(IndexedObject {
            base: k,
            low,
            top,
            above_only: true,
            doubtful: false,
        });
        o.low = o.low.min(low);
        o.above_only &= above_only;
        o.doubtful |= doubtful;
    }
    for b in building.iter_mut() {
        if b.role == Role::Arg && b.indexed_writes == 0 && b.indexed_reads > 0 {
            b.slot.reads -= b.indexed_reads;
            b.indexed_reads = 0;
            changed = true;
        }
    }
    (changed, objects.into_values().collect())
}
