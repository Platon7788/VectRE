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
    /// Below `base` the object met a slot a call may take as a stack
    /// argument, but nothing proves it does (Win64, or no bytes removed after
    /// the x86 call): an argument is skipped, a local in the window is a
    /// byte the access may read. The printer refuses.
    pub doubtful: bool,
}

/// The call `c` may take the slot `(offset, size, every write is a push)`
/// as a stack argument: it lies in the call's argument area
/// ([`argument_area`]) at a position (`[sp + shadow + ptr·i]`), no wider than
/// the position or (x86) a whole number of them (a pushed `double`).
/// `Some(proven)`, `None` — no argument.
///
/// On x86 an argument is pushed: a slot written otherwise (`mov [esp+4],
/// x`, `mov [esp], x` over `sub esp` — a local as often, the frame's bytes
/// a teardown `add esp, N` removes) is counted a local. It is proven
/// within the bytes removed right after the call (`add esp, N` or `ret N`,
/// as `high::args` `placed_by_call`), no argument beyond them, and only fits
/// the window when none are removed. Win64 writes its arguments like its
/// locals (`mov [rsp+20h], r8d`), and nothing bounds them: it only fits.
pub(super) fn takes(
    c: &CallSite,
    abi: &Abi,
    escapes: &[Rel],
    (offset, size, pushed): (i64, u32, bool),
) -> Option<bool> {
    let area = argument_area(c, abi, escapes);
    let ptr = i64::from(abi.ptr);
    let rel = offset.checked_sub(area.start)?;
    let size = i64::from(size);
    let x86 = abi.bits == 32;
    if !area.contains(&offset) || rel % ptr != 0 || (size > ptr && !(x86 && size % ptr == 0)) {
        return None;
    }
    let removed = i64::from(c.cleanup.max(c.purge));
    match removed {
        _ if !x86 => Some(false),
        _ if !pushed => None,
        0 => Some(false),
        _ if rel.saturating_add(size) <= removed => Some(true),
        _ => None,
    }
}

/// An `Indexed(k)` access (`[esp+ecx*4+k]`) touches an unknown element of
/// the object at `k`: each slot it may reach counts it as a read or a write
/// and is `reached`, so none of them looks unread (`Outgoing`, a dead store,
/// a tail call's argument) or exactly written. `indexed`: `(k, write, the
/// index is proven non-negative)`. Whether any slot changed, and the object
/// of each `k` ([`IndexedObject`], by ascending `k`).
///
/// Regions: the locals below the return address (0); in a realigned frame
/// the aligned region up to its end `a = base - align` inclusive — the
/// aligned SP itself is `Known(a)`, one past its top array, as the printer
/// counts it (`c_print` `var_stack_offset`) — and the entry region above
/// `a`; the incoming arguments, with no top.
///
/// Above `k`, up to the region's top. A `Cookie` or the return address ends
/// the object; so does a save slot above a slot of data ([`Building::data`]):
/// no array runs past a callee-saved save or the /GS cookie above it. Saves
/// before the first data slot do not: MSVC x86 /O2 pushes callee-saved
/// registers after `sub esp, N`, below the locals, and folds a negative
/// displacement into the base (`buf[i-2]` is `[esp+ecx*4]`), so `k` lies in
/// or under the save area and the array above it. A slot written only for a
/// call ([`Building::call_written`], a pushed argument under the saves:
/// `f(a, buf[i-5])`) is no data either; before the first data slot one a
/// call is proven to take as its argument is skipped, not reached, and
/// stays the argument.
///
/// Below `k`, unless the index is proven non-negative ([`index_sign`]):
/// down to the region's bottom, stopping at a save, a cookie or the return
/// address. A slot a call takes as its argument ([`takes`]) is skipped — no
/// C object holds the callee's arguments; one not proven so makes the object
/// [`IndexedObject::doubtful`].
pub(super) fn reach(
    building: &mut [Building],
    indexed: &[(i64, bool, bool)],
    realign: Option<&Realign>,
) -> (bool, Vec<IndexedObject>) {
    let mut changed = false;
    let mut objects: BTreeMap<i64, IndexedObject> = BTreeMap::new();
    let aligned_end = realign.map(|r| r.base - r.align);
    for &(k, write, above_only) in indexed {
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
        let first = building.partition_point(|b| b.slot.offset <= k);
        let own = first.checked_sub(1);
        let mut seen = own.is_some_and(|i| building[i].data());
        let mut top = (hi != i64::MAX).then_some(hi);
        for b in &mut building[first..] {
            if b.slot.offset >= hi {
                break;
            }
            let wall = matches!(b.slot.kind, SlotKind::Cookie | SlotKind::ReturnAddress);
            if wall || (seen && b.save()) {
                top = Some(b.slot.offset);
                break;
            }
            if b.save() || (!seen && b.arg == Some(true)) {
                continue;
            }
            mark(b);
            seen |= b.data();
        }
        let (mut low, mut doubtful) = (k, false);
        if !above_only {
            low = own.map_or(k, |i| building[i].slot.offset.min(k));
            for b in building[..own.unwrap_or(0)].iter_mut().rev() {
                if b.slot.offset < lo
                    || b.save()
                    || matches!(b.slot.kind, SlotKind::Cookie | SlotKind::ReturnAddress)
                {
                    break;
                }
                if let Some(proven) = b.arg {
                    doubtful |= !proven;
                    continue;
                }
                mark(b);
                low = b.slot.offset;
            }
        }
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
    (changed, objects.into_values().collect())
}
