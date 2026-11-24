//! A frame access through an address moved by an unknown amount
//! (`[esp+ecx*4+16]`, `buf[i] = x`): its object is the array at the base and
//! the element touched is not known.
//!
//! High keeps such an address folded in the `Load`/`Store`, `(esp + i * 4) +
//! 16`, and the printer spells it `(uintN_t)&slot_of(esp) + i * 4 + 16` — so
//! one C array must hold the printed stack term (`esp`, `ebp`), the base
//! (`esp + 16`, `ebp - 20`) and every byte an element may be. Which bytes
//! those are the frame decided once, slot by slot
//! ([`crate::frame::IndexedObject`] of the base, [`HighFunc::indexed_objects`]):
//! the slots it counted the access in are the bytes of the C array, from the
//! lowest of the term, the base and the object's low end up to its top —
//! every known-offset neighbour in between a byte of the same array, never a
//! separate C scalar keeping a value the store overwrote, or a load bound to
//! a stale one. The two never judge a save, a call's argument or a region
//! differently. Without a real top (an incoming argument, no frame counted
//! from entry, no frame object for the base, a base outside the locals with
//! an index that may be negative, an argument below the base the frame
//! cannot tell from a local) or with the term and the base in different C
//! arrays the extent is not bounded, and the printer refuses
//! ([`memory::declarations`]).
use super::*;
use crate::frame::IndexedObject;

/// An indexed frame access: `(object start, printed stack term, base, the
/// frame's object of the base)`.
pub(in crate::c_print) type Indexed = (i64, i64, i64, Option<IndexedObject>);

/// `addr` as a sum of one proven stack address, constants and at least one
/// other term: `(the stack term's offset, the base — the term plus the
/// constants)`. `None` for any other shape (no stack term, two of them, a
/// stack term subtracted or under another operation — the walk keeps those
/// computed, [`FrameUse::walk`]).
pub(super) fn indexed_base(high: &HighFunc, addr: ExprId, abi: &Abi) -> Option<(i64, i64)> {
    let mut stack = vec![(addr, true)];
    let (mut term, mut acc, mut unknown) = (None, 0i64, false);
    let mut steps = 0usize;
    while let Some((e, plus)) = stack.pop() {
        steps += 1;
        if steps > frame_slots::MAX_CHAIN {
            return None;
        }
        if let Some(k) = stack_address(high, e, abi) {
            if !plus || term.replace(k).is_some() {
                return None;
            }
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { value, .. } => {
                let v = *value as i64;
                acc = if plus { acc.wrapping_add(v) } else { acc.wrapping_sub(v) };
            }
            ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
                stack.extend(args.iter().map(|&a| (a, plus)));
            }
            ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 => {
                stack.push((args[0], plus));
                stack.push((args[1], !plus));
            }
            ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => {
                stack.push((args[0], plus));
            }
            _ => unknown = true,
        }
    }
    let k = term.filter(|_| unknown)?;
    Some((k, wrap(abi, k.wrapping_add(acc))))
}

/// A frame offset in the pointer's width: on x86 `ebp + 4294967280` is
/// `ebp - 16`.
fn wrap(abi: &Abi, k: i64) -> i64 {
    if abi.bits == 32 { i64::from(k as i32) } else { k }
}

impl FrameUse {
    /// A dereferenced address `addr` of `size` bytes that names no slot: an
    /// indexed access ([`indexed_base`]) makes the lowest of its stack term,
    /// its base and its frame object's low end the start of the object
    /// ([`FrameUse::indexed_tops`], [`FrameUse::find`]).
    pub(super) fn indexed_access(&mut self, high: &HighFunc, abi: &Abi, addr: ExprId, size: u16) {
        let Some((term, base)) = indexed_base(high, addr, abi) else { return };
        let object = high.indexed_objects.iter().find(|o| wrap(abi, o.base) == base).copied();
        let low = object.map_or(base, |o| wrap(abi, o.low));
        let start = term.min(base).min(low);
        self.taken.insert(start);
        self.slots.entry(start).and_modify(|s| *s = (*s).max(size)).or_insert(size.max(1));
        self.indexed.push((start, term, base, object));
    }

    /// Each indexed object's top ([`Self::indexed_top`]) merged into
    /// `objects` at the object's start: the higher of two tops, real only if
    /// both are.
    pub(super) fn indexed_tops(
        &self,
        high: &HighFunc,
        abi: &Abi,
        spilled: &BTreeSet<i64>,
        objects: &mut BTreeMap<i64, memory::Top>,
    ) {
        for &(start, term, base, object) in &self.indexed {
            let top = self.indexed_top(high, abi, (term, base), object, spilled);
            let merged = match (objects.get(&start).copied(), top) {
                (None, t) => t,
                (Some(memory::Top::Frame(a)), memory::Top::Frame(b)) => {
                    memory::Top::Frame(a.max(b))
                }
                (Some(a), b) => memory::Top::Extent(a.offset().max(b.offset())),
            };
            objects.insert(start, merged);
        }
    }

    /// The top of the array at an indexed access's `base`: in the locals of a
    /// frame counted from entry and in the aligned region of a realigned one
    /// (at or below [`HighFunc::aligned_end`], where every offset of the
    /// term, the base and the top counts from the aligned SP), the frame
    /// object's top — none without an object — or, when the printed stack
    /// `term` lies at or above it (`ebp` at the save of `ebp`, the top of an
    /// /Od array), past the term's slot within the region: the C pointer
    /// `&slot_of(ebp)` must point into the one array, and the save is a byte
    /// of it the index never reaches. Elsewhere (the home area, incoming
    /// arguments, the entry region of a realigned frame) the top of an
    /// escape ([`escape_tops`]).
    fn indexed_top(
        &self,
        high: &HighFunc,
        abi: &Abi,
        (term, base): (i64, i64),
        object: Option<IndexedObject>,
        spilled: &BTreeSet<i64>,
    ) -> memory::Top {
        let end = match high.aligned_end {
            Some(a) if base <= a => Some(a.saturating_add(1)),
            None if base < 0 && high.frame_top_known => Some(0),
            _ => None,
        };
        if let Some(end) = end {
            let width = self.slots.get(&term).copied().unwrap_or(abi.ptr).max(1);
            let past_term = term.saturating_add(i64::from(width)).min(end);
            return match object.and_then(|o| o.top) {
                Some(top) => memory::Top::Frame(wrap(abi, top).max(past_term)),
                None => memory::Top::Extent(base),
            };
        }
        let bases = BTreeSet::from([base]);
        let tops = escape_tops(high, abi, &bases, &self.saves, &self.slots, spilled);
        tops.get(&base).copied().unwrap_or(memory::Top::Extent(base))
    }

    /// The first indexed access whose object the printed C does not hold
    /// ([`Self::indexed_access`]): the frame has no object for its base or
    /// doubts it ([`IndexedObject::doubtful`]), its object has no real top,
    /// an index that may be negative reaches below a start at or above the
    /// return address, or the stack term, the base and the top are not one C
    /// array.
    pub(super) fn unbounded_index(&self, objects: &BTreeMap<i64, memory::Top>) -> Option<i64> {
        self.indexed.iter().find_map(|&(start, term, base, object)| {
            let bounded = object.is_some_and(|o| !o.doubtful && (o.above_only || start < 0))
                && match objects.get(&start) {
                    Some(&memory::Top::Frame(top)) => {
                        base < top
                            && term < top
                            && self.memory.same_area(&[start, term, base, top - 1])
                    }
                    _ => false,
                };
            (!bounded).then_some(base)
        })
    }
}
