//! A frame access through an address moved by an unknown amount
//! (`[esp+ecx*4+16]`, `buf[i] = x`): its object is the array at the base and
//! the element touched is not known.
//!
//! High keeps such an address folded in the `Load`/`Store`, `(esp + i * 4) +
//! 16`, and the printer spells it `(uintN_t)&slot_of(esp) + i * 4 + 16` — so
//! one C array must hold the printed stack term (`esp`, `ebp`), the base
//! (`esp + 16`, `ebp - 20`) and every byte an element may be. Which bytes
//! those are the frame decided once, slot by slot
//! ([`crate::frame::IndexedObject`] of the access, [`HighFunc::indexed_loads`],
//! [`HighFunc::indexed_stores`] — found by the access itself, never by the
//! base the printer sums up, which may fold a constant of the index):
//! the slots it counted the access in are the bytes of the C array, from the
//! lowest of the term, the base and the object's low end up to its top —
//! every known-offset neighbour in between a byte of the same array, never a
//! separate C scalar keeping a value the store overwrote, or a load bound to
//! a stale one. The two never judge a save, a call's argument or a region
//! differently. Without a real top (an incoming argument, no frame counted
//! from entry, no frame object for the access or one that does not hold the
//! printed base, a keyed access whose address the printer cannot sum up, a
//! base outside the locals with
//! an index that may be negative, an argument below the base the frame
//! cannot tell from a local) or with the term and the base in different C
//! arrays the extent is not bounded, and the printer refuses
//! ([`memory::declarations`]).
use super::*;
use crate::frame::IndexedObject;

/// An indexed frame access: `(object start, printed stack term, base, the
/// frame's object of the access)`.
pub(in crate::c_print) type Indexed = (i64, i64, i64, Option<IndexedObject>);

/// Which access an indexed address belongs to: the `Load` expression, or the
/// instruction of the `Store`.
#[derive(Clone, Copy)]
pub(super) enum At {
    Load(ExprId),
    Store(u64),
}

/// The address expression of each load of [`HighFunc::indexed_loads`] and
/// its object, by ascending address id: a pass before printing that copies
/// a load (`return_bits`) keeps its address node, the same value — the
/// same access. An address two objects claim has none ([`object_of`]).
pub(super) fn load_addresses(high: &HighFunc) -> Vec<(usize, Option<IndexedObject>)> {
    let mut out: Vec<(usize, Option<IndexedObject>)> = high
        .indexed_loads
        .iter()
        .filter_map(|&(l, o)| match high.exprs.get(l.index()) {
            Some(ExprKind::Load { addr, .. }) => Some((addr.index(), Some(o))),
            _ => None,
        })
        .collect();
    out.sort_unstable_by_key(|&(a, _)| a);
    out.dedup_by(|b, a| {
        let same = a.0 == b.0;
        if same && a.1 != b.1 {
            a.1 = None;
        }
        same
    });
    out
}

/// The frame's object of the access `at` ([`HighFunc::indexed_loads`],
/// [`HighFunc::indexed_stores`]): a load not listed itself by its address
/// node ([`load_addresses`]); none without an entry, or when the
/// instruction's indexed stores have different objects.
fn object_of(
    high: &HighFunc,
    addrs: &[(usize, Option<IndexedObject>)],
    at: At,
) -> Option<IndexedObject> {
    match at {
        At::Load(e) => {
            let loads = &high.indexed_loads;
            if let Ok(i) = loads.binary_search_by_key(&e.index(), |(l, _)| l.index()) {
                return Some(loads[i].1);
            }
            let Some(ExprKind::Load { addr, .. }) = high.exprs.get(e.index()) else { return None };
            let i = addrs.binary_search_by_key(&addr.index(), |&(a, _)| a).ok()?;
            addrs[i].1
        }
        At::Store(insn) => {
            let stores = &high.indexed_stores;
            let from = stores.partition_point(|&(s, _)| s < insn);
            let mut of = stores[from..].iter().take_while(|&&(s, _)| s == insn).map(|&(_, o)| o);
            let first = of.next()?;
            of.all(|o| o == first).then_some(first)
        }
    }
}

/// Whether the frame keyed the access `at` as indexed ([`object_of`]), with
/// one object or several.
fn keyed(high: &HighFunc, addrs: &[(usize, Option<IndexedObject>)], at: At) -> bool {
    match at {
        At::Load(e) => {
            high.indexed_loads.binary_search_by_key(&e.index(), |(l, _)| l.index()).is_ok()
                || matches!(high.exprs.get(e.index()), Some(ExprKind::Load { addr, .. })
                    if addrs.binary_search_by_key(&addr.index(), |&(a, _)| a).is_ok())
        }
        At::Store(insn) => high.indexed_stores.binary_search_by_key(&insn, |&(s, _)| s).is_ok(),
    }
}

/// `addr` as a sum of one proven stack address, constants and at least one
/// other term: `(the stack term's offset, the base — the term plus the
/// constants)`. A variable of one definition ([`single_defs`]) that is
/// itself such a sum is its value: High keeps an address used twice (`lea
/// edx, [esp+ecx*4+4]` for a load and a store) in a variable. Any other
/// variable is an unknown term, whatever its definition (`v = 0` is an
/// index the C reads at run time). `None` for any other shape (no stack
/// term, two of them, a stack term subtracted or under another operation —
/// the walk keeps those computed, [`FrameUse::walk`]).
pub(super) fn indexed_base(
    high: &HighFunc,
    addr: ExprId,
    abi: &Abi,
    defs: &HashMap<VarId, ExprId>,
) -> Option<(i64, i64)> {
    let mut stack = vec![(addr, true)];
    let (mut term, mut acc, mut unknown) = (None, 0i64, false);
    let mut steps = 0usize;
    let mut resolved: Vec<VarId> = Vec::new();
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
            ExprKind::Var(v)
                if plus
                    && term.is_none()
                    && !resolved.contains(v)
                    && defs.get(v).is_some_and(|&d| {
                        indexed_base(high, d, abi, &HashMap::new()).is_some()
                    }) =>
            {
                resolved.push(*v);
                stack.push((defs[v], plus));
            }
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
    /// A dereferenced address `addr` of `size` bytes that names no slot,
    /// of the access `at`: an indexed access ([`indexed_base`]) makes the
    /// lowest of its stack term, its base and its frame object's low end the
    /// start of the object ([`FrameUse::indexed_tops`], [`FrameUse::find`]).
    /// The object is the frame's for this very access, and only if it holds
    /// the printed base (`low <= base < top`): the frame bounded every byte
    /// the address reaches, however the printer splits a constant between
    /// the base and the index. An access the frame keyed whose address is no
    /// such sum, nor a loop's pointer ([`super::stepped`]), refuses
    /// ([`Self::unbounded_index`]).
    pub(super) fn indexed_access(
        &mut self,
        high: &HighFunc,
        abi: &Abi,
        (addr, size): (ExprId, u16),
        at: At,
    ) {
        let summed = indexed_base(high, addr, abi, &self.defs).or_else(|| {
            let o = object_of(high, &self.indexed_addrs, at)?;
            super::stepped::stepped_pointer(high, abi, &self.var_defs, addr, wrap(abi, o.base))
        });
        let Some((term, base)) = summed else {
            if keyed(high, &self.indexed_addrs, at) && self.unmatched_index.is_none() {
                let object = object_of(high, &self.indexed_addrs, at);
                self.unmatched_index = Some(object.map_or(0, |o| wrap(abi, o.base)));
            }
            return;
        };
        let object = object_of(high, &self.indexed_addrs, at)
            .filter(|o| wrap(abi, o.low) <= base && o.top.is_none_or(|t| base < wrap(abi, t)));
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
    /// ([`Self::indexed_access`]): the frame has no object for the access,
    /// one that does not hold the printed base, keyed one the printer cannot
    /// sum up, or doubts it ([`IndexedObject::doubtful`]), its object has no real top,
    /// an index that may be negative reaches below a start at or above the
    /// return address, or the stack term, the base and the top are not one C
    /// array.
    pub(super) fn unbounded_index(&self, objects: &BTreeMap<i64, memory::Top>) -> Option<i64> {
        if self.unmatched_index.is_some() {
            return self.unmatched_index;
        }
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
