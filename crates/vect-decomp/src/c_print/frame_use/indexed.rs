//! A frame access through an address moved by an unknown amount
//! (`[esp+ecx*4+16]`, `buf[i] = x`): its object is the array at the base and
//! the element touched is not known.
//!
//! High keeps such an address folded in the `Load`/`Store`, `(esp + i * 4) +
//! 16`, and the printer spells it `(uintN_t)&slot_of(esp) + i * 4 + 16` — so
//! one C array must hold the printed stack term (`esp`, `ebp`), the base
//! (`esp + 16`, `ebp - 20`) and every byte an element may be: from the lower
//! of the two up to the object's top ([`FrameUse::indexed_top`]), and below
//! them too unless the index is proven non-negative ([`index_bits`],
//! [`FrameUse::lower_indexed`]) — every known-offset neighbour in between a
//! byte of the same array, never a separate C scalar keeping a value the
//! store overwrote, or a load bound to a stale one. Without a real top (an
//! incoming argument, no frame counted from entry, a base outside the
//! locals with an index that may be negative) or with the term and the base
//! in different C arrays the extent is not bounded, and the printer refuses
//! ([`memory::declarations`]).
use super::*;

/// An indexed frame access: `(object start, printed stack term, base, the
/// index is proven non-negative)`.
pub(in crate::c_print) type Indexed = (i64, i64, i64, bool);

/// `addr` as a sum of one proven stack address, constants and at least one
/// other term: `(the stack term's offset, the base — the term plus the
/// constants, the other terms are proven to sum to a non-negative amount)`.
/// `None` for any other shape (no stack term, two of them, a stack term
/// subtracted or under another operation — the walk keeps those computed,
/// [`FrameUse::walk`]).
pub(super) fn indexed_base(
    high: &HighFunc,
    addr: ExprId,
    abi: &Abi,
    defs: &HashMap<VarId, ExprId>,
) -> Option<(i64, i64, bool)> {
    let mut stack = vec![(addr, true)];
    let (mut term, mut acc, mut unknown) = (None, 0i64, Vec::new());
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
            // A subtracted term may be anything below zero.
            _ => unknown.push(if plus { index_bits(high, e, abi, defs, 0) } else { u32::MAX }),
        }
    }
    let k = term.filter(|_| !unknown.is_empty())?;
    let wrap = |k: i64| if abi.bits == 32 { i64::from(k as i32) } else { k };
    // `n` terms each below `2^b` sum below `2^(max b + n - 1)`: under the
    // address's sign bit, the access reaches only the base and above.
    let n = u32::try_from(unknown.len()).unwrap_or(u32::MAX);
    let max = unknown.iter().copied().max().unwrap_or(u32::MAX);
    let above = max.saturating_add(n - 1) < 8 * u32::from(abi.ptr);
    Some((k, wrap(k.wrapping_add(acc)), above))
}

/// An upper bound of the significant bits of `e` read unsigned: its width,
/// or less when it is zero-extended, masked, shifted right, or a product or
/// sum of such — the printer's twin of the frame's proof
/// (`frame::stack_slots` `index_sign`). A variable assigned once
/// ([`single_defs`]) has the bits of its value, any other its width.
pub(super) fn index_bits(
    high: &HighFunc,
    e: ExprId,
    abi: &Abi,
    defs: &HashMap<VarId, ExprId>,
    depth: usize,
) -> u32 {
    let ptr = 8 * u32::from(abi.ptr);
    if depth > 16 {
        return ptr;
    }
    let of = |a: ExprId| index_bits(high, a, abi, defs, depth + 1);
    match high.expr(e) {
        ExprKind::Const { value, size } => {
            let mask = if *size >= 8 { u64::MAX } else { (1u64 << (8 * u32::from(*size))) - 1 };
            64 - (value & mask).leading_zeros()
        }
        ExprKind::Var(v) => {
            let width = 8 * u32::from(super::super::expr::expr_size(high, e));
            defs.get(v).map_or(width, |&d| of(d).min(width))
        }
        ExprKind::Load { size, .. } => 8 * u32::from(*size),
        ExprKind::Op { code, args, size } => {
            let width = 8 * u32::from(*size);
            let arg = |i: usize| args.get(i).map_or(width, |&a| of(a));
            let shift = || args.get(1).and_then(|&a| as_const(high, a)).map(|s| s.min(64) as u32);
            let bits = match code {
                OpCode::Copy | OpCode::IntZExt => arg(0),
                OpCode::SubPiece if args.get(1).and_then(|&a| as_const(high, a)) == Some(0) => {
                    arg(0)
                }
                OpCode::IntAnd => arg(0).min(arg(1)),
                OpCode::IntAdd => arg(0).max(arg(1)).saturating_add(1),
                OpCode::IntMult => arg(0).saturating_add(arg(1)),
                OpCode::IntLeft => shift().map_or(width, |s| arg(0).saturating_add(s)),
                OpCode::IntRight => shift().map_or(width, |s| arg(0).saturating_sub(s)),
                _ => width,
            };
            bits.min(width)
        }
    }
}

impl FrameUse {
    /// A dereferenced address `addr` of `size` bytes that names no slot: an
    /// indexed access ([`indexed_base`]) makes the lower of its stack term
    /// and its base the start of an object widened like an escape
    /// ([`FrameUse::indexed_tops`], [`FrameUse::find`]).
    pub(super) fn indexed_access(&mut self, high: &HighFunc, abi: &Abi, addr: ExprId, size: u16) {
        let Some((term, base, above)) = indexed_base(high, addr, abi, &self.defs) else { return };
        let start = term.min(base);
        self.taken.insert(start);
        self.slots.entry(start).and_modify(|s| *s = (*s).max(size)).or_insert(size.max(1));
        self.indexed.push((start, term, base, above));
    }

    /// An index not proven non-negative may reach below the object's start:
    /// the start moves down to the lowest slot above the nearest save below
    /// it, within its region (the locals; the aligned region or the entry
    /// region of a realigned frame) — the frame model's bound
    /// (`frame::stack_slots` `reach`). Every neighbour below is then a byte
    /// of the one C array. A base at or above the return address is not
    /// lowered: [`Self::unbounded_index`] refuses it.
    pub(super) fn lower_indexed(&mut self, high: &HighFunc) {
        for i in 0..self.indexed.len() {
            let (start, term, base, above) = self.indexed[i];
            if above || start >= 0 {
                continue;
            }
            let floor = match high.aligned_end {
                Some(a) if start > a => a,
                _ => i64::MIN,
            };
            let low = self
                .slots
                .range(..start)
                .rev()
                .map(|(&o, _)| o)
                .take_while(|&o| o > floor && !self.saves.has(o))
                .last();
            if let Some(low) = low {
                self.taken.insert(low);
                self.indexed[i] = (low, term, base, above);
            }
        }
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
        for &(start, _, base, _) in &self.indexed {
            let top = self.indexed_top(high, abi, base, spilled);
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

    /// The top of the array at an indexed access's `base`: the region's end
    /// — the return address (0) for the locals, one past the aligned
    /// region's end [`HighFunc::aligned_end`] in a realigned frame, where
    /// every offset of the term, the base and the top counts from the
    /// aligned SP — or the nearest save above a slot of data on the way.
    ///
    /// Saves before the first slot of data do not end it: MSVC x86 /O2
    /// pushes callee-saved registers after `sub esp, N`, below the locals,
    /// and folds a negative displacement into the base (`buf[i-2]` is
    /// `[esp+ecx*4]`), so the base lies in or under the save area and the
    /// array above it. A slot is data when it is no save even counting the
    /// indexed starts and stack terms as untaken ([`Self::index_saves`]) —
    /// the base's own only when the function names it by an exact address;
    /// a save the C array takes in only for an indexed term (`&slot_of(esp)`)
    /// neither ends the object nor counts as data. Elsewhere (the home area,
    /// incoming arguments) the top of an escape ([`escape_tops`]).
    fn indexed_top(
        &self,
        high: &HighFunc,
        abi: &Abi,
        base: i64,
        spilled: &BTreeSet<i64>,
    ) -> memory::Top {
        let end = match high.aligned_end {
            Some(a) if base <= a => Some(a.saturating_add(1)),
            None if base < 0 && high.frame_top_known => Some(0),
            _ => None,
        };
        let Some(end) = end else {
            let bases = BTreeSet::from([base]);
            let tops = escape_tops(high, abi, &bases, &self.saves, &self.slots, spilled);
            return tops.get(&base).copied().unwrap_or(memory::Top::Extent(base));
        };
        let mut seen = self.memory.accessed(base) && !self.index_saves.has(base);
        for &o in self.slots.range(base.saturating_add(1)..end).map(|(o, _)| o) {
            if self.saves.has(o) {
                if seen {
                    return memory::Top::Frame(o);
                }
            } else if !self.index_saves.has(o) {
                seen = true;
            }
        }
        memory::Top::Frame(end)
    }

    /// The first indexed access whose object the printed C does not hold
    /// ([`Self::indexed_access`]): its object has no real top, an index that
    /// may be negative reaches below a start at or above the return address,
    /// or the stack term, the base and the top are not one C array.
    pub(super) fn unbounded_index(&self, objects: &BTreeMap<i64, memory::Top>) -> Option<i64> {
        self.indexed.iter().find_map(|&(start, term, base, above)| {
            let bounded = (above || start < 0)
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
