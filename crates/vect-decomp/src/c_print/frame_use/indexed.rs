//! A frame access through an address moved by an unknown amount
//! (`[esp+ecx*4+16]`, `buf[i] = x`): its object is the array at the base and
//! the element touched is not known.
//!
//! High keeps such an address folded in the `Load`/`Store`, `(esp + i * 4) +
//! 16`, and the printer spells it `(uintN_t)&slot_of(esp) + i * 4 + 16` — so
//! one C array must hold the printed stack term (`esp`, `ebp`), the base
//! (`esp + 16`, `ebp - 20`) and every byte an element may be: from the lower
//! of the two up to the object's top. That is the object of an escaped
//! address ([`escape_tops`] of the base): up to the return address or the
//! nearest save above the base in the locals, every known-offset neighbour in between a byte of
//! the same array — never a separate C scalar keeping a value the store
//! overwrote, or a load bound to a stale one. Without a real top (an
//! incoming argument, a realigned frame, no frame counted from entry) or
//! with the term and the base in different C arrays (`ebp` below the return
//! address, the base above it) the extent is not bounded, and the printer
//! refuses ([`memory::declarations`]). A negative index stays the accepted
//! risk below the base, as for an escape.
use super::*;

/// An indexed frame access: `(object start, printed stack term, base)`.
pub(in crate::c_print) type Indexed = (i64, i64, i64);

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
    let wrap = |k: i64| if abi.bits == 32 { i64::from(k as i32) } else { k };
    Some((k, wrap(k.wrapping_add(acc))))
}

impl FrameUse {
    /// A dereferenced address `addr` of `size` bytes that names no slot: an
    /// indexed access ([`indexed_base`]) makes the lower of its stack term
    /// and its base the start of an object widened like an escape
    /// ([`escape_tops`], [`FrameUse::find`]).
    pub(super) fn indexed_access(&mut self, high: &HighFunc, abi: &Abi, addr: ExprId, size: u16) {
        let Some((term, base)) = indexed_base(high, addr, abi) else { return };
        let start = term.min(base);
        self.taken.insert(start);
        self.slots.entry(start).and_modify(|s| *s = (*s).max(size)).or_insert(size.max(1));
        self.indexed.push((start, term, base));
    }

    /// Each indexed object's top ([`escape_tops`] of its base: the array
    /// lies at the base and above, so a save slot between a lower stack term
    /// and the base — MSVC x86 /O2 pushes a callee-saved register below
    /// locals it addresses from the new `esp` — is a byte of the C array, not
    /// its end), merged into `objects` at the object's start: the higher of
    /// two tops, real only if both are.
    pub(super) fn indexed_tops(
        &self,
        high: &HighFunc,
        abi: &Abi,
        spilled: &BTreeSet<i64>,
        objects: &mut BTreeMap<i64, memory::Top>,
    ) {
        for &(start, _, base) in &self.indexed {
            let bases = BTreeSet::from([base]);
            let tops = escape_tops(high, abi, &bases, &self.saves, &self.slots, spilled);
            let Some(&top) = tops.get(&base) else { continue };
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

    /// The first indexed access whose object the printed C does not hold
    /// ([`Self::indexed_access`]): its object has no real top, or the stack
    /// term, the base and the top are not one C array.
    pub(super) fn unbounded_index(&self, objects: &BTreeMap<i64, memory::Top>) -> Option<i64> {
        self.indexed.iter().find_map(|&(start, term, base)| {
            let bounded = match objects.get(&start) {
                Some(&memory::Top::Frame(top)) => {
                    base < top && term < top && self.memory.same_area(&[start, term, base, top - 1])
                }
                _ => false,
            };
            (!bounded).then_some(base)
        })
    }
}
