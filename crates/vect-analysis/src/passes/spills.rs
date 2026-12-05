//! Values that go through memory because x87 has no other way.
//!
//! `fild`, `fistp` and their like take only memory operands, so a compiler
//! stores a value and loads it back at once: `mov [ebp-4], eax; fild [ebp-4]`,
//! `movsd [ebp-8], xmm0; fld [ebp-8]`. The load reads what was stored.

use smallvec::smallvec;
use vect_ir::{Location, OpCode, Operand, Space, SsaFunc, SsaOp, ValueId};
use vect_lift::x86::regfile::{C0, X87_BASE};
use vect_lift::x86::{is_value, is_x87_transfer};

/// How many copies and sums an address goes through.
const DEPTH: usize = 16;

/// A place in memory: so many bytes after a value, or after zero.
type Place = (Option<ValueId>, i64);

/// Where each value is defined.
struct Defs<'a> {
    f: &'a SsaFunc,
    at: Vec<Option<(u32, u32)>>,
}

impl Defs<'_> {
    fn of(&self, v: ValueId) -> Option<&SsaOp> {
        let (b, o) = self.at[v.index()]?;
        Some(&self.f.blocks[b as usize].ops[o as usize])
    }

    fn size(&self, o: &Operand) -> i64 {
        match *o {
            Operand::Value(v) => self.f.values[v.index()].size.into(),
            Operand::Const { size, .. } => size.into(),
        }
    }

    fn place(&self, o: &Operand) -> Place {
        let (mut o, mut offset) = (*o, 0i64);
        for _ in 0..DEPTH {
            let v = match o {
                Operand::Const { value, size } => {
                    return (None, offset.wrapping_add(signed(value, size)));
                }
                Operand::Value(v) => v,
            };
            match self.of(v).map(|op| (op.code, &op.inputs[..])) {
                Some((OpCode::Copy, &[from])) => o = from,
                // A 32-bit register is the low word of its slot.
                Some((OpCode::SubPiece, &[from, Operand::Const { value: 0, .. }]))
                | Some((OpCode::Piece, &[_, from])) => o = from,
                Some((OpCode::IntAdd, &[from, Operand::Const { value, size }])) => {
                    (o, offset) = (from, offset.wrapping_add(signed(value, size)));
                }
                Some((OpCode::IntSub, &[from, Operand::Const { value, size }])) => {
                    (o, offset) = (from, offset.wrapping_sub(signed(value, size)));
                }
                _ => return (Some(v), offset),
            }
        }
        match o {
            Operand::Value(v) => (Some(v), offset),
            Operand::Const { value, size } => (None, offset.wrapping_add(signed(value, size))),
        }
    }

    /// `o` is a number an x87 register held.
    fn held_by_x87(&self, o: &Operand) -> bool {
        let Operand::Value(v) = *o else { return false };
        in_stack(self.f.values[v.index()].location) || self.of(v).is_some_and(is_transfer)
    }

    /// `o` came in an x87 register from outside the function: the store rounds
    /// it to a `double`, so the value before it is another one.
    fn rounded_by_store(&self, o: &Operand) -> bool {
        let mut o = *o;
        for _ in 0..DEPTH {
            let Operand::Value(v) = o else { return false };
            match self.of(v).map(|op| (op.code, &op.inputs[..])) {
                Some((OpCode::Copy, &[from])) => o = from,
                Some(_) => return false,
                None => return in_stack(self.f.values[v.index()].location),
            }
        }
        true
    }
}

/// An x87 register.
fn in_stack(location: Location) -> bool {
    matches!(location, Location::Slot(s)
        if s.space == Space::Register && (X87_BASE..C0.offset).contains(&s.offset))
}

fn is_transfer(op: &SsaOp) -> bool {
    matches!(op.code, OpCode::Intrinsic(id) if is_x87_transfer(id))
}

fn signed(value: u64, size: u16) -> i64 {
    let unused = 64 - u32::from(size.clamp(1, 8)) * 8;
    ((value << unused) as i64) >> unused
}

/// Give each such load the stored value. The store stays ([`SsaFunc::spills`]).
pub fn forward_spills(f: &mut SsaFunc) {
    if !f.values.iter().any(|v| in_stack(v.location)) {
        return;
    }
    let mut at = vec![None; f.values.len()];
    for (bi, b) in f.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            if let Some(out) = op.output {
                at[out.index()] = Some((bi as u32, oi as u32));
            }
        }
    }
    let defs = Defs { f, at };
    let mut loads: Vec<(usize, usize, Operand, i64)> = Vec::new();
    let mut spills = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        let wanted = wanted(&b.ops);
        // What was stored, and not written since.
        let mut stored: Vec<(Place, Operand, u64)> = Vec::new();
        for (oi, op) in b.ops.iter().enumerate() {
            match (op.code, &op.inputs[..]) {
                (OpCode::Call | OpCode::CallInd, _) => stored.clear(),
                (OpCode::Intrinsic(id), _) if !is_value(id) => stored.clear(),
                (OpCode::Store, [to, value]) => {
                    let (base, lo) = defs.place(to);
                    let hi = lo + defs.size(value);
                    stored.retain(|&((b, at), ref v, _)| {
                        b == base && (hi <= at || at + defs.size(v) <= lo)
                    });
                    stored.push(((base, lo), *value, op.addr));
                }
                (OpCode::Load, [from]) => {
                    let Some(out) = op.output else { continue };
                    let ((base, lo), size) = (defs.place(from), defs.size(&Operand::Value(out)));
                    let held = stored.iter().find(|&&((b, at), ref v, _)| {
                        b == base && at <= lo && lo + size <= at + defs.size(v)
                    });
                    if let Some(&((_, at), value, store)) = held
                        && (wanted.contains(&out) || defs.held_by_x87(&value))
                        && !defs.rounded_by_store(&value)
                    {
                        loads.push((bi, oi, value, lo - at));
                        spills.push(store);
                    }
                }
                _ => {}
            }
        }
    }
    let whole: Vec<bool> = loads
        .iter()
        .map(|&(bi, oi, ref value, _)| {
            let out = f.blocks[bi].ops[oi].output.map(Operand::Value);
            out.is_some_and(|out| defs.size(&out) == defs.size(value))
        })
        .collect();
    spills.sort_unstable();
    spills.dedup();
    f.spills = spills;
    for ((bi, oi, value, from), whole) in loads.into_iter().zip(whole) {
        let op = &mut f.blocks[bi].ops[oi];
        (op.code, op.inputs) = match whole {
            true => (OpCode::Copy, smallvec![value]),
            false => {
                let from = Operand::Const { value: from as u64, size: 1 };
                (OpCode::SubPiece, smallvec![value, from])
            }
        };
    }
}

/// The values an x87 instruction takes from memory; `fild m16` widens its own
/// first.
fn wanted(ops: &[SsaOp]) -> Vec<ValueId> {
    let mut wanted: Vec<ValueId> = Vec::new();
    for op in ops.iter().rev() {
        let wide = op.code == OpCode::IntSExt && op.output.is_some_and(|o| wanted.contains(&o));
        if wide || is_transfer(op) {
            wanted.extend(op.inputs.iter().filter_map(|i| match i {
                Operand::Value(v) => Some(*v),
                Operand::Const { .. } => None,
            }));
        }
    }
    wanted
}
