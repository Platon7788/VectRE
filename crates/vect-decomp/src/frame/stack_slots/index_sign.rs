//! Whether an indexed frame address (`Rel::Indexed(k)`) reaches only bytes
//! at or above its base `k`.
//!
//! It does when every unknown term added to the stack address is proven
//! non-negative and their sum stays below half the address space: an index
//! zero-extended from a narrower value (`movzx ecx, al; [esp+ecx*4+16]`,
//! `mov ecx, ecx; [rsp+rcx*4+32]`), masked or shifted right, or a pointer
//! stepping up from `&buf` ([`super::induction`]). Otherwise — `ecx*4` of a
//! 32-bit `int`, `movsxd` — the index may be negative (`end[i]` with
//! `i < 0`, `/Od`'s `neg ecx; [ebp+ecx*4-4]`), and the access reaches below
//! `k` too ([`super::reach()`]).
use std::cell::RefCell;

use super::*;

/// How many definitions the proof follows from one address.
const STEPS: usize = 256;

/// The proof for one function: its constant values and φ outputs, built
/// once on the first indexed access, and the bits of each value asked for
/// ([`Self::bits`]).
pub(super) struct Sign<'a> {
    ssa: &'a SsaFunc,
    abi: &'a Abi,
    rel: &'a [Rel],
    defs: &'a [Option<(usize, usize)>],
    consts: Vec<Option<u64>>,
    phis: ImageHashMap<usize, (usize, usize)>,
    /// [`Self::bits`] by value index: each value is weighed once per
    /// function, so a shared operand (`add ecx, ecx` doubling, `imul ecx,
    /// ecx`) costs one visit, not one per path to it — the proof is linear
    /// in the values, however many indexed accesses ask.
    memo: RefCell<ImageHashMap<usize, u32>>,
}

impl<'a> Sign<'a> {
    pub(super) fn new(
        ssa: &'a SsaFunc,
        abi: &'a Abi,
        rel: &'a [Rel],
        defs: &'a [Option<(usize, usize)>],
    ) -> Self {
        let mut phis = ImageHashMap::default();
        for (bi, b) in ssa.blocks.iter().enumerate() {
            for (pi, phi) in b.phis.iter().enumerate() {
                phis.insert(phi.output.index(), (bi, pi));
            }
        }
        Sign { ssa, abi, rel, defs, consts: consts::values(ssa), phis, memo: RefCell::default() }
    }

    /// The access at `addr` touches only `[k, …)`: each unknown term is
    /// below `2^b`, so `n` of them sum below `2^(max b + n - 1)`, under the
    /// sign bit of the address.
    pub(super) fn above_only(&self, addr: ValueId) -> bool {
        let mut terms = Vec::new();
        let mut seen = ImageHashSet::default();
        let mut steps = 0usize;
        if !self.walk(addr, &mut terms, &mut seen, &mut steps) {
            return false;
        }
        let Some(&max) = terms.iter().max() else { return true };
        let n = u32::try_from(terms.len()).unwrap_or(u32::MAX);
        max.saturating_add(n - 1) < 8 * u32::from(self.abi.ptr)
    }

    /// The stack side of `v`, down to its `Known` root: the unknown terms
    /// added on the way into `terms` (their bit widths). A φ seen again is
    /// the loop of a pointer stepping by constants: its other arguments
    /// decide.
    fn walk(
        &self,
        v: ValueId,
        terms: &mut Vec<u32>,
        seen: &mut ImageHashSet<usize>,
        steps: &mut usize,
    ) -> bool {
        *steps += 1;
        if *steps > STEPS {
            return false;
        }
        match rel_of(self.rel, v) {
            Rel::Known(_) => return true,
            Rel::Indexed(_) => {}
            _ => return false,
        }
        if let Some(&(bi, pi)) = self.phis.get(&v.index()) {
            if !seen.insert(v.index()) {
                return true;
            }
            let phi = &self.ssa.blocks[bi].phis[pi];
            return phi.args.iter().all(|&(_, a)| self.walk(a, terms, seen, steps));
        }
        let Some(op) = def_op(self.ssa, self.defs, v) else { return false };
        let input = |i: usize| value_in(op, i);
        match op.code {
            OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt => {
                input(0).is_some_and(|w| self.walk(w, terms, seen, steps))
            }
            OpCode::SubPiece if const_in(op, 1) == Some(0) => {
                input(0).is_some_and(|w| self.walk(w, terms, seen, steps))
            }
            OpCode::Piece => input(1).is_some_and(|w| self.walk(w, terms, seen, steps)),
            OpCode::IntAdd => (0..2).all(|i| self.term(op, i, terms, seen, steps)),
            // `transfer` keeps a subtraction affine only by a constant: the
            // shift is in `k` already.
            OpCode::IntSub => {
                induction::addend(self.ssa, &self.consts, op, 1).is_some()
                    && input(0).is_some_and(|w| self.walk(w, terms, seen, steps))
            }
            _ => false,
        }
    }

    /// Operand `i` of an `IntAdd` on the stack side: a constant (a shift
    /// already in `k`), the stack side itself, or an unknown term.
    fn term(
        &self,
        op: &SsaOp,
        i: usize,
        terms: &mut Vec<u32>,
        seen: &mut ImageHashSet<usize>,
        steps: &mut usize,
    ) -> bool {
        if induction::addend(self.ssa, &self.consts, op, i).is_some() {
            return true;
        }
        let Some(w) = value_in(op, i) else { return false };
        match rel_of(self.rel, w) {
            Rel::Known(_) | Rel::Indexed(_) => self.walk(w, terms, seen, steps),
            Rel::Top => {
                terms.push(self.bits(w, 0));
                true
            }
            _ => false,
        }
    }

    /// An upper bound of the significant bits of `v` read unsigned: its
    /// width, or less when its definition proves the top bits zero. Kept
    /// per value ([`Self::memo`]): one cut at the depth bound only makes a
    /// bound wider, never wrong.
    fn bits(&self, v: ValueId, depth: usize) -> u32 {
        if let Some(&b) = self.memo.borrow().get(&v.index()) {
            return b;
        }
        let b = self.weigh(v, depth);
        self.memo.borrow_mut().insert(v.index(), b);
        b
    }

    /// [`Self::bits`] from `v`'s definition.
    fn weigh(&self, v: ValueId, depth: usize) -> u32 {
        let width = size_of(self.ssa, v).map_or(64, |s| 8 * u32::from(s));
        if depth > 16 {
            return width;
        }
        let Some(op) = def_op(self.ssa, self.defs, v) else { return width };
        let of = |i: usize| match op.inputs.get(i) {
            Some(Operand::Const { value, size }) => {
                let mask = if *size >= 8 { u64::MAX } else { (1u64 << (8 * u32::from(*size))) - 1 };
                64 - (value & mask).leading_zeros()
            }
            Some(Operand::Value(x)) => self.bits(*x, depth + 1),
            None => width,
        };
        let shift = || const_in(op, 1).and_then(|s| u32::try_from(s).ok());
        let bits = match op.code {
            OpCode::Copy | OpCode::IntZExt => of(0),
            // The low part of an x86 register slot `Piece(hi, lo)`: `lo`.
            OpCode::SubPiece if const_in(op, 1) == Some(0) => {
                match value_in(op, 0).and_then(|x| def_op(self.ssa, self.defs, x)) {
                    Some(p) if p.code == OpCode::Piece => match value_in(p, 1) {
                        Some(lo) if size_of(self.ssa, lo) >= size_of(self.ssa, v) => {
                            self.bits(lo, depth + 1)
                        }
                        _ => of(0),
                    },
                    _ => of(0),
                }
            }
            OpCode::IntAnd => of(0).min(of(1)),
            OpCode::IntAdd => of(0).max(of(1)).saturating_add(1),
            OpCode::IntMult => of(0).saturating_add(of(1)),
            OpCode::IntLeft => shift().map_or(width, |s| of(0).saturating_add(s)),
            OpCode::IntRight => shift().map_or(width, |s| of(0).saturating_sub(s)),
            _ => width,
        };
        bits.min(width)
    }
}
