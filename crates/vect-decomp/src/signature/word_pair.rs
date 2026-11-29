//! x86 `edx:eax` the function computes as one 64-bit value at an exit
//! ([`pair_high`]): the high half of a double-word operation on its own
//! registers or memory, beside the product's upper word and the constant
//! [`super::exit_values::high_half_value`] knows.

use super::exit_values::{as_value, new_part};
use super::*;

/// How deep [`walk`] follows a word's operations.
const DEPTH: u8 = 6;

/// How many values one [`walk`] visits, no more: past it the walk is
/// exhausted ([`Parts::exhausted`]) and proves nothing either way. A `-Od`
/// switch of K arms returning one `__int64` local has K-argument φs of
/// `eax` and `edx`.
const WALK_MAX: usize = 256;

/// What a word is computed from ([`walk`]).
#[derive(Default)]
struct Parts {
    /// The instructions computing the word itself by an additive or
    /// negating operation, reached through φs, copies and register writes
    /// alone (`sub eax, ecx`, `neg eax`, the `neg edi` that `mov eax, edi`
    /// moves): the operations whose borrow or carry is the low word's.
    ops: ImageHashSet<u64>,
    /// Shifts of a register version's low word: (to the left, version).
    shifts: Vec<(bool, ValueId)>,
    /// The carry flags an add or subtract with carry (`adc`, `sbb`) takes
    /// in: a one-byte value zero-extended into the double-width sum.
    carries: Vec<ValueId>,
    /// Loads reached through copies and register writes alone: (base,
    /// offset) of the address.
    loads: Vec<(ValueId, u64)>,
    /// The walk stopped at [`WALK_MAX`]: what it collected is not all.
    exhausted: bool,
}

/// What the `eax` at an exit is computed from ([`low_word`]), walked once
/// for every `edx` leaf [`pair_high`] asks about at that exit.
pub(super) struct LowWord(Parts);

/// [`LowWord`] of the `eax` version `lo`.
pub(super) fn low_word(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    phi_args: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    lo: ValueId,
) -> LowWord {
    let mut l = Parts::default();
    walk(ssa, defs, phi_args, lo, 0, true, &mut l, &mut ImageHashSet::default());
    LowWord(l)
}

/// Whether the `edx` write `hi` at an exit is the high half of a 64-bit
/// value whose low half is the `eax` there (`lo`), by an operation on both
/// halves:
/// - a carry chain: an `adc`/`sbb` into `edx` whose carry comes from the
///   operation on the low word (`sub eax, ecx; sbb edx, ebx`, `neg edx;
///   neg eax; sbb edx, 0` of `__aullrem`; `neg edi; adc esi, 0; neg esi`
///   moved into `edx:eax` by `luaV_idiv`);
/// - a double shift: a word shifted one way in `edx` and the other way into
///   `eax` (`shrd eax, edx, cl; shr edx, cl` of `__aullshr`; `shld edx,
///   eax, cl; shl eax, cl`);
/// - adjacent loads: `edx` from four bytes above `eax`'s address (`mov eax,
///   [ebp-8]; mov edx, [ebp-4]` of a 64-bit local at `-Od`).
///
/// The compiler computes no `edx` nobody reads: such a write at an exit
/// beside its low half is a result. Followed behind φs of `eax`.
///
/// A walk past [`WALK_MAX`] proves nothing either way and counts as a high
/// half: the width it leaves is a guess (`caller_return::decide`: an x86
/// `edx:eax` only a reader of `edx` confirms), where counted as none a
/// reader of `eax` confirmed the word.
pub(super) fn pair_high(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    phi_args: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    hi: ValueId,
    lo: &LowWord,
    ptr: u16,
) -> bool {
    let mut h = Parts::default();
    walk(ssa, defs, phi_args, hi, 0, true, &mut h, &mut ImageHashSet::default());
    let l = &lo.0;
    if h.exhausted || l.exhausted {
        return true;
    }
    // The flag comes from the instruction computing the low word itself
    // (`CF` of the `sub`/`neg` on `eax`): not a `cmp`/`test`, nor an
    // operation on a register `eax` merely copies or is computed from
    // (`mov eax, ecx; cmp ecx, 5; sbb edx, edx` is `edx = -(ecx < 5)`).
    let carry =
        h.carries.iter().any(|&f| flag_op(ssa, defs, f).is_some_and(|op| l.ops.contains(&op.addr)));
    let funnel =
        h.shifts.iter().any(|&(left, r)| l.shifts.iter().any(|&(l2, r2)| r2 == r && l2 != left));
    let mask = if ptr >= 8 { u64::MAX } else { (1u64 << (u32::from(ptr) * 8)) - 1 };
    let adjacent = h.loads.iter().any(|&(base, off)| {
        l.loads.iter().any(|&(b2, o2)| b2 == base && off.wrapping_sub(o2) & mask == u64::from(ptr))
    });
    carry || funnel || adjacent
}

/// The operation computing the flag `f`, behind copies of it.
fn flag_op<'a>(ssa: &'a SsaFunc, defs: &[Option<(usize, usize)>], f: ValueId) -> Option<&'a SsaOp> {
    let mut op = def_op(ssa, defs, f)?;
    for _ in 0..3 {
        if op.code != OpCode::Copy {
            break;
        }
        op = def_op(ssa, defs, op.inputs.first().and_then(as_value)?)?;
    }
    Some(op)
}

/// The register version `x` is the low word of (`SubPiece(r, 0)`).
fn low_word_of(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], x: ValueId) -> Option<ValueId> {
    let op = def_op(ssa, defs, x)?;
    (op.code == OpCode::SubPiece
        && matches!(op.inputs.get(1), Some(Operand::Const { value: 0, .. })))
    .then(|| op.inputs.first().and_then(as_value))
    .flatten()
}

/// `(base, offset)` of an address value: `base + c`, `base - c` or `base`,
/// the base a register version where it is one's low word.
fn address(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], a: ValueId) -> (ValueId, u64) {
    let base = |x: ValueId| low_word_of(ssa, defs, x).unwrap_or(x);
    match def_op(ssa, defs, a) {
        Some(op) if matches!(op.code, OpCode::IntAdd | OpCode::IntSub) => {
            match op.inputs.as_slice() {
                [Operand::Value(x), Operand::Const { value, .. }] => {
                    let off = if op.code == OpCode::IntAdd { *value } else { value.wrapping_neg() };
                    (base(*x), off)
                }
                _ => (base(a), 0),
            }
        }
        _ => (base(a), 0),
    }
}

/// Collects into `out` what `v` is computed from ([`Parts`]): behind φs,
/// register writes (the written low part), copies, negations and the
/// bitwise and additive operations, [`DEPTH`] steps deep. `plain`: reached
/// through φs, copies and register writes alone (where a load is the word
/// itself).
#[allow(clippy::too_many_arguments)]
fn walk(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    phi_args: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    v: ValueId,
    depth: u8,
    plain: bool,
    out: &mut Parts,
    seen: &mut ImageHashSet<ValueId>,
) {
    if depth > DEPTH || out.exhausted || !seen.insert(v) {
        return;
    }
    if seen.len() > WALK_MAX {
        out.exhausted = true;
        return;
    }
    let next = |x: &Operand, plain: bool, out: &mut Parts, seen: &mut ImageHashSet<ValueId>| {
        if let Some(x) = as_value(x) {
            walk(ssa, defs, phi_args, x, depth + 1, plain, out, seen);
        }
    };
    if ssa.values[v.index()].origin == Origin::Phi {
        for &(_, a) in phi_args.get(&v).copied().unwrap_or_default() {
            next(&Operand::Value(a), plain, out, seen);
        }
        return;
    }
    let Some(op) = def_op(ssa, defs, v) else { return };
    match op.code {
        OpCode::Piece => {
            if let Some(low) = new_part(ssa, defs, v, op) {
                next(low, plain, out, seen);
            }
        }
        OpCode::SubPiece => {
            let Some(src) = op.inputs.first().and_then(as_value) else { return };
            if !matches!(op.inputs.get(1), Some(Operand::Const { value: 0, .. })) {
                return;
            }
            match def_op(ssa, defs, src) {
                // The double-width sum of `adc`/`sbb`: the carry it takes in.
                Some(sum) if matches!(sum.code, OpCode::IntAdd | OpCode::IntSub) => {
                    if plain {
                        out.ops.insert(sum.addr);
                    }
                    carries(ssa, defs, src, 0, out);
                }
                _ => next(&Operand::Value(src), plain, out, seen),
            }
        }
        OpCode::Copy | OpCode::IntZExt => next(&op.inputs[0], plain, out, seen),
        OpCode::IntNegate | OpCode::IntNot => {
            if plain && op.code == OpCode::IntNegate {
                out.ops.insert(op.addr);
            }
            next(&op.inputs[0], false, out, seen);
        }
        OpCode::IntOr | OpCode::IntAnd | OpCode::IntXor | OpCode::IntAdd | OpCode::IntSub => {
            if plain && matches!(op.code, OpCode::IntAdd | OpCode::IntSub) {
                out.ops.insert(op.addr);
            }
            for x in &op.inputs {
                next(x, false, out, seen);
            }
        }
        OpCode::IntLeft | OpCode::IntRight | OpCode::IntSRight => {
            let Some(x) = op.inputs.first() else { return };
            if let Some(r) = as_value(x).and_then(|x| low_word_of(ssa, defs, x)) {
                out.shifts.push((op.code == OpCode::IntLeft, r));
            }
            next(x, false, out, seen);
        }
        OpCode::Load if plain => {
            if let Some(a) = op.inputs.first().and_then(as_value) {
                out.loads.push(address(ssa, defs, a));
            }
        }
        _ => {}
    }
}

/// The carry flags zero-extended into the double-width sum `v` of an
/// `adc`/`sbb` (`IntAdd(IntAdd(ZExt(a), ZExt(b)), ZExt(CF))`).
fn carries(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId, depth: u8, out: &mut Parts) {
    let Some(op) = def_op(ssa, defs, v) else { return };
    match op.code {
        OpCode::IntAdd | OpCode::IntSub if depth < 2 => {
            for x in op.inputs.iter().filter_map(as_value) {
                carries(ssa, defs, x, depth + 1, out);
            }
        }
        OpCode::IntZExt => {
            if let Some(f) = op.inputs.first().and_then(as_value)
                && ssa.values[f.index()].size == 1
            {
                out.carries.push(f);
            }
        }
        _ => {}
    }
}
