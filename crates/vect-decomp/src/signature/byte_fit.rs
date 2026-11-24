//! Whether an own register write holds no more than a byte however wide
//! the slot it fills ([`byte_fit()`]) — for the return inference of
//! [`super::exit_paths`].

use super::exit_values::{as_value, low_offset, new_part, operand_width};
use super::*;

/// Whether the register write `v` holds no more than a byte however wide
/// the slot it fills ([`super::exit_values::IntLeaves::unfit`]): the whole
/// value is an extension of its low byte, so a caller reading only `al`
/// loses nothing of it. So are:
/// - a byte written into it (`mov al, [m]`, `setne al` over `xor eax, eax`);
/// - a zero or sign extension of a byte (`movzx eax, byte [m]`, `movzx eax,
///   al`, MSVC's `char` load `movsx eax, byte [m]`) — a sign-extended byte
///   is its low byte as a signed `char`;
/// - a constant that is such an extension at the width it ends up in (`mov
///   eax, 1`, `mov eax, -1`: at most `0xFF`, or a sign-extended `i8`);
/// - `or eax, -1`: all ones whatever `eax` was, the constant −1;
/// - a mask by a constant of at most `0xFF` (`and eax, 1`);
/// - the borrow mask of `sbb eax, eax` (0 or −1, [`borrow_mask`]) and its
///   negation (`sbb eax, eax; neg eax`: 0 or 1);
///
/// through whole copies, zero and sign extensions, low slices and the new
/// part of a slot's `Piece`. Not `movzx eax, word [m]`, nor a mask of
/// `0x1FF`: their second byte carries bits of their own. Nor a zero
/// extension of more than a byte over a value that may be negative at its
/// width — `movsx eax, byte [m]; movzx eax, ax` is `0x0000FF80`, `sbb ax,
/// ax; movzx eax, ax` and `mov ax, -128; movzx eax, ax` the same shape: a
/// sign extension of the byte below the zero extension of the word, which
/// extends neither way at the full width. x64's write of a 32-bit register
/// (`mov eax, ..`, the top half zeroed) is no such extension: the value is
/// the 32-bit one, as [`super::exit_values::width_of`] takes its width.
pub(super) fn byte_fit(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let mut cur = v;
    // Some zero extension of more than a byte lies above `cur`: the value
    // under it must be a zero extension of its low byte, not a sign one.
    let mut zext_only = false;
    // How many low bytes of `cur` the value is made of: `None` above the
    // first extension or slice, where the old part of the slot's `Piece` is
    // no own evidence (`mov al, [m]` writes a byte); below one, the new part
    // of a `Piece` must cover them (`mov al, [m]; movzx eax, ax` extends
    // `ah` as it came).
    let mut need: Option<u16> = None;
    let mut top = true;
    for _ in 0..8 {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        let in_width = operand_width(ssa, op.inputs.first()).unwrap_or(0);
        let x64_write = top && in_width == 4 && ssa.values[cur.index()].size == 8;
        if op.code != OpCode::Copy {
            top = false;
        }
        let written = match op.code {
            OpCode::Copy if op.inputs.len() == 1 => op.inputs.first(),
            OpCode::IntZExt if op.inputs.len() == 1 && x64_write => op.inputs.first(),
            // A zero extension whose new bytes a slice above drops (x64's
            // inner `mov ecx, eax` under `mov eax, ecx`: `zext(eax)` read
            // back as its low four bytes) extends nothing of what is kept.
            OpCode::IntZExt
                if op.inputs.len() == 1 && in_width > 1 && need.is_some_and(|n| n <= in_width) =>
            {
                op.inputs.first()
            }
            OpCode::IntZExt | OpCode::IntSExt if op.inputs.len() == 1 => {
                if in_width <= 1 {
                    // A zero extension of a byte is one under any further
                    // extension; a sign extension, not under a zero one.
                    return op.code == OpCode::IntZExt || !zext_only;
                }
                // A sign extension of a word keeps the word's shape: an
                // extension of its low byte stays one of the same kind.
                zext_only |= op.code == OpCode::IntZExt;
                need = Some(in_width);
                op.inputs.first()
            }
            OpCode::Piece if op.inputs.len() == 2 => new_part(ssa, defs, cur, op).filter(|&low| {
                need.is_none_or(|n| n <= operand_width(ssa, Some(low)).unwrap_or(0))
            }),
            // A low slice of an extension of a byte is one too.
            OpCode::SubPiece if low_offset(op) => {
                let out = ssa.values[cur.index()].size;
                need = Some(need.map_or(out, |n| n.min(out)));
                op.inputs.first()
            }
            // A value below `0x100` is a zero extension of its byte at any
            // width, under any extension.
            OpCode::IntAnd if op.inputs.len() == 2 => {
                return op.inputs.iter().any(|i| match *i {
                    Operand::Const { value, size } => value & size_mask(size) <= 0xFF,
                    Operand::Value(_) => false,
                });
            }
            // 0 or 1.
            OpCode::IntNegate if op.inputs.len() == 1 => {
                return op
                    .inputs
                    .first()
                    .and_then(as_value)
                    .is_some_and(|x| borrow_mask(ssa, defs, x));
            }
            // 0 or −1: a sign extension of its byte, no zero one.
            OpCode::IntSub => return !zext_only && borrow_mask(ssa, defs, cur),
            // `x | -1` is −1 whatever `x`: the constant, as `mov eax, -1`.
            OpCode::IntOr if op.inputs.len() == 2 => {
                return !zext_only
                    && op.inputs.iter().any(|i| match *i {
                        Operand::Const { value, size } => {
                            value & size_mask(size) == size_mask(size)
                        }
                        Operand::Value(_) => false,
                    });
            }
            _ => return false,
        };
        match written {
            // At the width it ends up in: a slice above takes its low bytes,
            // a zero extension above wants no sign one.
            Some(&Operand::Const { value, size }) => {
                let size = need.map_or(size, |n| n.min(size));
                return if zext_only {
                    value & size_mask(size) <= 0xFF
                } else {
                    const_fits_byte(value, size)
                };
            }
            Some(o) if operand_width(ssa, Some(o)).is_some_and(|w| w <= 1) => {
                return need.is_none_or(|n| n <= 1);
            }
            Some(Operand::Value(next)) => cur = *next,
            _ => return false,
        }
    }
    false
}

/// All ones over `size` bytes.
fn size_mask(size: u16) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (u32::from(size) * 8)) - 1 }
}

/// A constant of `size` bytes that is a zero or sign extension of its low
/// byte: `1`, `0xFF`, `-1`, `-128` — not `0x100`, not `-129`.
fn const_fits_byte(value: u64, size: u16) -> bool {
    let mask = size_mask(size);
    let v = value & mask;
    let low = v & 0xFF;
    let sext = if low & 0x80 != 0 { (mask & !0xFF) | low } else { low };
    v == low || v == sext
}

/// `v` is 0 or −1 by the shape of `sbb r, r`: the lifter computes `r - r -
/// CF` exactly in twice the width, `SubPiece(IntSub(IntSub(zext(r),
/// zext(r)), zext(cf)), 0)`, with the same `r` on both sides and a one-byte
/// carry. Seen through whole copies, sign extensions (which keep 0 and
/// −1), low slices and the new part of a slot's `Piece` — and a zero
/// extension only where a low slice takes no more than its source back
/// (`neg eax` on x64 reads `SubPiece(zext(mask), 0)`): what must be all
/// zeros or all ones is the low `need` bytes, and a zero-extended −1 is no
/// −1 above its source's width.
fn borrow_mask(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let mut cur = v;
    let mut need = ssa.values[v.index()].size;
    for _ in 0..8 {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        let width = |o: Option<&Operand>| operand_width(ssa, o).unwrap_or(0);
        let next = match op.code {
            OpCode::Copy if op.inputs.len() == 1 => op.inputs.first(),
            OpCode::SubPiece if low_offset(op) => op.inputs.first(),
            OpCode::IntSExt if op.inputs.len() == 1 => {
                need = need.min(width(op.inputs.first()));
                op.inputs.first()
            }
            OpCode::IntZExt if op.inputs.len() == 1 && need <= width(op.inputs.first()) => {
                op.inputs.first()
            }
            OpCode::Piece if op.inputs.len() == 2 => {
                new_part(ssa, defs, cur, op).filter(|&low| need <= width(Some(low)))
            }
            OpCode::IntSub => {
                let [Operand::Value(diff), Operand::Value(carry)] = op.inputs.as_slice() else {
                    return false;
                };
                let Some(d) = def_op(ssa, defs, *diff) else { return false };
                let same = match d.inputs.as_slice() {
                    [Operand::Value(a), Operand::Value(b)] if d.code == OpCode::IntSub => {
                        same_source(ssa, defs, *a) == same_source(ssa, defs, *b)
                    }
                    _ => false,
                };
                let one_byte = |x: ValueId| ssa.values[x.index()].size == 1;
                let carry_bit = one_byte(*carry)
                    || def_op(ssa, defs, *carry).is_some_and(|c| {
                        c.code == OpCode::IntZExt
                            && c.inputs.first().and_then(as_value).is_some_and(one_byte)
                    });
                return same && carry_bit;
            }
            _ => return false,
        };
        match next.and_then(as_value) {
            Some(next) => cur = next,
            None => return false,
        }
    }
    false
}

/// What `v` reads, for [`borrow_mask`]'s "the same `r` on both sides": the
/// value and width under a zero extension and a low slice (`zext(SubPiece(
/// eax, 0))` — each read of `r` is its own slice).
fn same_source(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> (ValueId, u16) {
    let mut cur = v;
    if let Some(op) = def_op(ssa, defs, cur)
        && op.code == OpCode::IntZExt
        && let Some(x) = op.inputs.first().and_then(as_value)
    {
        cur = x;
    }
    let size = ssa.values[cur.index()].size;
    match def_op(ssa, defs, cur) {
        Some(op) if low_offset(op) => match op.inputs.first().and_then(as_value) {
            Some(x) => (x, size),
            None => (cur, size),
        },
        _ => (cur, size),
    }
}
