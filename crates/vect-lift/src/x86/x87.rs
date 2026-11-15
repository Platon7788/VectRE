//! x87: the stack MSVC x86 uses to return a `double` (`fld qword [x]; ret`
//! in the callee, `call f; fstp qword [y]` in the caller) and for a few
//! leftovers of x87 arithmetic.
//!
//! ## Model
//!
//! Eight slots `ST0..ST7` ([`regfile::st`]) hold the logical stack positions,
//! eight bytes each: the IEEE-754 double the position holds. TOP and the tag
//! word are not stored — a push and a pop move values between positions
//! instead, exactly as the hardware's renaming does: a pop makes the old
//! `ST0` register the new `ST7` (TOP + 1), a push overwrites the old `ST7`
//! register and makes it `ST0` (TOP − 1). Values, not tags: a stack fault
//! (push onto a full stack, pop of an empty one) is not modelled.
//!
//! Eight bytes, not ten: the hardware holds 80 bits, but every form lifted
//! exactly here moves a double in and out unchanged. `fld m64` widens a
//! double without loss and `fst m64` narrows it back exactly — except a
//! signalling NaN, which `fld` quiets (sets the mantissa's top bit), and so
//! does the lift. Forms that compute or convert (`fadd`, `fmul`, `fst m32`,
//! `fld m32`, ...) round at 80 or 32 bits: they are `Intrinsic` nodes named
//! by their encoding, like scalar SSE arithmetic, and say only what they
//! read and write. `fld m80`/`fstp m80`, integer loads and stores (`fild`,
//! `fistp`), compares and the status word (`fcom`, `fnstsw`) are refused by
//! name: none of them is exact in this model.
use iced_x86::{Instruction, Mnemonic, OpKind};
use vect_ir::{IntrinsicId, Op, OpCode, Varnode};

use super::operand::{Emitter, effective_address, op_size};
use super::regfile::{self, st};
use crate::LiftError;

/// Whether `m` is an x87 instruction this module lifts.
pub(super) fn is_x87(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Fld
            | Mnemonic::Fldz
            | Mnemonic::Fld1
            | Mnemonic::Fst
            | Mnemonic::Fstp
            | Mnemonic::Fxch
            | Mnemonic::Fchs
            | Mnemonic::Fabs
            | Mnemonic::Fadd
            | Mnemonic::Faddp
            | Mnemonic::Fsub
            | Mnemonic::Fsubp
            | Mnemonic::Fsubr
            | Mnemonic::Fsubrp
            | Mnemonic::Fmul
            | Mnemonic::Fmulp
            | Mnemonic::Fdiv
            | Mnemonic::Fdivp
            | Mnemonic::Fdivr
            | Mnemonic::Fdivrp
    )
}

/// The sign bit of a double.
const SIGN: u64 = 1 << 63;

impl super::X86Lifter {
    pub(super) fn lift_x87(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();
        match m {
            Mnemonic::Fldz => push(&mut e, Varnode::constant(0, 8)),
            Mnemonic::Fld1 => push(&mut e, Varnode::constant(0x3FF0_0000_0000_0000, 8)),
            Mnemonic::Fld => match insn.op0_kind() {
                OpKind::Register => {
                    let src = stack_reg(insn, 0)?;
                    let t = e.temp(8);
                    e.unary(OpCode::Copy, t, src);
                    push(&mut e, t)
                }
                OpKind::Memory => match op_size(insn, 0) {
                    Some(8) => {
                        let addr = effective_address(&mut e, insn, ptr)?;
                        let raw = e.temp(8);
                        e.push(Op::with_output(OpCode::Load, raw, &[addr]));
                        let quiet = quieted(&mut e, raw);
                        push(&mut e, quiet)
                    }
                    Some(4) => {
                        let addr = effective_address(&mut e, insn, ptr)?;
                        let raw = e.temp(4);
                        e.push(Op::with_output(OpCode::Load, raw, &[addr]));
                        let wide = e.temp(8);
                        e.unary(intrinsic(insn), wide, raw);
                        push(&mut e, wide)
                    }
                    _ => Err(refuse(insn, 0)),
                },
                _ => Err(refuse(insn, 0)),
            },
            Mnemonic::Fst | Mnemonic::Fstp => {
                match insn.op0_kind() {
                    OpKind::Register => {
                        let dst = stack_reg(insn, 0)?;
                        if dst != st(0) {
                            e.unary(OpCode::Copy, dst, st(0));
                        }
                    }
                    OpKind::Memory => match op_size(insn, 0) {
                        Some(8) => {
                            let addr = effective_address(&mut e, insn, ptr)?;
                            e.push(Op::new(OpCode::Store, &[addr, st(0)]));
                        }
                        Some(4) => {
                            let addr = effective_address(&mut e, insn, ptr)?;
                            let narrow = e.temp(4);
                            e.unary(intrinsic(insn), narrow, st(0));
                            e.push(Op::new(OpCode::Store, &[addr, narrow]));
                        }
                        _ => return Err(refuse(insn, 0)),
                    },
                    _ => return Err(refuse(insn, 0)),
                }
                if m == Mnemonic::Fstp {
                    pop(&mut e);
                }
                Ok(())
            }
            Mnemonic::Fxch => {
                let other = match insn.op_count() {
                    0 => st(1),
                    _ => stack_reg(insn, insn.op_count() - 1)?,
                };
                let t = e.temp(8);
                e.unary(OpCode::Copy, t, st(0));
                e.unary(OpCode::Copy, st(0), other);
                e.unary(OpCode::Copy, other, t);
                Ok(())
            }
            // Sign operations are exact on the double's bits as on 80 bits.
            Mnemonic::Fchs => {
                e.binary(OpCode::IntXor, st(0), st(0), Varnode::constant(SIGN, 8));
                Ok(())
            }
            Mnemonic::Fabs => {
                e.binary(OpCode::IntAnd, st(0), st(0), Varnode::constant(!SIGN, 8));
                Ok(())
            }
            _ => self.lift_x87_arith(insn, &mut e, ptr),
        }
    }

    /// `fadd`/`fsub`/`fsubr`/`fmul`/`fdiv`/`fdivr` and their popping forms:
    /// `dst = op(dst, src)` as an intrinsic of the encoding.
    fn lift_x87_arith(
        &self,
        insn: &Instruction,
        e: &mut Emitter<'_>,
        ptr: u16,
    ) -> Result<(), LiftError> {
        let pops = matches!(
            insn.mnemonic(),
            Mnemonic::Faddp
                | Mnemonic::Fsubp
                | Mnemonic::Fsubrp
                | Mnemonic::Fmulp
                | Mnemonic::Fdivp
                | Mnemonic::Fdivrp
        );
        let (dst, src) = match (insn.op_count(), insn.op0_kind()) {
            // `fadd m64`: ST0 with the memory operand.
            (1, OpKind::Memory) => {
                let size = op_size(insn, 0).filter(|s| matches!(s, 4 | 8));
                let size = size.ok_or_else(|| refuse(insn, 0))?;
                let addr = effective_address(e, insn, ptr)?;
                let v = e.temp(size);
                e.push(Op::with_output(OpCode::Load, v, &[addr]));
                (st(0), v)
            }
            (2, OpKind::Register) => (stack_reg(insn, 0)?, stack_reg(insn, 1)?),
            // `faddp` without operands is `faddp st(1), st(0)`.
            (0, _) => (st(1), st(0)),
            _ => return Err(refuse(insn, 0)),
        };
        e.binary(intrinsic(insn), dst, dst, src);
        if pops {
            pop(e);
        }
        Ok(())
    }
}

/// The intrinsic of this encoding (iced `Code`), as `lift_intrinsic` names it.
fn intrinsic(insn: &Instruction) -> OpCode {
    OpCode::Intrinsic(IntrinsicId(insn.code() as u32))
}

/// The stack register operand `i` (`st(k)`), or a refusal.
fn stack_reg(insn: &Instruction, i: u32) -> Result<Varnode, LiftError> {
    if insn.op_kind(i) != OpKind::Register {
        return Err(refuse(insn, i));
    }
    regfile::varnode_of(insn.op_register(i))
        .filter(|v| (0..8).any(|k| *v == st(k)))
        .ok_or_else(|| refuse(insn, i))
}

fn refuse(insn: &Instruction, index: u32) -> LiftError {
    LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index }
}

/// Push `v` (read before any position moves): every position moves one down,
/// the old `ST7` is overwritten.
fn push(e: &mut Emitter<'_>, v: Varnode) -> Result<(), LiftError> {
    for k in (1..8).rev() {
        e.unary(OpCode::Copy, st(k), st(k - 1));
    }
    e.unary(OpCode::Copy, st(0), v);
    Ok(())
}

/// Pop: every position moves one up, the old `ST0` becomes `ST7` (its
/// register, now empty, keeps the value).
fn pop(e: &mut Emitter<'_>) {
    let old = e.temp(8);
    e.unary(OpCode::Copy, old, st(0));
    for k in 0..7 {
        e.unary(OpCode::Copy, st(k), st(k + 1));
    }
    e.unary(OpCode::Copy, st(7), old);
}

/// `v` with a signalling NaN quieted, as `fld m64` converts it: a NaN
/// (exponent all ones, mantissa non-zero) gets the mantissa's top bit.
fn quieted(e: &mut Emitter<'_>, v: Varnode) -> Varnode {
    let exp = e.temp(8);
    e.binary(OpCode::IntRight, exp, v, Varnode::constant(52, 8));
    let exp11 = e.temp(8);
    e.binary(OpCode::IntAnd, exp11, exp, Varnode::constant(0x7FF, 8));
    let all_ones = e.temp(1);
    e.binary(OpCode::IntEqual, all_ones, exp11, Varnode::constant(0x7FF, 8));
    let man = e.temp(8);
    e.binary(OpCode::IntAnd, man, v, Varnode::constant(0x000F_FFFF_FFFF_FFFF, 8));
    let nonzero = e.temp(1);
    e.binary(OpCode::IntNotEqual, nonzero, man, Varnode::constant(0, 8));
    let nan = e.temp(1);
    e.binary(OpCode::BoolAnd, nan, all_ones, nonzero);
    let wide = e.temp(8);
    e.unary(OpCode::IntZExt, wide, nan);
    let bit = e.temp(8);
    e.binary(OpCode::IntLeft, bit, wide, Varnode::constant(51, 8));
    let out = e.temp(8);
    e.binary(OpCode::IntOr, out, v, bit);
    out
}
