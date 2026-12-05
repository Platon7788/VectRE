//! x87: the stack MSVC x86 uses to return a `double` (`fld qword [x]; ret`
//! in the callee, `call f; fstp qword [y]` in the caller) and for a few
//! leftovers of x87 arithmetic.
//!
//! ## Model
//!
//! Eight slots `ST0..ST7` ([`regfile::st`]) hold the logical stack positions,
//! eight bytes each: the IEEE-754 double the position holds. TOP and the tag
//! word are not stored — a push and a pop move values between positions
//! instead: a pop moves every position one up, a push moves them one down and
//! overwrites the old `ST7`. Values, not tags: a stack fault
//! (push onto a full stack, pop of an empty one) is not modelled.
//!
//! Eight bytes, not ten: the hardware holds 80 bits, but every form lifted
//! exactly here moves a double in and out unchanged. `fld m64` widens a
//! double without loss and `fst m64` narrows it back exactly — except a
//! signalling NaN, which `fld` quiets (sets the mantissa's top bit). That and
//! the forms that compute or convert (`fadd`, `fmul`, `fst m32`, ...) are
//! `Intrinsic` nodes named by an encoding, like scalar SSE arithmetic.
//! `scalar_fp` says what they compute, and which of them round as the control
//! word says: their result may hold more or fewer bits than a double.
//! Integers, compares, the status word and the rest are in `x87_ops`;
//! `fld m80` and `fstp m80` are refused.
use iced_x86::{Code, Instruction, Mnemonic, OpKind};
use vect_ir::{IntrinsicId, Op, OpCode, Varnode};

use super::operand::{Emitter, effective_address, op_size};
use super::regfile::{self, st};
use super::x87_ops::memory;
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

/// A number above iced's encodings, for a node that is no instruction.
const X87_CALL: u32 = 0xFFFF;

/// The number of an opaque node for a call that is given values on the x87
/// stack: part 0 names the values, part `k + 1` is what the call leaves in
/// `ST(k)`.
#[must_use]
pub fn x87_call(part: u8) -> IntrinsicId {
    super::opaque::part(X87_CALL, part.into())
}

/// Whether `id` is a node of [`x87_call`].
#[must_use]
pub fn is_x87_call(id: IntrinsicId) -> bool {
    // Part 0 and a value for each of the eight registers.
    matches!(super::opaque::encoding(id), (X87_CALL, 0..=8))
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
                        let quiet = e.temp(8);
                        e.unary(intrinsic(insn), quiet, raw);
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
    /// `dst = dst OP src`, with the operands exchanged in the reversed forms.
    fn lift_x87_arith(
        &self,
        insn: &Instruction,
        e: &mut Emitter<'_>,
        ptr: u16,
    ) -> Result<(), LiftError> {
        use Mnemonic as M;
        let m = insn.mnemonic();
        let pops = matches!(m, M::Faddp | M::Fsubp | M::Fsubrp | M::Fmulp | M::Fdivp | M::Fdivrp);
        let (dst, src) = match (insn.op_count(), insn.op0_kind()) {
            // `fadd m64`: ST0 with the memory operand.
            (1, OpKind::Memory) => (st(0), memory(e, insn, ptr)?),
            (2, OpKind::Register) => (stack_reg(insn, 0)?, stack_reg(insn, 1)?),
            // `faddp` without operands is `faddp st(1), st(0)`.
            (0, _) => (st(1), st(0)),
            _ => return Err(refuse(insn, 0)),
        };
        arithmetic(e, m, dst, src);
        if pops {
            pop(e);
        }
        Ok(())
    }
}

/// `dst = dst OP src` of the mnemonic `m`, as the node of that operation.
pub(super) fn arithmetic(e: &mut Emitter<'_>, m: Mnemonic, dst: Varnode, src: Varnode) {
    use Mnemonic as M;
    let code = match m {
        M::Fadd | M::Faddp | M::Fiadd => Code::Fadd_st0_sti,
        M::Fmul | M::Fmulp | M::Fimul => Code::Fmul_st0_sti,
        M::Fsub | M::Fsubp | M::Fisub | M::Fsubr | M::Fsubrp | M::Fisubr => Code::Fsub_st0_sti,
        _ => Code::Fdiv_st0_sti,
    };
    let reversed = matches!(m, M::Fsubr | M::Fsubrp | M::Fisubr | M::Fdivr | M::Fdivrp | M::Fidivr);
    let (a, b) = if reversed { (src, dst) } else { (dst, src) };
    e.binary(OpCode::Intrinsic(IntrinsicId(code as u32)), dst, a, b);
}

/// The intrinsic of this encoding (iced `Code`), as `lift_intrinsic` names it.
pub(super) fn intrinsic(insn: &Instruction) -> OpCode {
    OpCode::Intrinsic(IntrinsicId(insn.code() as u32))
}

/// The stack register operand `i` (`st(k)`), or a refusal.
pub(super) fn stack_reg(insn: &Instruction, i: u32) -> Result<Varnode, LiftError> {
    if insn.op_kind(i) != OpKind::Register {
        return Err(refuse(insn, i));
    }
    regfile::varnode_of(insn.op_register(i))
        .filter(|v| (0..8).any(|k| *v == st(k)))
        .ok_or_else(|| refuse(insn, i))
}

pub(super) fn refuse(insn: &Instruction, index: u32) -> LiftError {
    LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index }
}

/// Push `v` (read before any position moves): every position moves one down,
/// the old `ST7` is overwritten.
pub(super) fn push(e: &mut Emitter<'_>, v: Varnode) -> Result<(), LiftError> {
    for k in (1..8).rev() {
        e.unary(OpCode::Copy, st(k), st(k - 1));
    }
    e.unary(OpCode::Copy, st(0), v);
    Ok(())
}

/// Pop: every position moves one up. The register of the old `ST0` is empty
/// now, and `ST7` keeps what it held: a call puts its result in `ST0` without
/// a push, so with the popped value in `ST7` each `call f; fstp` would turn the
/// stack by one, and a value popped long ago would return to `ST0`.
pub(super) fn pop(e: &mut Emitter<'_>) {
    for k in 0..7 {
        e.unary(OpCode::Copy, st(k), st(k + 1));
    }
}
