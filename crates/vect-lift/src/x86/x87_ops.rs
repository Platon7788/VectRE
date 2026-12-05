//! x87 compares, integer operands, the status and control words, and the
//! instructions whose result the model only names.
//!
//! A compare is the node `ucomisd` is: its three bytes are "less", "unordered"
//! and "equal", which the hardware keeps in the condition codes `C0`, `C2` and
//! `C3` ([`regfile::C0`]). `fnstsw` puts them in the status word.

use iced_x86::{Code, Instruction, Mnemonic, OpKind, Register};
use vect_ir::{IntrinsicId, Op, OpCode, Varnode};

use super::opaque::part;
use super::operand::{Emitter, effective_address, op_size, write_register};
use super::regfile::{self, C0, C2, C3, st};
use super::x87::{arithmetic, intrinsic, pop, push, refuse, stack_reg};
use crate::LiftError;

/// Whether `m` is an instruction of this module.
pub(super) fn is_x87_op(m: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        m,
        M::Fcom
            | M::Fcomp
            | M::Fcompp
            | M::Fucom
            | M::Fucomp
            | M::Fucompp
            | M::Ftst
            | M::Ficom
            | M::Ficomp
            | M::Fcomi
            | M::Fcomip
            | M::Fucomi
            | M::Fucomip
            | M::Fild
            | M::Fist
            | M::Fistp
            | M::Fisttp
            | M::Fiadd
            | M::Fisub
            | M::Fisubr
            | M::Fimul
            | M::Fidiv
            | M::Fidivr
            | M::Fnstsw
            | M::Fstsw
            | M::Fnstcw
            | M::Fstcw
            | M::Fldcw
            | M::Fsqrt
            | M::Fsin
            | M::Fcos
            | M::Frndint
            | M::F2xm1
            | M::Fscale
            | M::Fprem
            | M::Fprem1
            | M::Fpatan
            | M::Fyl2x
            | M::Fyl2xp1
            | M::Fptan
            | M::Fsincos
            | M::Fxam
            | M::Fldpi
            | M::Fldl2e
            | M::Fldl2t
            | M::Fldlg2
            | M::Fldln2
    )
}

fn node(code: Code) -> OpCode {
    OpCode::Intrinsic(IntrinsicId(code as u32))
}

/// The memory operand as a double: a `double`, or a `float` or integer widened
/// by the node that says so.
pub(super) fn memory(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    ptr: u16,
) -> Result<Varnode, LiftError> {
    let size = op_size(insn, 0).ok_or_else(|| refuse(insn, 0))?;
    let addr = effective_address(e, insn, ptr)?;
    let integer = matches!(
        insn.memory_size(),
        iced_x86::MemorySize::Int16 | iced_x86::MemorySize::Int32 | iced_x86::MemorySize::Int64
    );
    if !matches!((integer, size), (true, 2 | 4 | 8) | (false, 4 | 8)) {
        return Err(refuse(insn, 0));
    }
    let mut raw = e.temp(size);
    e.push(Op::with_output(OpCode::Load, raw, &[addr]));
    if !integer && size == 8 {
        return Ok(raw);
    }
    if size == 2 {
        let wide = e.temp(4);
        e.unary(OpCode::IntSExt, wide, raw);
        raw = wide;
    }
    let code = match (integer, size) {
        (true, 8) => Code::Fild_m64int,
        (true, _) => Code::Fild_m32int,
        (false, _) => Code::Fld_m32fp,
    };
    let value = e.temp(8);
    e.unary(node(code), value, raw);
    Ok(value)
}

impl super::X86Lifter {
    pub(super) fn lift_x87_op(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        use Mnemonic as M;
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();
        match m {
            M::Fild => {
                let value = memory(&mut e, insn, ptr)?;
                return push(&mut e, value);
            }
            M::Fiadd | M::Fisub | M::Fisubr | M::Fimul | M::Fidiv | M::Fidivr => {
                let value = memory(&mut e, insn, ptr)?;
                arithmetic(&mut e, m, st(0), value);
            }
            M::Fist | M::Fistp | M::Fisttp => {
                let size = op_size(insn, 0).ok_or_else(|| refuse(insn, 0))?;
                let addr = effective_address(&mut e, insn, ptr)?;
                let value = e.temp(size);
                e.unary(intrinsic(insn), value, st(0));
                e.push(Op::new(OpCode::Store, &[addr, value]));
                if m != M::Fist {
                    pop(&mut e);
                }
            }
            M::Fnstsw | M::Fstsw => {
                let word = status(&mut e);
                match insn.op0_kind() {
                    OpKind::Register => {
                        write_register(&mut e, Register::AX, word, self.bits_inner())
                            .expect("ax has a slot");
                    }
                    _ => {
                        let addr = effective_address(&mut e, insn, ptr)?;
                        e.push(Op::new(OpCode::Store, &[addr, word]));
                    }
                }
            }
            // The control word is process state, as `MXCSR` is: the node reads
            // or writes it without naming it.
            M::Fnstcw | M::Fstcw => {
                let addr = effective_address(&mut e, insn, ptr)?;
                let word = e.temp(2);
                e.push(Op::with_output(node(Code::Fnstcw_m2byte), word, &[]));
                e.push(Op::new(OpCode::Store, &[addr, word]));
            }
            M::Fldcw => {
                let addr = effective_address(&mut e, insn, ptr)?;
                let word = e.temp(2);
                e.unary(OpCode::Load, word, addr);
                e.push(Op::new(intrinsic(insn), &[word]));
            }
            M::Fsqrt | M::Fsin | M::Fcos | M::Frndint | M::F2xm1 => {
                e.unary(intrinsic(insn), st(0), st(0));
            }
            M::Fscale | M::Fprem | M::Fprem1 => {
                let code = insn.code() as u32;
                let value = e.temp(8);
                e.binary(intrinsic(insn), value, st(0), st(1));
                // `fprem` says in C2 whether it is done, and the quotient's low
                // bits in the others.
                if m != M::Fscale {
                    for (k, flag) in (1..).zip([C0, C2, C3]) {
                        e.binary(OpCode::Intrinsic(part(code, k)), flag, st(0), st(1));
                    }
                }
                e.unary(OpCode::Copy, st(0), value);
            }
            M::Fxam => {
                for (k, flag) in (1..).zip([C0, C2, C3]) {
                    e.unary(OpCode::Intrinsic(part(insn.code() as u32, k)), flag, st(0));
                }
            }
            M::Fpatan | M::Fyl2x | M::Fyl2xp1 => {
                e.binary(intrinsic(insn), st(1), st(0), st(1));
                pop(&mut e);
            }
            // The result goes to ST0 and a second one above it; C2 says that
            // the argument was out of range.
            M::Fptan | M::Fsincos => {
                let code = insn.code() as u32;
                let (low, high) = (e.temp(8), e.temp(8));
                e.unary(intrinsic(insn), low, st(0));
                e.unary(OpCode::Intrinsic(part(code, 1)), high, st(0));
                e.unary(OpCode::Intrinsic(part(code, 2)), C2, st(0));
                e.unary(OpCode::Copy, st(0), low);
                return push(&mut e, high);
            }
            M::Fldpi | M::Fldl2e | M::Fldl2t | M::Fldlg2 | M::Fldln2 => {
                let value = e.temp(8);
                e.push(Op::with_output(intrinsic(insn), value, &[]));
                return push(&mut e, value);
            }
            _ => return self.lift_x87_compare(insn, &mut e, ptr),
        }
        Ok(())
    }

    fn lift_x87_compare(
        &self,
        insn: &Instruction,
        e: &mut Emitter<'_>,
        ptr: u16,
    ) -> Result<(), LiftError> {
        use Mnemonic as M;
        let m = insn.mnemonic();
        let other = match (insn.op_count(), m) {
            (_, M::Ftst) => Varnode::constant(0, 8),
            (0, _) => st(1),
            (n, _) if insn.op0_kind() == OpKind::Register => stack_reg(insn, n - 1)?,
            _ => memory(e, insn, ptr)?,
        };
        let result = e.temp(3);
        e.binary(node(Code::Fcom_st0_sti), result, st(0), other);
        let flags = match m {
            M::Fcomi | M::Fcomip | M::Fucomi | M::Fucomip => {
                for flag in [regfile::OF, regfile::SF, regfile::AF] {
                    e.unary(OpCode::Copy, flag, Varnode::constant(0, 1));
                }
                [regfile::CF, regfile::PF, regfile::ZF]
            }
            _ => [C0, C2, C3],
        };
        for (k, flag) in (0..).zip(flags) {
            e.binary(OpCode::SubPiece, flag, result, Varnode::constant(k, 1));
        }
        let pops = match m {
            M::Fcomp | M::Fucomp | M::Ficomp | M::Fcomip | M::Fucomip => 1,
            M::Fcompp | M::Fucompp => 2,
            _ => 0,
        };
        for _ in 0..pops {
            pop(e);
        }
        Ok(())
    }
}

/// Whether the node changes a value on its way between memory and an x87
/// register.
#[must_use]
pub fn is_x87_transfer(id: IntrinsicId) -> bool {
    let Ok(code) = Code::try_from(id.0 as usize) else { return false };
    matches!(
        code,
        Code::Fild_m32int
            | Code::Fild_m64int
            | Code::Fld_m32fp
            | Code::Fld_m64fp
            | Code::Fst_m32fp
            | Code::Fstp_m32fp
            | Code::Fist_m16int
            | Code::Fist_m32int
            | Code::Fistp_m16int
            | Code::Fistp_m32int
            | Code::Fistp_m64int
            | Code::Fisttp_m16int
            | Code::Fisttp_m32int
            | Code::Fisttp_m64int
    )
}

/// The status word. The node reads the condition codes; the rest of it — the
/// top of the stack, the exceptions, `C1` — nobody knows.
fn status(e: &mut Emitter<'_>) -> Varnode {
    let word = e.temp(2);
    e.push(Op::with_output(OpCode::Intrinsic(status_word()), word, &[C0, C2, C3]));
    word
}

/// The node that makes the status word of `C0`, `C2` and `C3`.
#[must_use]
pub fn status_word() -> IntrinsicId {
    part(Code::Fnstsw_AX as u32, 1)
}

/// The node for a condition code no manual defines at that place: 0, 1 and 2
/// for `C0`, `C2` and `C3`.
#[must_use]
pub fn undefined_code(k: u32) -> IntrinsicId {
    part(Code::Fnstsw_AX as u32, 2 + k)
}
