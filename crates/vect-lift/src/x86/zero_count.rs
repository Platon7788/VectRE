//! TZCNT/LZCNT on a target with the corresponding CPU feature enabled.
//! SDM Vol.2: zero input produces operand width; only CF/ZF are defined.
use super::operand::{Emitter, op_size, read_operand, write_operand};
use super::regfile::{CF, ZF};
use crate::LiftError;
use iced_x86::{Instruction, Mnemonic, OpKind};
use vect_ir::{FuncIr, OpCode, Varnode};

impl super::X86Lifter {
    pub(super) fn lift_zero_count(
        &self,
        insn: &Instruction,
        out: &mut FuncIr,
    ) -> Result<(), LiftError> {
        let w = op_size(insn, 0).ok_or_else(|| LiftError::UnsupportedOperand {
            mnemonic: format!("{:?}", insn.mnemonic()),
            index: 0,
        })?;
        if !matches!(w, 2 | 4 | 8) || insn.op0_kind() != OpKind::Register || insn.has_lock_prefix()
        {
            return Err(LiftError::Unsupported(format!(
                "{:?}: width/destination/prefix",
                insn.mnemonic()
            )));
        }
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let input = read_operand(&mut e, insn, 1, ptr)?;
        if input.size != w {
            return Err(LiftError::UnsupportedOperand {
                mnemonic: format!("{:?}", insn.mnemonic()),
                index: 1,
            });
        }
        let leading = insn.mnemonic() == Mnemonic::Lzcnt;
        let width = u64::from(w) * 8;
        let zero = Varnode::constant(0, w);
        // Source is consumed before destination write, including dst==src.
        e.binary(OpCode::IntEqual, CF, input, zero);
        let mut work = input;
        let mut count = zero;
        let mut step = width / 2;
        while step != 0 {
            let part = e.temp(w);
            if leading {
                e.binary(OpCode::IntRight, part, work, Varnode::constant(width - step, w));
            } else {
                e.binary(OpCode::IntAnd, part, work, Varnode::constant((1u64 << step) - 1, w));
            }
            let empty = e.temp(1);
            e.binary(OpCode::IntEqual, empty, part, zero);
            let take = e.temp(w);
            e.unary(OpCode::IntZExt, take, empty);
            let shift = e.temp(w);
            e.binary(OpCode::IntMult, shift, take, Varnode::constant(step, w));
            let next_work = e.temp(w);
            e.binary(
                if leading { OpCode::IntLeft } else { OpCode::IntRight },
                next_work,
                work,
                shift,
            );
            let next_count = e.temp(w);
            e.binary(OpCode::IntAdd, next_count, count, shift);
            work = next_work;
            count = next_count;
            step /= 2;
        }
        let last = e.temp(w);
        e.binary(
            OpCode::IntAnd,
            last,
            work,
            Varnode::constant(if leading { 1u64 << (width - 1) } else { 1 }, w),
        );
        let empty = e.temp(1);
        e.binary(OpCode::IntEqual, empty, last, zero);
        let take = e.temp(w);
        e.unary(OpCode::IntZExt, take, empty);
        let result = e.temp(w);
        e.binary(OpCode::IntAdd, result, count, take);
        e.binary(OpCode::IntEqual, ZF, result, zero);
        write_operand(&mut e, insn, 0, result, ptr, self.bits_inner())
    }
}
