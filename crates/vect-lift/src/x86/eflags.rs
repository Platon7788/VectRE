//! `pushf`/`pushfd`/`pushfq` и `popf`/`popfd`/`popfq`: слово флагов на стеке.
//!
//! Слово собирается из семи флагов модели поверх `EFLAGS_FIXED`; остальные
//! биты — граница модели, записанная в `regfile`. Ширина и шаг стека — у
//! декодера, как у `push`/`pop`.

use iced_x86::Instruction;
use vect_ir::{Op, OpCode, Varnode};

use super::data::stack_delta;
use super::operand::Emitter;
use super::regfile::{EFLAGS_FIXED, FLAG_BITS};
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_pushf(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let sp = Varnode::reg(32, ptr);
        let step = stack_delta(insn)?;
        let width = u16::try_from(step.unsigned_abs()).map_err(|_| {
            LiftError::Unsupported(format!("{:?}: шаг стека не помещается", insn.mnemonic()))
        })?;

        let word = e.temp(width);
        e.unary(OpCode::Copy, word, Varnode::constant(EFLAGS_FIXED, width));
        for (flag, bit) in FLAG_BITS {
            let wide = e.temp(width);
            e.unary(OpCode::IntZExt, wide, flag);
            let placed = e.temp(width);
            e.binary(OpCode::IntLeft, placed, wide, Varnode::constant(u64::from(bit), width));
            e.binary(OpCode::IntOr, word, word, placed);
        }
        let slot = e.temp(ptr);
        e.binary(OpCode::IntSub, sp, sp, Varnode::constant(step.unsigned_abs(), ptr));
        e.unary(OpCode::Copy, slot, sp);
        e.push(Op::new(OpCode::Store, &[slot, word]));
        Ok(())
    }

    pub(super) fn lift_popf(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let sp = Varnode::reg(32, ptr);
        let step = stack_delta(insn)?;
        let width = u16::try_from(step.unsigned_abs()).map_err(|_| {
            LiftError::Unsupported(format!("{:?}: шаг стека не помещается", insn.mnemonic()))
        })?;

        let slot = e.temp(ptr);
        e.unary(OpCode::Copy, slot, sp);
        let word = e.temp(width);
        e.unary(OpCode::Load, word, slot);
        e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(step.unsigned_abs(), ptr));
        for (flag, bit) in FLAG_BITS {
            let shifted = e.temp(width);
            e.binary(OpCode::IntRight, shifted, word, Varnode::constant(u64::from(bit), width));
            let low = e.temp(1);
            e.binary(OpCode::SubPiece, low, shifted, Varnode::constant(0, 1));
            e.binary(OpCode::IntAnd, flag, low, Varnode::constant(1, 1));
        }
        Ok(())
    }
}
