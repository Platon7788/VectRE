use iced_x86::{ConditionCode, Instruction, Mnemonic};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::Emitter;
use super::regfile::{CF, OF, PF, SF, ZF};
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_control(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let sp = Varnode::reg(32, ptr);

        match insn.mnemonic() {
            Mnemonic::Jmp => {
                let target = Varnode::constant(insn.near_branch_target(), 8);
                e.push(Op::new(OpCode::Branch, &[target]));
                Ok(())
            }
            Mnemonic::Call => {
                // Адрес возврата ложится на стек перед передачей управления.
                // Шаг — у декодера: у ближнего вызова он совпадает с
                // указательной шириной, но пусть это будет следствием, а не
                // предположением.
                let step = super::data::stack_delta(insn)?;
                let ret = Varnode::constant(insn.next_ip(), ptr);
                let slot = e.temp(ptr);
                e.binary(OpCode::IntSub, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                e.unary(OpCode::Copy, slot, sp);
                e.push(Op::new(OpCode::Store, &[slot, ret]));
                e.push(Op::new(
                    OpCode::Call,
                    &[Varnode::constant(insn.near_branch_target(), 8)],
                ));
                Ok(())
            }
            Mnemonic::Ret => {
                // `ret 8` — это тот же `Mnemonic::Ret`: в iced нет отдельной
                // мнемоники для формы с непосредственным операндом, есть
                // только другой `Code`. Такая инструкция снимает со стека и
                // адрес возврата, и аргументы вызывающего — соглашение
                // stdcall, то есть половина 32-битного Windows-кода. Шаг у
                // декодера уже содержит и то, и другое; указательная ширина
                // здесь была бы молчаливой недосдвижкой.
                let step = super::data::stack_delta(insn)?;
                let slot = e.temp(ptr);
                e.unary(OpCode::Copy, slot, sp);
                // Ширина адреса возврата — указательная, а не шаг: у
                // `ret imm16` шаг больше адреса.
                let target = e.temp(ptr);
                e.unary(OpCode::Load, target, slot);
                e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                e.push(Op::new(OpCode::Return, &[target]));
                Ok(())
            }
            _ => {
                let cond = condition(&mut e, insn.condition_code())?;
                let target = Varnode::constant(insn.near_branch_target(), 8);
                e.push(Op::new(OpCode::CBranch, &[target, cond]));
                Ok(())
            }
        }
    }
}

/// Предикат условного перехода, собранный из флагов.
///
/// Именно эти выражения стадия A3 будет схлопывать обратно в `a < b`: чтобы
/// схлопнуть, надо сначала записать.
fn condition(e: &mut Emitter<'_>, cc: ConditionCode) -> Result<Varnode, LiftError> {
    let out = e.temp(1);
    match cc {
        ConditionCode::e => e.unary(OpCode::Copy, out, ZF),
        ConditionCode::ne => e.unary(OpCode::BoolNot, out, ZF),
        ConditionCode::b => e.unary(OpCode::Copy, out, CF),
        ConditionCode::ae => e.unary(OpCode::BoolNot, out, CF),
        ConditionCode::s => e.unary(OpCode::Copy, out, SF),
        ConditionCode::ns => e.unary(OpCode::BoolNot, out, SF),
        ConditionCode::o => e.unary(OpCode::Copy, out, OF),
        ConditionCode::no => e.unary(OpCode::BoolNot, out, OF),
        ConditionCode::p => e.unary(OpCode::Copy, out, PF),
        ConditionCode::np => e.unary(OpCode::BoolNot, out, PF),
        ConditionCode::be => e.binary(OpCode::BoolOr, out, CF, ZF),
        ConditionCode::a => {
            let t = e.temp(1);
            e.binary(OpCode::BoolOr, t, CF, ZF);
            e.unary(OpCode::BoolNot, out, t);
        }
        // Знаковое «меньше» — это SF != OF. То самое выражение, из-за которого
        // псевдокод без схлопывания нечитаем.
        ConditionCode::l => e.binary(OpCode::IntNotEqual, out, SF, OF),
        ConditionCode::ge => e.binary(OpCode::IntEqual, out, SF, OF),
        ConditionCode::le => {
            let ne = e.temp(1);
            e.binary(OpCode::IntNotEqual, ne, SF, OF);
            e.binary(OpCode::BoolOr, out, ne, ZF);
        }
        ConditionCode::g => {
            let ne = e.temp(1);
            e.binary(OpCode::IntNotEqual, ne, SF, OF);
            let le = e.temp(1);
            e.binary(OpCode::BoolOr, le, ne, ZF);
            e.unary(OpCode::BoolNot, out, le);
        }
        other => return Err(LiftError::Unsupported(format!("condition {other:?}"))),
    }
    Ok(out)
}
