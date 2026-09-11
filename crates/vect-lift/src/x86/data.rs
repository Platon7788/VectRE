use iced_x86::{Instruction, Mnemonic};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::{Emitter, effective_address, read_operand, write_operand};
use super::regfile;
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_data(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        // RSP лежит по смещению 4 * 8 — в порядке кодирования x86.
        // Ширина — указательная: в 32-битном режиме это ESP, то же смещение.
        let sp = Varnode::reg(32, ptr);

        match insn.mnemonic() {
            Mnemonic::Mov => {
                let src = read_operand(&mut e, insn, 1, ptr)?;
                write_operand(&mut e, insn, 0, src, ptr, bits)
            }
            Mnemonic::Lea => {
                // Единственная инструкция, которой нужен адрес, а не то, что
                // по нему лежит.
                let addr = effective_address(&mut e, insn, ptr)?;
                write_operand(&mut e, insn, 0, addr, ptr, bits)
            }
            Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                let src = read_operand(&mut e, insn, 1, ptr)?;
                let dst = regfile::varnode_of(insn.op_register(0)).ok_or(
                    LiftError::UnsupportedOperand {
                        mnemonic: format!("{:?}", insn.mnemonic()),
                        index: 0,
                    },
                )?;
                let widened = e.temp(dst.size);
                let code = if insn.mnemonic() == Mnemonic::Movzx {
                    OpCode::IntZExt
                } else {
                    OpCode::IntSExt
                };
                e.unary(code, widened, src);
                write_operand(&mut e, insn, 0, widened, ptr, bits)
            }
            Mnemonic::Push => {
                let step = stack_delta(insn)?;
                let width = slot_width(insn, step)?;
                let value = read_operand(&mut e, insn, 0, ptr)?;
                // Непосредственный операнд уже ячейки: `push 5` кладёт на стек
                // целое слово, знаково расширив единицу. Регистровые и
                // памятные формы сюда не попадают — там ширина совпадает с
                // шагом.
                let value = if value.size == width {
                    value
                } else {
                    let widened = e.temp(width);
                    e.unary(OpCode::IntSExt, widened, value);
                    widened
                };
                let slot = e.temp(ptr);
                e.binary(OpCode::IntSub, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                e.unary(OpCode::Copy, slot, sp);
                e.push(Op::new(OpCode::Store, &[slot, value]));
                Ok(())
            }
            Mnemonic::Pop => {
                let step = stack_delta(insn)?;
                let width = slot_width(insn, step)?;
                let slot = e.temp(ptr);
                e.unary(OpCode::Copy, slot, sp);
                let value = e.temp(width);
                e.unary(OpCode::Load, value, slot);
                e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                write_operand(&mut e, insn, 0, value, ptr, bits)
            }
            other => Err(LiftError::Unsupported(format!("{other:?}"))),
        }
    }
}

/// На сколько байт инструкция двигает указатель стека — со знаком.
///
/// Не ширина режима. `push ax` двигает его на два, `ret 8` — на восемь плюс
/// восемь. Зашитая указательная ширина верна для самых частых форм и молча
/// неверна для остальных, а расхождение оракул увидит, только если тест
/// соберёт именно эту форму. Число берётся у декодера — из той же таблицы,
/// из которой его берёт remu64, так что сравнение остаётся сравнением с
/// железом, а не спором двух догадок.
///
/// Ноль означает «этой инструкции нет в таблице». Для push/pop/call/ret это
/// невозможно; если случилось — отказ, а не движение на ноль.
pub(super) fn stack_delta(insn: &Instruction) -> Result<i64, LiftError> {
    let delta = i64::from(insn.stack_pointer_increment());
    if delta == 0 {
        return Err(LiftError::Unsupported(format!(
            "{:?}: у декодера нет шага стека",
            insn.mnemonic()
        )));
    }
    Ok(delta)
}

/// Ширина ячейки, которую push кладёт, а pop забирает.
///
/// Для них она равна модулю шага: у `push`/`pop` нет формы с довеском к
/// указателю, в отличие от `ret imm16`. Поэтому помощник существует отдельно
/// и к `ret` не применяется.
fn slot_width(insn: &Instruction, step: i64) -> Result<u16, LiftError> {
    u16::try_from(step.unsigned_abs()).map_err(|_| {
        LiftError::Unsupported(format!("{:?}: шаг стека не помещается в ширину", insn.mnemonic()))
    })
}
