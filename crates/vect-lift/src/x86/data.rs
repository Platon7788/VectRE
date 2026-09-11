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
                // Непосредственный операнд — единственный, чья ширина не
                // совпадает с ячейкой: `push 5` кодирует один байт, а кладёт
                // целое слово. Декодер уже расширил значение по знаку до той
                // ширины, которую подразумевает кодировка, так что здесь
                // нужна только верная бирка размера, а не расширяющая
                // операция.
                //
                // Через `read_operand` этот путь не идёт намеренно: ширину
                // непосредственного он берёт у второго операнда, а у `push`
                // второго нет, и получается указательная ширина вместо
                // ячейки. Для 16-битной формы это была бы бирка «восемь
                // байт» на двухбайтовой ячейке — арифметика интерпретатора
                // погасила бы ошибку сама, и место осталось бы верным по
                // случайности.
                let value = if is_immediate(insn.op_kind(0)) {
                    Varnode::constant(insn.immediate(0), width)
                } else {
                    // У регистровой и памятной форм ширина обязана совпасть
                    // с шагом. Если однажды не совпадёт — это смена правил
                    // кодирования, и о ней надо узнать отказом, а не тихим
                    // сдвигом байтов.
                    let read = read_operand(&mut e, insn, 0, ptr)?;
                    if read.size != width {
                        return Err(LiftError::UnsupportedOperand {
                            mnemonic: format!("{:?}", insn.mnemonic()),
                            index: 0,
                        });
                    }
                    read
                };
                // Значение снимается ДО сдвига указателя — всегда, а не
                // только когда операнд мог оказаться самим указателем.
                // `push rsp` кладёт на стек то, чем указатель был до
                // инструкции; это оговорено прямо, и порядок «сдвинуть,
                // потом прочитать» даёт здесь число на ширину шага меньше.
                //
                // Снимок безусловный, потому что условный был бы верен по
                // разбору случаев, а разбор случаев в этом файле уже один раз
                // оказался неполным. Одна лишняя операция закрывает весь
                // класс: памятная форма и так читалась заранее собственным
                // `Load`, непосредственная — константа, а регистровая ровно
                // за этим сюда и пришла.
                let snapshot = e.temp(width);
                e.unary(OpCode::Copy, snapshot, value);

                let slot = e.temp(ptr);
                e.binary(OpCode::IntSub, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                e.unary(OpCode::Copy, slot, sp);
                e.push(Op::new(OpCode::Store, &[slot, snapshot]));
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

/// Непосредственный ли это операнд.
///
/// Перечисление, а не `_ => false` с комментарием: если iced заведёт новый
/// вид непосредственного, компилятор об этом не скажет, но список хотя бы
/// читается как список.
fn is_immediate(kind: iced_x86::OpKind) -> bool {
    use iced_x86::OpKind::*;
    matches!(
        kind,
        Immediate8
            | Immediate8_2nd
            | Immediate16
            | Immediate32
            | Immediate64
            | Immediate8to16
            | Immediate8to32
            | Immediate8to64
            | Immediate32to64
    )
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
