use iced_x86::{Instruction, Mnemonic};
use vect_ir::{OpCode, Varnode};

use super::operand::{Emitter, read_operand, write_operand};
use super::regfile::{AF, CF, OF, PF, SF, ZF};
use crate::LiftError;

/// Записать флаги, зависящие только от результата: ZF, SF и PF.
///
/// PF считается по младшему байту — так его определяет x86, и это не описка.
pub(super) fn alu_result_flags(e: &mut Emitter<'_>, result: Varnode) {
    e.binary(OpCode::IntEqual, ZF, result, Varnode::constant(0, result.size));
    e.binary(OpCode::IntSLess, SF, result, Varnode::constant(0, result.size));

    // Чётность младшего байта: сворачиваем восемь бит в один сдвигами и xor.
    let low = e.temp(1);
    e.binary(OpCode::SubPiece, low, result, Varnode::constant(0, 1));
    let t1 = e.temp(1);
    let s4 = e.temp(1);
    e.binary(OpCode::IntRight, s4, low, Varnode::constant(4, 1));
    e.binary(OpCode::IntXor, t1, low, s4);
    let t2 = e.temp(1);
    let s2 = e.temp(1);
    e.binary(OpCode::IntRight, s2, t1, Varnode::constant(2, 1));
    e.binary(OpCode::IntXor, t2, t1, s2);
    let t3 = e.temp(1);
    let s1 = e.temp(1);
    e.binary(OpCode::IntRight, s1, t2, Varnode::constant(1, 1));
    e.binary(OpCode::IntXor, t3, t2, s1);
    let bit = e.temp(1);
    e.binary(OpCode::IntAnd, bit, t3, Varnode::constant(1, 1));
    // PF установлен при ЧЁТНОМ числе единиц, то есть когда свёртка равна нулю.
    e.binary(OpCode::IntEqual, PF, bit, Varnode::constant(0, 1));
}

/// Вспомогательный перенос: перенос из бита 3 в бит 4.
///
/// Считается по младшим полубайтам обоих операндов — то самое определение,
/// из-за которого AF нельзя вывести из результата.
pub(super) fn aux_flag(e: &mut Emitter<'_>, a: Varnode, b: Varnode, sub: bool) {
    let la = e.temp(1);
    let lb = e.temp(1);
    let byte_a = e.temp(1);
    let byte_b = e.temp(1);
    e.binary(OpCode::SubPiece, byte_a, a, Varnode::constant(0, 1));
    e.binary(OpCode::SubPiece, byte_b, b, Varnode::constant(0, 1));
    e.binary(OpCode::IntAnd, la, byte_a, Varnode::constant(0x0F, 1));
    e.binary(OpCode::IntAnd, lb, byte_b, Varnode::constant(0x0F, 1));
    if sub {
        e.binary(OpCode::IntLess, AF, la, lb);
    } else {
        let sum = e.temp(1);
        e.binary(OpCode::IntAdd, sum, la, lb);
        e.binary(OpCode::IntLess, AF, Varnode::constant(0x0F, 1), sum);
    }
}

impl super::X86Lifter {
    pub(super) fn lift_alu(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        // Одноместные: neg и not.
        if matches!(m, Mnemonic::Neg | Mnemonic::Not) {
            let a = read_operand(&mut e, insn, 0, ptr)?;
            let result = e.temp(a.size);
            match m {
                Mnemonic::Neg => {
                    e.unary(OpCode::IntNegate, result, a);
                    // CF установлен, если операнд был ненулевым.
                    e.binary(OpCode::IntNotEqual, CF, a, Varnode::constant(0, a.size));
                    e.binary(OpCode::IntSBorrow, OF, Varnode::constant(0, a.size), a);
                    aux_flag(&mut e, Varnode::constant(0, a.size), a, true);
                    alu_result_flags(&mut e, result);
                }
                // `not` не трогает ни одного флага — единственная логическая
                // инструкция, которая этого не делает.
                _ => e.unary(OpCode::IntNot, result, a),
            }
            return write_operand(&mut e, insn, 0, result, ptr, self.bits_inner());
        }

        // inc и dec: как add/sub на единицу, но CF не трогают.
        if matches!(m, Mnemonic::Inc | Mnemonic::Dec) {
            let a = read_operand(&mut e, insn, 0, ptr)?;
            let one = Varnode::constant(1, a.size);
            let result = e.temp(a.size);
            if m == Mnemonic::Inc {
                e.binary(OpCode::IntAdd, result, a, one);
                e.binary(OpCode::IntSCarry, OF, a, one);
                aux_flag(&mut e, a, one, false);
            } else {
                e.binary(OpCode::IntSub, result, a, one);
                e.binary(OpCode::IntSBorrow, OF, a, one);
                aux_flag(&mut e, a, one, true);
            }
            alu_result_flags(&mut e, result);
            return write_operand(&mut e, insn, 0, result, ptr, self.bits_inner());
        }

        // Двухместные.
        let a = read_operand(&mut e, insn, 0, ptr)?;
        let b_raw = read_operand(&mut e, insn, 1, ptr)?;
        // Непосредственный операнд приходит из `read_operand` уже приведённым
        // к ширине приёмника, так что ширины обязаны совпасть. Молча расширять
        // здесь — значит завести ветку, которая никогда не исполняется и
        // потому никогда не проверяется; а если она вдруг исполнится, это
        // означает, что изменился конвейер операндов, и узнать об этом надо
        // громко.
        if b_raw.size != a.size {
            return Err(LiftError::Unsupported(format!(
                "{m:?}: ширины операндов {} и {} разошлись",
                a.size, b_raw.size
            )));
        }
        let b = b_raw;
        let result = e.temp(a.size);

        match m {
            Mnemonic::Add => {
                e.binary(OpCode::IntAdd, result, a, b);
                e.binary(OpCode::IntCarry, CF, a, b);
                e.binary(OpCode::IntSCarry, OF, a, b);
                aux_flag(&mut e, a, b, false);
            }
            Mnemonic::Sub | Mnemonic::Cmp => {
                e.binary(OpCode::IntSub, result, a, b);
                e.binary(OpCode::IntLess, CF, a, b);
                e.binary(OpCode::IntSBorrow, OF, a, b);
                aux_flag(&mut e, a, b, true);
            }
            Mnemonic::And | Mnemonic::Test => {
                e.binary(OpCode::IntAnd, result, a, b);
                e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, OF, Varnode::constant(0, 1));
                // AF после логической операции не определён архитектурно.
                // Обнуляем, потому что так делает эта машина, и оракул это
                // проверит; если разойдёмся — разойдёмся громко.
                e.unary(OpCode::Copy, AF, Varnode::constant(0, 1));
            }
            Mnemonic::Or => {
                e.binary(OpCode::IntOr, result, a, b);
                e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, OF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, AF, Varnode::constant(0, 1));
            }
            Mnemonic::Xor => {
                e.binary(OpCode::IntXor, result, a, b);
                e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, OF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, AF, Varnode::constant(0, 1));
            }
            other => return Err(LiftError::Unsupported(format!("{other:?}"))),
        }

        alu_result_flags(&mut e, result);

        // cmp и test считают результат и выбрасывают его: они существуют ради
        // флагов.
        if matches!(m, Mnemonic::Cmp | Mnemonic::Test) {
            return Ok(());
        }
        write_operand(&mut e, insn, 0, result, ptr, self.bits_inner())
    }
}
