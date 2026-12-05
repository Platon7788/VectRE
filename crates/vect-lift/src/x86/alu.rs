use iced_x86::{Instruction, Mnemonic, OpKind};
use vect_ir::{OpCode, Space, Varnode};

use super::operand::{Emitter, read_operand, write_operand};
use super::regfile::{self, AF, CF, OF, PF, SF, ZF};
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

/// `a ± b ± CF` с флагами через удвоенную ширину.
///
/// Пишет `result`, `CF`, `OF`, `AF`; ZF/SF/PF — `alu_result_flags`, как у
/// всех. Перенос и переполнение считаются в ширине `2·w`, где трём слагаемым
/// не тесно: `CF` — старшая половина беззнаковой точной суммы ненулевая (для
/// вычитания — точная разность отрицательна), `OF` — знаковая точная сумма
/// не равна знаковому расширению усечённого результата. Одна схема на оба
/// флага. «Или» двух переносов от двух сложений здесь не годится: для `OF`
/// оно неверно (`MIN − 0 − 1` переполняется на втором шаге, первый чист, а
/// `SBORROW(partial, 1)` этого не видит так, как видит точная арифметика), а
/// писать два разных приёма для двух флагов одной инструкции — лишний способ
/// ошибиться в одном из них.
///
/// Инвариант: входной `CF` читается **до** любой записи в `CF`. Копия `cf`
/// берётся первой операцией функции, и всё ниже — включая AF, который тоже
/// зависит от переноса на входе, — читает только её. Это не случайность:
/// `CF` здесь и вход, и выход, и стоит переставить строки — инструкция
/// начнёт складывать со своим же переносом.
fn add_with_carry(e: &mut Emitter<'_>, a: Varnode, b: Varnode, result: Varnode, sub: bool) {
    let w = a.size;
    let w2 = w * 2;
    let cf = e.temp(1);
    e.unary(OpCode::Copy, cf, CF);
    let cf_w = e.temp(w2);
    e.unary(OpCode::IntZExt, cf_w, cf);

    // Беззнаковая точная величина — для результата и CF.
    let ua = e.temp(w2);
    let ub = e.temp(w2);
    e.unary(OpCode::IntZExt, ua, a);
    e.unary(OpCode::IntZExt, ub, b);
    let ut = e.temp(w2);
    let uexact = e.temp(w2);
    let op = if sub { OpCode::IntSub } else { OpCode::IntAdd };
    e.binary(op, ut, ua, ub);
    e.binary(op, uexact, ut, cf_w);
    e.binary(OpCode::SubPiece, result, uexact, Varnode::constant(0, 1));
    if sub {
        // Заём: точная разность «отрицательна» в 2·w, то есть старший бит.
        e.binary(OpCode::IntSLess, CF, uexact, Varnode::constant(0, w2));
    } else {
        // Перенос: старшая половина точной суммы ненулевая.
        let hi = e.temp(w);
        e.binary(OpCode::SubPiece, hi, uexact, Varnode::constant(u64::from(w), 1));
        e.binary(OpCode::IntNotEqual, CF, hi, Varnode::constant(0, w));
    }

    // Знаковая точная величина — для OF.
    let sa = e.temp(w2);
    let sb = e.temp(w2);
    e.unary(OpCode::IntSExt, sa, a);
    e.unary(OpCode::IntSExt, sb, b);
    let st = e.temp(w2);
    let sexact = e.temp(w2);
    e.binary(op, st, sa, sb);
    e.binary(op, sexact, st, cf_w);
    let back = e.temp(w2);
    e.unary(OpCode::IntSExt, back, result);
    e.binary(OpCode::IntNotEqual, OF, sexact, back);

    // AF: младшие полубайты плюс перенос — в байте места хватает (самое
    // большее 15 + 15 + 1).
    let la = e.temp(1);
    let lb = e.temp(1);
    let byte_a = e.temp(1);
    let byte_b = e.temp(1);
    e.binary(OpCode::SubPiece, byte_a, a, Varnode::constant(0, 1));
    e.binary(OpCode::SubPiece, byte_b, b, Varnode::constant(0, 1));
    e.binary(OpCode::IntAnd, la, byte_a, Varnode::constant(0x0F, 1));
    e.binary(OpCode::IntAnd, lb, byte_b, Varnode::constant(0x0F, 1));
    let lb_c = e.temp(1);
    e.binary(OpCode::IntAdd, lb_c, lb, cf);
    if sub {
        e.binary(OpCode::IntLess, AF, la, lb_c);
    } else {
        let sum = e.temp(1);
        e.binary(OpCode::IntAdd, sum, la, lb_c);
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

        // Идиома обнуления: `xor r, r` и `sub r, r` дают 0 при любом старом
        // `r` — это запись, не чтение. Подъём «r ^ r» читал бы входное
        // значение регистра, и сигнатура видела бы в нём параметр (`grid` в
        // `loops-x64-O1`: `xor r8d,r8d` — «подтверждённый» третий параметр,
        // и у вызывающего — аргумент без определения). Флаги — те же, что у
        // общего пути на равных операндах: CF = OF = 0, у `sub` и AF = 0
        // (у `xor` AF не задан и не пишется), ZF/SF/PF — от нуля.
        if matches!(m, Mnemonic::Xor | Mnemonic::Sub)
            && insn.op_kind(0) == OpKind::Register
            && insn.op_kind(1) == OpKind::Register
            && insn.op_register(0) == insn.op_register(1)
            && let Some(reg) = regfile::varnode_of(insn.op_register(0))
        {
            let result = e.temp(reg.size);
            e.unary(OpCode::Copy, result, Varnode::constant(0, reg.size));
            e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
            e.unary(OpCode::Copy, OF, Varnode::constant(0, 1));
            if m == Mnemonic::Sub {
                e.unary(OpCode::Copy, AF, Varnode::constant(0, 1));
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
        // `or r, -1` и `and r, 0` — тоже запись, не чтение (см. выше).
        let fixed = |bits: u64| {
            insn.op_kind(0) == OpKind::Register
                && b.space == Space::Const
                && (b.offset ^ bits) << (64 - 8 * u32::from(b.size)) == 0
        };

        match m {
            Mnemonic::Add => {
                e.binary(OpCode::IntAdd, result, a, b);
                e.binary(OpCode::IntCarry, CF, a, b);
                e.binary(OpCode::IntSCarry, OF, a, b);
                aux_flag(&mut e, a, b, false);
            }
            Mnemonic::Adc => add_with_carry(&mut e, a, b, result, false),
            Mnemonic::Sbb => add_with_carry(&mut e, a, b, result, true),
            Mnemonic::Sub | Mnemonic::Cmp => {
                e.binary(OpCode::IntSub, result, a, b);
                e.binary(OpCode::IntLess, CF, a, b);
                e.binary(OpCode::IntSBorrow, OF, a, b);
                aux_flag(&mut e, a, b, true);
            }
            Mnemonic::And | Mnemonic::Test => {
                if fixed(0) {
                    e.unary(OpCode::Copy, result, b);
                } else {
                    e.binary(OpCode::IntAnd, result, a, b);
                }
                e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, OF, Varnode::constant(0, 1));
                // AF после логической операции SDM не задаёт — и он не
                // пишется. Оракул его для этих мнемоник не сравнивает.
            }
            Mnemonic::Or => {
                if fixed(u64::MAX) {
                    e.unary(OpCode::Copy, result, b);
                } else {
                    e.binary(OpCode::IntOr, result, a, b);
                }
                e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, OF, Varnode::constant(0, 1));
            }
            Mnemonic::Xor => {
                e.binary(OpCode::IntXor, result, a, b);
                e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, OF, Varnode::constant(0, 1));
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
