use iced_x86::{Instruction, Mnemonic};
use vect_ir::{OpCode, Varnode};

use super::operand::{Emitter, read_operand, write_operand};
use super::regfile::{AF, CF, OF, PF, SF, ZF};
use crate::LiftError;

/// Смешать два кандидата в `flag` по предикатам, которые в сумме дают
/// единицу: `flag = a_val * a_pred + b_val * b_pred`.
///
/// IR не умеет ветвиться внутри инструкции, поэтому выбор между «новым» и
/// «старым» значением флага — умножение на предикат, а не `if`. Один и тот же
/// варнод может быть входом и выходом: обе операции `IntMult` читают его
/// раньше, чем финальный `IntOr` в него запишет.
fn mux_flag(
    e: &mut Emitter<'_>,
    flag: Varnode,
    a_val: Varnode,
    a_pred: Varnode,
    b_val: Varnode,
    b_pred: Varnode,
) {
    let ta = e.temp(1);
    let tb = e.temp(1);
    e.binary(OpCode::IntMult, ta, a_val, a_pred);
    e.binary(OpCode::IntMult, tb, b_val, b_pred);
    e.binary(OpCode::IntOr, flag, ta, tb);
}

/// Старший бит значения как однобайтовый предикат.
fn msb_of(e: &mut Emitter<'_>, v: Varnode) -> Varnode {
    let shifted = e.temp(v.size);
    e.binary(
        OpCode::IntRight,
        shifted,
        v,
        Varnode::constant(u64::from(v.size) * 8 - 1, v.size),
    );
    let low = e.temp(1);
    e.binary(OpCode::SubPiece, low, shifted, Varnode::constant(0, 1));
    let bit = e.temp(1);
    e.binary(OpCode::IntAnd, bit, low, Varnode::constant(1, 1));
    bit
}

impl super::X86Lifter {
    pub(super) fn lift_shift(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        let a = read_operand(&mut e, insn, 0, ptr)?;
        let raw_count = read_operand(&mut e, insn, 1, ptr)?;

        // Счётчик маскируется шириной операнда: шесть бит для восьмибайтового,
        // пять для всех остальных.
        let mask = if a.size == 8 { 0x3F } else { 0x1F };
        let count = e.temp(a.size);
        let narrowed = e.temp(a.size);
        if raw_count.size == a.size {
            e.unary(OpCode::Copy, narrowed, raw_count);
        } else {
            e.unary(OpCode::IntZExt, narrowed, raw_count);
        }
        e.binary(OpCode::IntAnd, count, narrowed, Varnode::constant(mask, a.size));

        let result = e.temp(a.size);
        let code = match m {
            Mnemonic::Shl => OpCode::IntLeft,
            Mnemonic::Shr => OpCode::IntRight,
            Mnemonic::Sar => OpCode::IntSRight,
            other => return Err(LiftError::Unsupported(format!("{other:?}"))),
        };
        e.binary(code, result, a, count);

        // Последний выдвинутый бит становится CF. Для влево это бит
        // `width - count`, для вправо — `count - 1`.
        let cf_bit = e.temp(a.size);
        match m {
            Mnemonic::Shl => {
                let width = Varnode::constant(u64::from(a.size) * 8, a.size);
                let from = e.temp(a.size);
                e.binary(OpCode::IntSub, from, width, count);
                e.binary(OpCode::IntRight, cf_bit, a, from);
            }
            _ => {
                let from = e.temp(a.size);
                e.binary(OpCode::IntSub, from, count, Varnode::constant(1, a.size));
                let shifted = e.temp(a.size);
                e.binary(
                    if m == Mnemonic::Sar { OpCode::IntSRight } else { OpCode::IntRight },
                    shifted,
                    a,
                    from,
                );
                e.unary(OpCode::Copy, cf_bit, shifted);
            }
        }
        let cf_value = e.temp(1);
        let low = e.temp(1);
        e.binary(OpCode::SubPiece, low, cf_bit, Varnode::constant(0, 1));
        e.binary(OpCode::IntAnd, cf_value, low, Varnode::constant(1, 1));

        // Сдвиг на ноль не трогает ни одного флага — архитектура формулирует
        // это без исключений («if the count is 0, the flags are not
        // affected»), не только для CF. Оракул подтвердил это на практике:
        // первая версия этого файла считала CF условно, а ZF/SF/PF безусловно
        // от результата, и `shl rax, 64` (счётчик маскируется в ноль) разошлась
        // по PF — лифтер пересчитал чётность результата, хотя маска обнулила
        // сдвиг и настоящий процессор флаг не тронул. Поэтому предикат общий,
        // и под ним — все шесть флагов, а не только перенос.
        let nonzero = e.temp(1);
        e.binary(OpCode::IntNotEqual, nonzero, count, Varnode::constant(0, a.size));
        let not_nonzero = e.temp(1);
        e.unary(OpCode::BoolNot, not_nonzero, nonzero);

        // CF: новое значение при ненулевом счётчике, иначе прежнее.
        mux_flag(&mut e, CF, cf_value, nonzero, CF, not_nonzero);

        // OF при сдвиге ровно на единицу архитектура определяет — и определяет
        // по-своему для каждой из трёх инструкций. Обнулять его и здесь, как
        // делала первая редакция, значит расходиться с процессором на всяком
        // `shl`/`shr` на единицу, где условие выполняется. Ревью нашло это,
        // посмотрев в эмулятор, а не в тесты: единственный тест со счётчиком
        // один проходил по совпадению — у его операнда оба старших бита
        // нулевые.
        //
        // При счётчике больше единицы архитектура OF не задаёт, и эта машина
        // его обнуляет; при нулевом флаг обязан остаться прежним, как и все
        // остальные. Отсюда выбор из трёх, а не из двух.
        let is_one = e.temp(1);
        e.binary(OpCode::IntEqual, is_one, count, Varnode::constant(1, a.size));
        let not_one = e.temp(1);
        e.unary(OpCode::BoolNot, not_one, is_one);

        let of_at_one = e.temp(1);
        match m {
            // Старший бит результата в XOR с перенесённым — то же самое, что
            // «старшие два бита исходного различаются».
            Mnemonic::Shl => {
                let msb_res = msb_of(&mut e, result);
                e.binary(OpCode::IntXor, of_at_one, msb_res, cf_value);
            }
            // Старший бит исходного значения.
            Mnemonic::Shr => {
                let msb_a = msb_of(&mut e, a);
                e.unary(OpCode::Copy, of_at_one, msb_a);
            }
            // У `sar` OF ноль при любом счётчике — это точное правило, а не
            // приближение.
            _ => e.unary(OpCode::Copy, of_at_one, Varnode::constant(0, 1)),
        }

        let of_when_shifted = e.temp(1);
        mux_flag(
            &mut e,
            of_when_shifted,
            of_at_one,
            is_one,
            Varnode::constant(0, 1),
            not_one,
        );
        mux_flag(&mut e, OF, of_when_shifted, nonzero, OF, not_nonzero);

        // AF после сдвига не определён вовсе; эта машина его обнуляет.
        mux_flag(&mut e, AF, Varnode::constant(0, 1), nonzero, AF, not_nonzero);

        // ZF/SF/PF считает общий `alu_result_flags`, который пишет прямо в
        // регистры флагов, — поэтому старые значения снимаются заранее, а
        // после вызова записанные им «новые» смешиваются со снятыми по тому
        // же предикату.
        let old_zf = e.temp(1);
        let old_sf = e.temp(1);
        let old_pf = e.temp(1);
        e.unary(OpCode::Copy, old_zf, ZF);
        e.unary(OpCode::Copy, old_sf, SF);
        e.unary(OpCode::Copy, old_pf, PF);

        super::alu_result_flags(&mut e, result);

        mux_flag(&mut e, ZF, ZF, nonzero, old_zf, not_nonzero);
        mux_flag(&mut e, SF, SF, nonzero, old_sf, not_nonzero);
        mux_flag(&mut e, PF, PF, nonzero, old_pf, not_nonzero);

        write_operand(&mut e, insn, 0, result, ptr, bits)
    }
}
