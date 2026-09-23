//! `bt`, `bts`, `btr`, `btc`.
//!
//! Регистровая форма берёт бит по модулю ширины. Форма с памятью и
//! регистровым смещением — нет: смещение знаковое и адресует байты ЗА
//! операндом (SDM, том 1, «Bit String»). Это не редкость, это `_bittest` в
//! любом Windows-заголовке, и подъём «по модулю» на ней читал бы не тот
//! байт с тем же уверенным видом, что и настоящий.
//!
//! Из флагов пишется только CF: остальные пять SDM оставляет
//! неопределёнными, и оракул за них не спрашивает.

use iced_x86::{Instruction, Mnemonic, OpKind};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::{
    Emitter, Place, effective_address, op_size, read_operand, read_place, write_place,
};
use super::regfile::CF;
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_bit_test(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();
        let w = op_size(insn, 0).ok_or_else(|| LiftError::UnsupportedOperand {
            mnemonic: format!("{m:?}"),
            index: 0,
        })?;

        // Битовая строка — только когда база в памяти, а смещение в
        // регистре. Непосредственное смещение за операнд не выходит: оно
        // маскируется шириной, как и у регистровой базы.
        let bit_string = insn.op0_kind() == OpKind::Memory && insn.op1_kind() == OpKind::Register;

        // Слово, содержащее бит; куда его класть обратно; номер бита в нём —
        // той же ширины, что слово, потому что сдвиг на него идёт в ней.
        let (word, back, index) = if bit_string {
            let ea = effective_address(&mut e, insn, ptr)?;
            let n = read_operand(&mut e, insn, 1, ptr)?;
            same_width(insn, n, w)?;
            // Байт со смещением `n >> 3` — арифметически, чтобы отрицательное
            // смещение шло назад, а не превращалось в огромное положительное.
            // Читается ровно один байт, а не слово: SDM разрешает процессору
            // тронуть до четырёх байт, но наблюдаемо это одно и то же, а
            // байт не выйдет за страницу там, где слово вышло бы.
            let sn = e.temp(ptr);
            if n.size == ptr {
                e.unary(OpCode::Copy, sn, n);
            } else {
                e.unary(OpCode::IntSExt, sn, n);
            }
            let byte_off = e.temp(ptr);
            e.binary(OpCode::IntSRight, byte_off, sn, Varnode::constant(3, ptr));
            let addr = e.temp(ptr);
            e.binary(OpCode::IntAdd, addr, ea, byte_off);
            let byte = e.temp(1);
            e.unary(OpCode::Load, byte, addr);
            let low = e.temp(1);
            e.binary(OpCode::SubPiece, low, n, Varnode::constant(0, 1));
            let index = e.temp(1);
            e.binary(OpCode::IntAnd, index, low, Varnode::constant(7, 1));
            (byte, Back::Byte(addr), index)
        } else {
            // `read_place`, а не `read_operand`: у памятной формы с
            // непосредственным смещением адрес считается один раз и хранится
            // до записи — как у всякой инструкции с одним операндом на
            // чтение и запись.
            let place = read_place(&mut e, insn, 0, ptr)?;
            let n = read_operand(&mut e, insn, 1, ptr)?;
            same_width(insn, n, w)?;
            let index = e.temp(w);
            e.binary(OpCode::IntAnd, index, n, Varnode::constant(u64::from(w) * 8 - 1, w));
            (place.value, Back::Operand(place), index)
        };

        // CF — бит до изменения.
        let shifted = e.temp(word.size);
        e.binary(OpCode::IntRight, shifted, word, index);
        let low = e.temp(1);
        e.binary(OpCode::SubPiece, low, shifted, Varnode::constant(0, 1));
        e.binary(OpCode::IntAnd, CF, low, Varnode::constant(1, 1));

        if m == Mnemonic::Bt {
            return Ok(());
        }
        let mask = e.temp(word.size);
        e.binary(OpCode::IntLeft, mask, Varnode::constant(1, word.size), index);
        let result = e.temp(word.size);
        match m {
            Mnemonic::Bts => e.binary(OpCode::IntOr, result, word, mask),
            Mnemonic::Btc => e.binary(OpCode::IntXor, result, word, mask),
            Mnemonic::Btr => {
                let cleared = e.temp(word.size);
                e.unary(OpCode::IntNot, cleared, mask);
                e.binary(OpCode::IntAnd, result, word, cleared);
            }
            other => return Err(LiftError::Unsupported(format!("{other:?}"))),
        }
        match back {
            Back::Operand(place) => write_place(&mut e, insn, 0, &place, result, ptr, bits),
            Back::Byte(addr) => {
                e.push(Op::new(OpCode::Store, &[addr, result]));
                Ok(())
            }
        }
    }
}

/// Куда `bts`/`btr`/`btc` кладут изменённое слово.
enum Back {
    /// Сам операнд — регистр или память по адресу, взятому при чтении.
    Operand(Place),
    /// Байт битовой строки по вычисленному адресу; операндом он не является.
    Byte(Varnode),
}

/// Смещение обязано быть той же ширины, что база, — так гарантирует
/// кодировка, а непосредственное `read_operand` уже привёл к ширине базы.
/// Если однажды не совпадёт, это смена конвейера операндов, и узнать о ней
/// надо отказом, а не маской не той ширины.
fn same_width(insn: &Instruction, n: Varnode, w: u16) -> Result<(), LiftError> {
    if n.size != w {
        return Err(LiftError::Unsupported(format!(
            "{:?}: ширины операндов {} и {} разошлись",
            insn.mnemonic(),
            w,
            n.size
        )));
    }
    Ok(())
}
