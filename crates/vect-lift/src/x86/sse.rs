//! SSE: пересылки, побитовые операции и знаковые сдвиги дорожек xmm.
//!
//! У `psrad` и `psraw` точно подняты только формы SSE2 `xmm, imm8`: каждая
//! дорожка сдвигается отдельно, без переноса между дорожками и без флагов.
//!
//! Всё остальное SSE — арифметика с плавающей точкой, перестановки,
//! сравнения — не отсюда. Граница проходит не по «вектор или нет», а по
//! «выражается ли операция точно теми операциями IR, которые A3 умеет
//! читать»: `Copy`, `Load`, `Store`, `IntZExt` и три побитовые — умеет,
//! и подъём здесь ничего не приближает.
//!
//! Выравнивание не моделируется: `movaps` по невыровненному адресу на
//! процессоре — `#GP`, здесь — та же пересылка, что `movups`. Это того же
//! рода упрощение, что деление на ноль у `div`: исключение, а не значение,
//! и в VIR ему пока некуда лечь.

use iced_x86::{Instruction, Mnemonic, OpKind};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::{Emitter, effective_address, read_operand, write_operand};
use super::regfile;
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_xmm_psra<const LANE: u16>(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        const { assert!(matches!(LANE, 2 | 4)) };
        let dst = xmm_operand(insn, 0)?;
        expect_width(insn, 0, dst, 16)?;
        if self.bits_inner() == 32 && insn.op0_register().number() >= 8 {
            return Err(unsupported_operand(insn, 0));
        }
        if insn.op_count() != 2 || insn.op1_kind() != OpKind::Immediate8 {
            return Err(unsupported_operand(insn, 1));
        }

        // The count is unsigned and saturates to the sign bit. In
        // particular a packed shift by the lane width is not a no-op.
        let count = u16::from(insn.immediate8()).min(LANE * 8 - 1);
        let count = Varnode::constant(u64::from(count), LANE);
        let mut e = Emitter::new(out, insn.ip());
        let mut n = usize::from(dst.size / LANE);
        let mut lanes = [dst; 8];
        for (i, slot) in lanes[..n].iter_mut().enumerate() {
            let src = e.temp(LANE);
            let offset = Varnode::constant(i as u64 * u64::from(LANE), 1);
            e.binary(OpCode::SubPiece, src, dst, offset);
            let shifted = e.temp(LANE);
            e.binary(OpCode::IntSRight, shifted, src, count);
            *slot = shifted;
        }
        // Assemble equal-width halves from low lane to high lane. This
        // keeps all intermediates at 4/8/16 bytes and writes the old XMM
        // slot only after every lane was extracted from it.
        while n > 2 {
            for i in 0..n / 2 {
                let (lo, hi) = (lanes[2 * i], lanes[2 * i + 1]);
                let pair = e.temp(lo.size + hi.size);
                e.binary(OpCode::Piece, pair, hi, lo);
                lanes[i] = pair;
            }
            n /= 2;
        }
        e.binary(OpCode::Piece, dst, lanes[1], lanes[0]);
        Ok(())
    }

    pub(super) fn lift_sse(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        match m {
            // Полная ширина: шестнадцать байт из регистра или памяти в
            // регистр или память. Шесть имён различаются требованием к
            // выравниванию и типом данных для портов исполнения — не
            // семантикой. `write_operand` подходит как есть: правило про
            // обнуление старшей половины спрашивает `is_general_purpose`,
            // а не ширину, и до xmm не дотягивается.
            Mnemonic::Movups
            | Mnemonic::Movaps
            | Mnemonic::Movupd
            | Mnemonic::Movapd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu => {
                let src = read_operand(&mut e, insn, 1, ptr)?;
                expect_width(insn, 1, src, 16)?;
                write_operand(&mut e, insn, 0, src, ptr, bits)
            }

            // Младшая дорожка: восемь байт у `movsd`, четыре у `movss`. Из
            // регистра в регистр — только дорожка, верх приёмника остаётся;
            // из памяти — верх обнуляется; в память — дорожка. Правило не
            // симметрично, и это не догадка: SDM, MOVSD и MOVSS, раздел
            // «Operation», три формы порознь.
            Mnemonic::Movsd | Mnemonic::Movss => {
                // `movsd` — ещё и строковая инструкция (`movs dword`), и у
                // iced обе под одной мнемоникой. Сюда она не доходит:
                // диспетчер отбирает её по кодировке раньше имени. Если бы
                // дошла, её неявные операнды (`MemorySegRSI`, `MemoryESRDI`)
                // не подошли бы ни к одной паре ниже — отказ, а не подъём.
                let lane: u16 = if m == Mnemonic::Movsd { 8 } else { 4 };
                match (insn.op0_kind(), insn.op1_kind()) {
                    (OpKind::Register, OpKind::Register) => {
                        let src = low_lane(insn, 1, lane)?;
                        let dst = low_lane(insn, 0, lane)?;
                        e.unary(OpCode::Copy, dst, src);
                        Ok(())
                    }
                    (OpKind::Register, OpKind::Memory) => {
                        let src = read_operand(&mut e, insn, 1, ptr)?;
                        expect_width(insn, 1, src, lane)?;
                        let full = xmm_operand(insn, 0)?;
                        e.unary(OpCode::IntZExt, full, src);
                        Ok(())
                    }
                    (OpKind::Memory, OpKind::Register) => {
                        let src = low_lane(insn, 1, lane)?;
                        let addr = effective_address(&mut e, insn, ptr)?;
                        e.push(Op::new(OpCode::Store, &[addr, src]));
                        Ok(())
                    }
                    _ => Err(unsupported_operand(insn, 0)),
                }
            }

            // Половина — младшая или старшая — из памяти в регистр или из
            // регистра в память, и другая половина не тронута ни в одной
            // форме. Регистровых форм у этих опкодов нет: `0F 12 /r` с
            // регистром — это `movhlps`, у iced своё имя, и сюда оно не
            // попадает.
            Mnemonic::Movlpd | Mnemonic::Movlps | Mnemonic::Movhpd | Mnemonic::Movhps => {
                let high = matches!(m, Mnemonic::Movhpd | Mnemonic::Movhps);
                let off: u64 = if high { 8 } else { 0 };
                match (insn.op0_kind(), insn.op1_kind()) {
                    (OpKind::Register, OpKind::Memory) => {
                        let src = read_operand(&mut e, insn, 1, ptr)?;
                        expect_width(insn, 1, src, 8)?;
                        let base = xmm_operand(insn, 0)?;
                        e.unary(OpCode::Copy, Varnode::reg(base.offset + off, 8), src);
                        Ok(())
                    }
                    (OpKind::Memory, OpKind::Register) => {
                        let base = xmm_operand(insn, 1)?;
                        let addr = effective_address(&mut e, insn, ptr)?;
                        e.push(Op::new(OpCode::Store, &[addr, Varnode::reg(base.offset + off, 8)]));
                        Ok(())
                    }
                    _ => Err(unsupported_operand(insn, 0)),
                }
            }

            // `movd`/`movq`: в xmm — дорожка с обнулением всего выше неё, и
            // это касается и формы `movq xmm, xmm` (SDM: DEST[127:64] ← 0),
            // единственной регистровой пересылки семейства, которая верх не
            // сохраняет. Из xmm — младшие байты; `movd r32` в 64-битном
            // режиме обнуляет старшую половину общего регистра по общему
            // правилу `write_register`, здесь для этого ничего делать не
            // нужно. Формы с mm-регистрами отказывают на операнде: у MMX
            // варнода нет.
            Mnemonic::Movd | Mnemonic::Movq => {
                let lane: u16 = if m == Mnemonic::Movd { 4 } else { 8 };
                if is_xmm_operand(insn, 0) {
                    let src = if is_xmm_operand(insn, 1) {
                        low_lane(insn, 1, lane)?
                    } else {
                        let src = read_operand(&mut e, insn, 1, ptr)?;
                        expect_width(insn, 1, src, lane)?;
                        src
                    };
                    let full = xmm_operand(insn, 0)?;
                    e.unary(OpCode::IntZExt, full, src);
                    Ok(())
                } else if is_xmm_operand(insn, 1) {
                    let src = low_lane(insn, 1, lane)?;
                    write_operand(&mut e, insn, 0, src, ptr, bits)
                } else {
                    Err(unsupported_operand(insn, 1))
                }
            }

            // Побитовые на все сто двадцать восемь бит. Имя различает тип
            // данных ради портов исполнения, результат от него не зависит;
            // флагов нет. Результат пишется прямо в приёмник: входы
            // читаются до записи, как у всякой операции IR, и промежуточный
            // временный ничего бы не добавил.
            Mnemonic::Xorps
            | Mnemonic::Xorpd
            | Mnemonic::Pxor
            | Mnemonic::Andps
            | Mnemonic::Andpd
            | Mnemonic::Pand
            | Mnemonic::Andnps
            | Mnemonic::Andnpd
            | Mnemonic::Pandn
            | Mnemonic::Orps
            | Mnemonic::Orpd
            | Mnemonic::Por => {
                let a = xmm_operand(insn, 0)?;
                let b = read_operand(&mut e, insn, 1, ptr)?;
                expect_width(insn, 1, b, 16)?;
                match m {
                    Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Pxor => {
                        if a == b {
                            // The architectural result is independent of the
                            // previous XMM contents. Do not create an undefined
                            // live-in for a register-clearing idiom.
                            e.unary(OpCode::Copy, a, Varnode::constant(0, 16));
                        } else {
                            e.binary(OpCode::IntXor, a, a, b);
                        }
                    }
                    Mnemonic::Andps | Mnemonic::Andpd | Mnemonic::Pand => {
                        e.binary(OpCode::IntAnd, a, a, b);
                    }
                    Mnemonic::Orps | Mnemonic::Orpd | Mnemonic::Por => {
                        e.binary(OpCode::IntOr, a, a, b);
                    }
                    _ => {
                        // `andn`: (NOT a) AND b — инвертируется приёмник, а
                        // не источник. SDM, ANDNPS: «DEST ← (NOT DEST) AND
                        // SRC». Единственное место в этом файле, где порядок
                        // операндов меняет результат.
                        let na = e.temp(16);
                        e.unary(OpCode::IntNot, na, a);
                        e.binary(OpCode::IntAnd, a, na, b);
                    }
                }
                Ok(())
            }

            other => Err(LiftError::Unsupported(format!("{other:?}"))),
        }
    }
}

fn unsupported_operand(insn: &Instruction, index: u32) -> LiftError {
    LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index }
}

/// Операнд `i` — регистр xmm.
fn is_xmm_operand(insn: &Instruction, i: u32) -> bool {
    insn.op_kind(i) == OpKind::Register && insn.op_register(i).is_xmm()
}

/// Варнод регистра xmm в операнде `i` целиком.
///
/// Отказ, а не `varnode_of` напрямую: у `varnode_of` есть ответ и для
/// общего регистра, а сюда общий регистр попадает только по ошибке в
/// диспетчере — и тогда лучше отказ, чем шестнадцать байт, записанные
/// поверх `rax` и его соседей.
fn xmm_operand(insn: &Instruction, i: u32) -> Result<Varnode, LiftError> {
    if !is_xmm_operand(insn, i) {
        return Err(unsupported_operand(insn, i));
    }
    regfile::varnode_of(insn.op_register(i)).ok_or_else(|| unsupported_operand(insn, i))
}

/// Младшие `lane` байт xmm-операнда `i`.
fn low_lane(insn: &Instruction, i: u32, lane: u16) -> Result<Varnode, LiftError> {
    let full = xmm_operand(insn, i)?;
    Ok(Varnode::reg(full.offset, lane))
}

/// Ширина операнда обязана быть той, что подразумевает инструкция.
///
/// Ширина памяти приходит из декодера (`memory_size`), и для всех форм
/// этого файла она совпадает с дорожкой. Проверка стоит одного сравнения и
/// превращает «декодер отдал не то, что я думал» в отказ, а не в `Copy` с
/// неверной шириной.
fn expect_width(insn: &Instruction, i: u32, vn: Varnode, width: u16) -> Result<(), LiftError> {
    if vn.size == width { Ok(()) } else { Err(unsupported_operand(insn, i)) }
}
