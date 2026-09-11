//! Умножение и деление: `imul` в трёх формах, `mul`, `div`, `idiv`.
//!
//! Всё считается в удвоенной ширине — до шестнадцати байт, — потому что
//! именно так это определяет архитектура: `mul r64` даёт `rdx:rax`, а
//! `div r64` делит `rdx:rax`. Усечённая форма `imul r, r/m` — та же
//! удвоенная арифметика с отброшенной старшей половиной, и CF/OF у неё
//! говорят ровно о том, что было отброшено.
//!
//! Флаги, которые архитектура оставляет неопределёнными, не трогаются:
//! у `imul`/`mul` это SF, ZF, AF и PF, у `div`/`idiv` — все шесть. Записать
//! в них ноль значило бы выдать за семантику то, что на процессоре зависит
//! от модели; оракул для этих кодировок их и не сравнивает.

use iced_x86::{Instruction, Mnemonic, Register};
use vect_ir::{OpCode, Varnode};

use super::operand::{Emitter, read_operand, write_operand, write_register};
use super::regfile::{self, CF, OF};
use crate::LiftError;

/// Неявная пара аккумулятора для ширины `w` — (старшая, младшая).
///
/// По именам, а не по смещениям, чтобы запись прошла через `write_register`
/// с его правилом про обнуление старшей половины 32-битных имён. Байтовая
/// форма — единственная, где пара лежит в одном регистре: `ah:al`, а не
/// `dx:ax`.
fn accumulator_pair(w: u16) -> Option<(Register, Register)> {
    Some(match w {
        1 => (Register::AH, Register::AL),
        2 => (Register::DX, Register::AX),
        4 => (Register::EDX, Register::EAX),
        8 => (Register::RDX, Register::RAX),
        _ => return None,
    })
}

/// Полное произведение двух операндов ширины `w` в ширине `2w`.
fn full_product(e: &mut Emitter<'_>, ext: OpCode, a: Varnode, b: Varnode) -> Varnode {
    let w = a.size;
    let wa = e.temp(w * 2);
    let wb = e.temp(w * 2);
    e.unary(ext, wa, a);
    e.unary(ext, wb, b);
    let full = e.temp(w * 2);
    e.binary(OpCode::IntMult, full, wa, wb);
    full
}

/// Младшая половина `full` — как значение ширины `w`.
fn low_half(e: &mut Emitter<'_>, full: Varnode, w: u16) -> Varnode {
    let lo = e.temp(w);
    e.binary(OpCode::SubPiece, lo, full, Varnode::constant(0, 1));
    lo
}

/// CF = OF = «полное произведение не равно знаковому расширению усечённого».
///
/// Это определение SDM для всех знаковых форм: усечение потеряло что-то
/// значащее ровно тогда, когда старшая половина — не копия знака младшей.
fn signed_overflow_flags(e: &mut Emitter<'_>, full: Varnode, low: Varnode) {
    let back = e.temp(full.size);
    e.unary(OpCode::IntSExt, back, low);
    e.binary(OpCode::IntNotEqual, CF, full, back);
    e.unary(OpCode::Copy, OF, CF);
}

impl super::X86Lifter {
    pub(super) fn lift_mul(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        match (m, insn.op_count()) {
            // `imul r, r/m` и `imul r, r/m, imm`: усечённое произведение в
            // операнд 0. У двухместной формы операнд 0 — и множитель, и
            // приёмник, поэтому оба множителя читаются до единственной
            // записи. Константа третьего операнда приходит уже в ширине
            // операнда 0 — `read_operand` берёт её у «другого» операнда, и
            // для `imul r16, r/m16, imm8` это два байта, а не восемь.
            (Mnemonic::Imul, 2 | 3) => {
                let first = if insn.op_count() == 2 { 0 } else { 1 };
                let a = read_operand(&mut e, insn, first, ptr)?;
                let b = read_operand(&mut e, insn, first + 1, ptr)?;
                let full = full_product(&mut e, OpCode::IntSExt, a, b);
                let result = low_half(&mut e, full, a.size);
                signed_overflow_flags(&mut e, full, result);
                write_operand(&mut e, insn, 0, result, ptr, bits)
            }
            // Одноместные: аккумулятор на операнд, произведение в пару.
            (Mnemonic::Imul | Mnemonic::Mul, 1) => {
                let b = read_operand(&mut e, insn, 0, ptr)?;
                let w = b.size;
                let (hi, lo) = accumulator_pair(w).ok_or_else(|| unsupported(insn))?;
                let acc = regfile::varnode_of(lo).ok_or_else(|| unsupported(insn))?;
                let ext = if m == Mnemonic::Imul { OpCode::IntSExt } else { OpCode::IntZExt };
                let full = full_product(&mut e, ext, acc, b);
                let lo_res = low_half(&mut e, full, w);
                let hi_res = e.temp(w);
                e.binary(OpCode::SubPiece, hi_res, full, Varnode::constant(u64::from(w), 1));
                // CF = OF: у `mul` — старшая половина ненулевая, у `imul` —
                // она не копия знака младшей. Одно и то же «усечение
                // потеряло значащее», но беззнаковое и знаковое.
                if m == Mnemonic::Mul {
                    e.binary(OpCode::IntNotEqual, CF, hi_res, Varnode::constant(0, w));
                    e.unary(OpCode::Copy, OF, CF);
                } else {
                    signed_overflow_flags(&mut e, full, lo_res);
                }
                write_pair(&mut e, hi, lo, hi_res, lo_res, bits).ok_or_else(|| unsupported(insn))
            }
            (Mnemonic::Div | Mnemonic::Idiv, 1) => {
                let b = read_operand(&mut e, insn, 0, ptr)?;
                let w = b.size;
                let (hi, lo) = accumulator_pair(w).ok_or_else(|| unsupported(insn))?;
                let hi_v = regfile::varnode_of(hi).ok_or_else(|| unsupported(insn))?;
                let lo_v = regfile::varnode_of(lo).ok_or_else(|| unsupported(insn))?;
                let (ext, div, rem) = if m == Mnemonic::Div {
                    (OpCode::IntZExt, OpCode::IntDiv, OpCode::IntRem)
                } else {
                    (OpCode::IntSExt, OpCode::IntSDiv, OpCode::IntSRem)
                };
                let dividend = e.temp(w * 2);
                e.binary(OpCode::Piece, dividend, hi_v, lo_v);
                let wb = e.temp(w * 2);
                e.unary(ext, wb, b);
                let q = e.temp(w * 2);
                let r = e.temp(w * 2);
                e.binary(div, q, dividend, wb);
                e.binary(rem, r, dividend, wb);
                // Деление на ноль останавливает интерпретатор — это его
                // исход, не значение. А частное, не помещающееся в `w`, у
                // процессора тоже #DE, здесь же оно усекается: лифтер не
                // порождает исключений, это работа исполнителя. Оракул такие
                // состояния до сравнения не доводит — эмулятор падает
                // раньше, — и потому усечение никогда не выдаётся за ответ
                // процессора.
                let q_w = low_half(&mut e, q, w);
                let r_w = low_half(&mut e, r, w);
                // Остаток — в старшую половину, частное — в младшую.
                write_pair(&mut e, hi, lo, r_w, q_w, bits).ok_or_else(|| unsupported(insn))
            }
            (other, n) => Err(LiftError::Unsupported(format!("{other:?} с {n} операндами"))),
        }
    }
}

/// Записать пару (старшая, младшая) по правилам режима — обнуление старшей
/// половины 32-битных имён живёт в `write_register`, а не здесь.
fn write_pair(
    e: &mut Emitter<'_>,
    hi: Register,
    lo: Register,
    hi_v: Varnode,
    lo_v: Varnode,
    bits: u32,
) -> Option<()> {
    write_register(e, hi, hi_v, bits)?;
    write_register(e, lo, lo_v, bits)
}

fn unsupported(insn: &Instruction) -> LiftError {
    LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index: 0 }
}
