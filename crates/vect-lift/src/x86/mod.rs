//! Лифтер x86 — одно из двух мест в VectRE, знающих, что такая архитектура
//! существует.

mod alu;
mod operand;
pub mod regfile;
mod shift;

use iced_x86::{Instruction, Mnemonic};
use vect_ir::FuncIr;

use crate::{LiftError, Lifter};
use operand::Emitter;

use alu::alu_result_flags;

/// Подъём x86 в VIR-Low.
///
/// Одна структура на оба режима: 64- и 32-битный различаются шириной
/// указателя и ничем больше в том, что поднимает эта стадия. Регистровый файл
/// у них общий — `ESP` это то же смещение, что `RSP`, только окно уже.
pub struct X86Lifter {
    bits: u32,
}

impl X86Lifter {
    /// `bits` — 32 или 64.
    pub fn new(bits: u32) -> Self {
        Self { bits }
    }
}

impl Lifter for X86Lifter {
    type Insn = Instruction;

    fn lift(&self, insn: &Instruction, out: &mut FuncIr) -> Result<(), LiftError> {
        match insn.mnemonic() {
            Mnemonic::Mov => self.lift_mov(insn, out),
            Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::Cmp
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Test
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Neg
            | Mnemonic::Not => self.lift_alu(insn, out),
            Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar => self.lift_shift(insn, out),
            m => Err(LiftError::Unsupported(format!("{m:?}"))),
        }
    }

    fn pointer_size(&self) -> u16 {
        (self.bits / 8) as u16
    }
}

impl X86Lifter {
    /// `mov` через общее чтение/запись операндов — регистр, память или
    /// непосредственный операнд источником, регистр или память приёмником.
    fn lift_mov(&self, insn: &Instruction, out: &mut FuncIr) -> Result<(), LiftError> {
        let mut e = Emitter::new(out, insn.ip());
        let src = operand::read_operand(&mut e, insn, 1, self.pointer_size())?;
        operand::write_operand(&mut e, insn, 0, src, self.pointer_size(), self.bits)
    }
}

impl X86Lifter {
    pub(super) fn bits_inner(&self) -> u32 {
        self.bits
    }

    pub(super) fn pointer_size_inner(&self) -> u16 {
        (self.bits / 8) as u16
    }
}
