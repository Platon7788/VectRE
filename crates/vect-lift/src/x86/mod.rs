//! Лифтер x86 — одно из двух мест в VectRE, знающих, что такая архитектура
//! существует.

pub mod regfile;

use iced_x86::{Instruction, Mnemonic};
use vect_ir::FuncIr;

use crate::{LiftError, Lifter};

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
            m => Err(LiftError::Unsupported(format!("{m:?}"))),
        }
    }

    fn pointer_size(&self) -> u16 {
        (self.bits / 8) as u16
    }
}

impl X86Lifter {
    /// `mov reg, reg` — единственная форма, которую поднимает эта задача.
    ///
    /// Остальные формы и остальные мнемоники приезжают задачами 7–11; здесь
    /// достаточно одной, чтобы оракул было чем проверить.
    fn lift_mov(&self, insn: &Instruction, out: &mut FuncIr) -> Result<(), LiftError> {
        use iced_x86::OpKind;
        use vect_ir::{Op, OpCode};

        if insn.op_count() != 2
            || insn.op_kind(0) != OpKind::Register
            || insn.op_kind(1) != OpKind::Register
        {
            return Err(LiftError::Unsupported(format!(
                "{:?} with operand kinds this task does not lift",
                insn.mnemonic()
            )));
        }

        let dst = regfile::varnode_of(insn.op_register(0)).ok_or_else(|| {
            LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index: 0 }
        })?;
        let src = regfile::varnode_of(insn.op_register(1)).ok_or_else(|| {
            LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index: 1 }
        })?;

        // Запись 32-битного имени обнуляет старшие 32 бита — правило x86-64,
        // которое здесь не особый случай, а следствие: пишем в узкое окно и
        // отдельно зануляем остаток.
        if self.bits == 64 && dst.size == 4 {
            let full = vect_ir::Varnode::reg(dst.offset, 8);
            out.push(insn.ip(), Op::with_output(OpCode::IntZExt, full, &[src]));
        } else {
            out.push(insn.ip(), Op::with_output(OpCode::Copy, dst, &[src]));
        }
        Ok(())
    }
}
