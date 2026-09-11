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
                let value = read_operand(&mut e, insn, 0, ptr)?;
                let slot = e.temp(ptr);
                e.binary(OpCode::IntSub, sp, sp, Varnode::constant(u64::from(ptr), sp.size));
                e.unary(OpCode::Copy, slot, sp);
                e.push(Op::new(OpCode::Store, &[slot, value]));
                Ok(())
            }
            Mnemonic::Pop => {
                let slot = e.temp(ptr);
                e.unary(OpCode::Copy, slot, sp);
                let value = e.temp(ptr);
                e.unary(OpCode::Load, value, slot);
                e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(u64::from(ptr), sp.size));
                write_operand(&mut e, insn, 0, value, ptr, bits)
            }
            other => Err(LiftError::Unsupported(format!("{other:?}"))),
        }
    }
}
