//! Narrow negative controls for three owned arithmetic fixtures.

use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, Register};
use vect_ir::{FuncIr, Op, OpCode, Varnode};
use vect_lift::x86::regfile;

use super::{CODE, OracleError, State};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiftMutation {
    AddWithoutAf,
    RclWithoutOf,
    MovWithoutUpperClear,
}

impl LiftMutation {
    fn error(self, detail: &str) -> OracleError {
        OracleError::Interpret(format!("MUT-1 {self:?}: {detail}"))
    }

    pub(super) fn validate(self, bits: u32, code: &[u8], st: &State) -> Result<(), OracleError> {
        if bits != 64 {
            return Err(self.error("fixture requires long mode"));
        }
        let mut decoder = Decoder::with_ip(bits, code, CODE, DecoderOptions::NONE);
        let first = decoder.decode();
        let matches = match self {
            Self::AddWithoutAf => registers(&first, Mnemonic::Add, Register::RAX, Register::RCX),
            Self::MovWithoutUpperClear => {
                registers(&first, Mnemonic::Mov, Register::EAX, Register::ECX)
            }
            Self::RclWithoutOf => {
                let observe = decoder.decode();
                first.code() == Code::Rcl_rm32_CL
                    && registers(&first, Mnemonic::Rcl, Register::EAX, Register::CL)
                    && st.gp[1] & 0xff == 1
                    && observe.code() == Code::Seto_rm8
                    && observe.op0_register() == Register::DL
            }
        };
        if !matches || decoder.can_decode() {
            return Err(self.error("unexpected fixture or CL value"));
        }
        Ok(())
    }

    pub(super) fn rewrite(self, ir: &FuncIr) -> Result<FuncIr, OracleError> {
        if !ir.blocks().is_empty() {
            return Err(self.error("expected flat fixture VIR"));
        }
        let target = match self {
            Self::AddWithoutAf => regfile::AF,
            Self::RclWithoutOf => regfile::OF,
            Self::MovWithoutUpperClear => Varnode::reg(0, 8),
        };
        let ecx = Varnode::reg(8, 4);
        let mut changed = 0;
        let mut out = FuncIr::new();
        for (id, op) in ir.ops() {
            let ip = ir.addr_of(id);
            if ip != CODE || op.output != Some(target) {
                out.push(ip, op.clone());
                continue;
            }
            match self {
                Self::AddWithoutAf if op.code == OpCode::IntLess => {}
                Self::RclWithoutOf if op.code == OpCode::IntOr => {}
                Self::MovWithoutUpperClear
                    if op.code == OpCode::IntZExt && op.inputs.as_slice() == [ecx] =>
                {
                    // Copy only the original low input. Copying to an eight-byte
                    // destination would zero-extend again in the interpreter.
                    out.push(ip, Op::with_output(OpCode::Copy, Varnode::reg(0, 4), &[ecx]));
                }
                _ => return Err(self.error("unexpected operation writing the target")),
            }
            changed += 1;
        }
        if changed != 1 {
            return Err(self.error("expected exactly one write to mutate"));
        }
        Ok(out)
    }
}

fn registers(insn: &Instruction, mnemonic: Mnemonic, dst: Register, src: Register) -> bool {
    insn.mnemonic() == mnemonic && insn.op0_register() == dst && insn.op1_register() == src
}
