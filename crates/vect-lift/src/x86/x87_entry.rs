//! Whether a function takes values from its caller's x87 stack.
//!
//! The calling conventions require an empty x87 stack at a call. The
//! compiler's own helpers do not follow them: `_ftol2` converts `ST0`,
//! `_CIpow` takes `ST0` and `ST1`. Their first x87 instruction shows it.

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, Register,
};

/// Instructions looked at: a helper saves its frame and loads or stores `ST0`.
const LOOK: usize = 32;

/// The longest instruction.
const INSN: usize = 15;

/// Whether the 32-bit code at `at` reads a position of the x87 stack before
/// it has put a value there. `bytes` gives up to 15 bytes at an address.
#[must_use]
pub fn takes_x87(at: u64, bytes: &dyn Fn(u64, usize) -> Vec<u8>) -> bool {
    let mut factory = InstructionInfoFactory::new();
    let mut at = at;
    // Values the function itself has on the stack.
    let mut own = 0i32;
    for _ in 0..LOOK {
        let code = bytes(at, INSN);
        let insn = Decoder::with_ip(32, &code, at, DecoderOptions::NONE).decode();
        if insn.is_invalid() {
            return false;
        }
        match insn.flow_control() {
            FlowControl::Next | FlowControl::ConditionalBranch => at = insn.next_ip(),
            FlowControl::UnconditionalBranch => {
                at = insn.near_branch_target();
                continue;
            }
            _ => return false,
        }
        // x87 encodings start with these bytes; a prefix means nothing to them.
        if !matches!(code[0], 0xD8..=0xDF) {
            continue;
        }
        // These save or reset the whole stack: no value of it is an argument.
        if matches!(
            insn.mnemonic(),
            Mnemonic::Fnsave
                | Mnemonic::Fsave
                | Mnemonic::Frstor
                | Mnemonic::Fninit
                | Mnemonic::Finit
        ) {
            return false;
        }
        let reads = factory.info(&insn).used_registers().iter().any(|r| {
            let position = r.register() as i32 - Register::ST0 as i32;
            (own..8).contains(&position)
                && matches!(
                    r.access(),
                    OpAccess::Read | OpAccess::ReadWrite | OpAccess::ReadCondWrite
                )
        });
        if reads {
            return true;
        }
        own -= insn.fpu_stack_increment_info().increment();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::code_asm::*;

    fn takes(build: impl Fn(&mut CodeAssembler) -> Result<(), iced_x86::IcedError>) -> bool {
        let mut a = CodeAssembler::new(32).unwrap();
        build(&mut a).unwrap();
        let code = a.assemble(0x1000).unwrap();
        takes_x87(0x1000, &|at, len| {
            let from = usize::try_from(at - 0x1000).unwrap().min(code.len());
            code[from..].iter().copied().take(len).collect()
        })
    }

    #[test]
    fn a_helper_reads_the_stack_first() {
        // `_ftol2`.
        assert!(takes(|a| {
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.fld(st0)?;
            a.fst(dword_ptr(esp + 24))?;
            a.ret()
        }));
        assert!(takes(|a| {
            a.fld(qword_ptr(esp + 4))?;
            a.faddp(st1, st0)?;
            a.ret()
        }));
        assert!(takes(|a| {
            a.fistp(qword_ptr(esp))?;
            a.ret()
        }));
    }

    #[test]
    fn a_function_reads_only_what_it_loaded() {
        assert!(!takes(|a| {
            a.fld(qword_ptr(esp + 4))?;
            a.fmul(qword_ptr(esp + 12))?;
            a.fld1()?;
            a.faddp(st1, st0)?;
            a.ret()
        }));
        assert!(!takes(|a| {
            a.fnstcw(word_ptr(esp))?;
            a.ret()
        }));
        // What follows a call is that call's result.
        assert!(!takes(|a| {
            a.call(eax)?;
            a.fstp(qword_ptr(esp))?;
            a.ret()
        }));
    }
}
