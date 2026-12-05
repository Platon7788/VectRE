//! The x87 condition codes between a compare and the branch that reads them.
//!
//! Two effects no single instruction shows:
//!
//! - The manuals leave `C0`, `C2` and `C3` undefined after most x87
//!   instructions. Compilers put `fnstsw` right after the compare; where
//!   something stands between, what it reads is unknown. So it is after a call
//!   and at the start of a block.
//! - `fnstsw ax; test ah, 41h` and `fnstsw ax; sahf` ask for the codes
//!   themselves. Their flags are written as such, without the bits of the
//!   status word nobody knows.

use vect_ir::{FuncIr, Op, OpCode, Space, Varnode};
use vect_lift::x86::regfile::{C0, C2, C3, CF, PF, ZF, st};
use vect_lift::x86::undefined_code;

use crate::LiftedFunc;

const AH: Varnode = Varnode { space: Space::Register, offset: 1, size: 1 };
const RAX: Varnode = Varnode { space: Space::Register, offset: 0, size: 8 };
/// A condition code and its bit in `ah` after `fnstsw ax`.
const CODES: [(Varnode, u64); 3] = [(C0, 0x01), (C2, 0x04), (C3, 0x40)];

fn is_code(v: &Varnode) -> bool {
    CODES.iter().any(|(code, _)| code == v)
}

fn reads(insn: &[(u64, &Op)]) -> bool {
    insn.iter().any(|(_, op)| op.inputs.iter().any(is_code))
}

/// Whether the codes are undefined after the instruction; `None`: as before.
fn destroys(insn: &[(u64, &Op)]) -> Option<bool> {
    let stack = |v: &Varnode| (0..8).any(|k| v.overlaps(&st(k)));
    if insn.iter().any(|(_, op)| op.output.as_ref().is_some_and(is_code)) {
        return Some(false);
    }
    let touches = |op: &Op| {
        matches!(op.code, OpCode::Call | OpCode::CallInd)
            || op.inputs.iter().chain(&op.output).any(stack)
    };
    insn.iter().any(|(_, op)| touches(op)).then_some(true)
}

/// The flags of an instruction that reads `ah` with the codes in it.
fn flags(insn: &[(u64, &Op)]) -> Vec<Op> {
    let copy = |flag, value| Op::with_output(OpCode::Copy, flag, &[value]);
    let is = |op: &Op, code, output| op.code == code && op.output == Some(output);
    let test = insn.iter().find_map(|(_, op)| match op.inputs[..] {
        [AH, mask] if op.code == OpCode::IntAnd && mask.space == Space::Const => Some(mask.offset),
        _ => None,
    });
    if let Some(mask) = test {
        let known = CODES.iter().fold(0, |all, (_, bit)| all | bit);
        let mut tested = CODES.iter().filter(|(_, bit)| mask & bit != 0).map(|(code, _)| *code);
        let Some(first) = tested.next().filter(|_| mask & !known == 0) else { return Vec::new() };
        // ZF: none is set. PF: an even number is.
        let mut ops = vec![copy(ZF, first), copy(PF, first)];
        for code in tested {
            ops.push(Op::with_output(OpCode::BoolOr, ZF, &[ZF, code]));
            ops.push(Op::with_output(OpCode::IntNotEqual, PF, &[PF, code]));
        }
        ops.extend([ZF, PF].map(|flag| Op::with_output(OpCode::BoolNot, flag, &[flag])));
        return ops;
    }
    // `sahf` picks the bits of `ah` one by one.
    let copied = insn.iter().any(|(_, op)| op.code == OpCode::Copy && op.inputs[..] == [AH]);
    if copied
        && [CF, PF, ZF].into_iter().all(|f| insn.iter().any(|(_, op)| is(op, OpCode::IntAnd, f)))
    {
        return vec![copy(CF, C0), copy(PF, C2), copy(ZF, C3)];
    }
    Vec::new()
}

/// `low` with the condition codes as their readers find them.
#[must_use]
pub fn apply_x87_status(low: LiftedFunc) -> LiftedFunc {
    apply_status(low, true)
}

/// `undefined`: whether the codes are at the start of a block.
fn apply_status(low: LiftedFunc, at_start: bool) -> LiftedFunc {
    let ops: Vec<(u64, &Op)> = low.ir.ops().map(|(id, op)| (low.ir.addr_of(id), op)).collect();
    if !reads(&ops) {
        return low;
    }
    let mut ir = FuncIr::new();
    for block in low.ir.blocks() {
        let first = ir.len();
        let mut undefined = at_start;
        // `ah` holds the codes.
        let mut in_ah = false;
        for insn in ops[block.ops.clone()].chunk_by(|a, b| a.0 == b.0) {
            let at = insn[0].0;
            let reading = reads(insn);
            if undefined && reading {
                for (k, (code, _)) in (0..).zip(CODES) {
                    ir.push(at, Op::with_output(OpCode::Intrinsic(undefined_code(k)), code, &[]));
                }
                undefined = false;
            }
            for (at, op) in insn {
                ir.push(*at, (*op).clone());
            }
            if in_ah {
                for op in flags(insn) {
                    ir.push(at, op);
                }
            }
            let writes =
                |v: Varnode| insn.iter().any(|(_, op)| op.output.is_some_and(|o| o.overlaps(&v)));
            let destroyed = destroys(insn);
            undefined = destroyed.unwrap_or(undefined);
            in_ah = match reading {
                true => writes(AH),
                false => in_ah && !writes(RAX) && destroyed != Some(false),
            };
            if insn.iter().any(|(_, op)| matches!(op.code, OpCode::Call | OpCode::CallInd)) {
                in_ah = false;
            }
        }
        ir.add_block(block.id, block.start, block.end, first..ir.len());
        ir.blocks_mut().last_mut().expect("add_block just pushed").succs = block.succs.clone();
    }
    LiftedFunc { ir, ..low }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::IcedError;
    use iced_x86::code_asm::*;
    use vect_ir::IntrinsicId;
    use vect_lift::x86::regfile::REG_FILE_BYTES;
    use vect_lift::x86::status_word;
    use vect_vir_interp::{Intrinsics, Machine, Stop};

    const BASE: u64 = 0x1000;

    struct Code(Vec<u8>);

    impl crate::CodeSource for Code {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
            let from = usize::try_from(addr.checked_sub(BASE)?).ok()?;
            self.0.get(from..from + len).map(std::borrow::Cow::Borrowed)
        }

        fn is_executable(&self, addr: u64) -> bool {
            self.bytes_at(addr, 1).is_some()
        }
    }

    /// The code of `build` and the `ret` after it.
    fn lift(build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>) -> LiftedFunc {
        let mut a = CodeAssembler::new(32).unwrap();
        build(&mut a).unwrap();
        a.ret().unwrap();
        let code = Code(a.assemble(BASE).unwrap());
        let dis = vect_disasm::Disassembler::new(32).unwrap();
        let cfg = crate::recover_cfg(&code, &dis, BASE, None);
        crate::lift_function(&code, &dis, &cfg, &vect_lift::x86::X86Lifter::new(32))
    }

    /// The status word of the condition codes, every other bit of it set.
    fn status(id: IntrinsicId, codes: &[u128]) -> Option<u128> {
        assert_eq!(id, status_word());
        Some(0xBAFF | codes[0] << 8 | codes[1] << 10 | codes[2] << 14)
    }

    /// CF, PF and ZF after `low` with the condition codes `codes`.
    fn flags_after(low: &LiftedFunc, codes: u64, status: Intrinsics) -> [u64; 3] {
        let mut machine = Machine::new(REG_FILE_BYTES);
        machine.set_intrinsics(status);
        for (k, (code, _)) in CODES.iter().enumerate() {
            machine.write(code, codes >> k & 1).unwrap();
        }
        // `ret` takes its address from the stack.
        machine.set_lazy_memory(true);
        assert!(matches!(machine.run(&low.ir, BASE, low.end, 1000), Ok(Stop::Left(_))));
        [CF, PF, ZF].map(|flag| machine.read(&flag).unwrap())
    }

    /// The pass changes no flag, and the flags do not read the status word.
    fn same_flags(build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>) {
        let plain = lift(&build);
        // The codes are defined: the compare is in front.
        let passed = apply_status(lift(&build), false);
        for codes in 0..8 {
            let want = flags_after(&plain, codes, status);
            for nothing in [(|_, _| Some(0)) as Intrinsics, |_, _| Some(0xFFFF)] {
                assert_eq!(flags_after(&passed, codes, nothing), want, "{codes}");
            }
        }
    }

    #[test]
    fn a_test_of_the_codes_reads_the_codes_alone() {
        for mask in [0x01, 0x04, 0x05, 0x40, 0x41, 0x44, 0x45] {
            same_flags(|a| {
                a.fnstsw(ax)?;
                a.test(ah, mask)
            });
        }
    }

    #[test]
    fn sahf_gives_the_codes() {
        same_flags(|a| {
            a.fnstsw(ax)?;
            a.sahf()
        });
    }

    /// `true`: the status word is read while the codes are undefined.
    fn undefined(build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>) -> bool {
        let low = apply_x87_status(lift(build));
        let node = OpCode::Intrinsic(undefined_code(0));
        low.ir.ops().any(|(_, op)| op.code == node)
    }

    #[test]
    fn only_a_compare_right_before_defines_the_codes() {
        assert!(!undefined(|a| {
            a.fcomp_2(st0, st1)?;
            a.mov(ecx, edx)?;
            a.fnstsw(ax)
        }));
        assert!(undefined(|a| a.fnstsw(ax)));
        assert!(undefined(|a| {
            a.fcom_2(st0, st1)?;
            a.fstp(st0)?;
            a.fnstsw(ax)
        }));
        assert!(undefined(|a| {
            a.fcom_2(st0, st1)?;
            a.call(0x9000)?;
            a.fnstsw(ax)
        }));
    }
}
