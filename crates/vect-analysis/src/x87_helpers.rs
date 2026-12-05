//! Calls of the C runtime's x87 helpers as the operations they are
//! ([`vect_lift::x86::X87Helper`]).

use vect_ir::{FuncIr, ImageHashMap, Op, OpCode, Space};
use vect_lift::x86::{X86Lifter, X87Helper};

use crate::LiftedFunc;
use crate::sp_effects::slot_of;

/// A `ret`.
const RET: [u8; 1] = [0xC3];

/// `low` with the operations of the helpers it calls. `direct` and `slots`
/// name the helper at an address and the one an import slot leads to. A jump
/// out of the function to a helper is a call before `ret`.
#[must_use]
pub fn apply_x87_helpers(
    low: LiftedFunc,
    direct: &dyn Fn(u64) -> Option<X87Helper>,
    slots: &dyn Fn(u64) -> Option<X87Helper>,
) -> LiftedFunc {
    let ops: Vec<(u64, &Op)> = low.ir.ops().map(|(id, op)| (low.ir.addr_of(id), op)).collect();
    // The last operation of a helper's call → the helper, and whether it is a jump.
    let mut calls: ImageHashMap<usize, (X87Helper, bool)> = ImageHashMap::default();
    for block in low.ir.blocks() {
        let leaves = block.succs.is_empty();
        for k in block.ops.clone() {
            let (at, last) = ops[k];
            let target = || last.inputs.first().filter(|t| t.space == Space::Const);
            let slot = || {
                let before = ops[block.ops.start..k].iter().rev().take_while(|o| o.0 == at);
                let insn: Vec<&Op> = ops[k - before.count()..=k].iter().map(|o| o.1).collect();
                slot_of(&insn, last).and_then(slots)
            };
            let (helper, jumps) = match last.code {
                OpCode::Call => (target().and_then(|t| direct(t.offset)), false),
                OpCode::CallInd => (slot(), false),
                OpCode::Branch if leaves => (target().and_then(|t| direct(t.offset)), true),
                OpCode::BranchInd if leaves => (slot(), true),
                _ => continue,
            };
            if let Some(helper) = helper {
                calls.insert(k, (helper, jumps));
            }
        }
    }
    if calls.is_empty() {
        return low;
    }
    let mut ir = FuncIr::new();
    for block in low.ir.blocks() {
        let first = ir.len();
        let mut next = block.ops.start;
        for insn in ops[block.ops.clone()].chunk_by(|a, b| a.0 == b.0) {
            let at = insn[0].0;
            next += insn.len();
            let Some(&(helper, jumps)) = calls.get(&(next - 1)) else {
                for (_, op) in insn {
                    ir.push(at, (*op).clone());
                }
                continue;
            };
            helper.lift(at, &mut ir);
            if jumps {
                X86Lifter::new(low.bits).lift_bytes(&RET, at, &mut ir).expect("ret lifts");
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
    use vect_disasm::Disassembler;

    const BASE: u64 = 0x1000;
    const HELPER: u64 = 0x9000;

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

    /// The code of `build` with `what` at [`HELPER`] and behind slot 0x9100.
    fn lift(
        what: &str,
        proven: bool,
        build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Vec<Op> {
        let mut a = CodeAssembler::new(32).unwrap();
        build(&mut a).unwrap();
        let code = Code(a.assemble(BASE).unwrap());
        let dis = Disassembler::new(32).unwrap();
        let cfg = crate::recover_cfg(&code, &dis, BASE, None);
        let low = crate::lift_function(&code, &dis, &cfg, &X86Lifter::new(32));
        let helper = X87Helper::new(what, proven);
        let at = |want: u64| move |got: u64| (got == want).then_some(helper).flatten();
        let low = apply_x87_helpers(low, &at(HELPER), &at(0x9100));
        low.ir.ops().map(|(_, op)| op.clone()).collect()
    }

    fn names(ops: &[Op]) -> Vec<String> {
        let name = |op: &Op| match op.code {
            OpCode::Intrinsic(id) if !vect_lift::x86::is_left_over(id) => {
                X86Lifter::intrinsic_name(id)
            }
            _ => None,
        };
        ops.iter().filter_map(name).collect()
    }

    fn transfers(ops: &[Op]) -> Vec<OpCode> {
        let transfer = |code: &OpCode| {
            use OpCode as O;
            matches!(code, O::Call | O::CallInd | O::Branch | O::BranchInd | O::Return)
        };
        ops.iter().map(|op| op.code).filter(transfer).collect()
    }

    #[test]
    fn a_call_is_the_operation() {
        let ops = lift("int32", true, |a| {
            a.call(HELPER)?;
            a.ret()
        });
        assert_eq!(names(&ops), ["Cvttsd2si_r32_xmmm64"]);
        assert_eq!(transfers(&ops), [OpCode::Return]);
        // Its name alone proves no operation.
        let ops = lift("int32", false, |a| {
            a.call(HELPER)?;
            a.ret()
        });
        assert_eq!(names(&ops), ["x87_int32"]);
    }

    #[test]
    fn a_jump_out_returns_after_it() {
        for build in [
            |a: &mut CodeAssembler| a.jmp(HELPER),
            |a: &mut CodeAssembler| a.jmp(dword_ptr(0x9100)),
        ] {
            let ops = lift("pow", true, build);
            assert_eq!(names(&ops), ["x87_pow"]);
            assert_eq!(transfers(&ops), [OpCode::Return]);
        }
    }

    #[test]
    fn other_calls_stay() {
        let ops = lift("pow", true, |a| {
            a.call(0x8000)?;
            a.ret()
        });
        assert!(names(&ops).is_empty());
        assert_eq!(transfers(&ops), [OpCode::Call, OpCode::Return]);
    }
}
