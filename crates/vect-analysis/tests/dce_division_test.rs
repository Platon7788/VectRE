//! SSA DCE and divisions that may trap (`#DE`): a dead division goes only
//! when an equal one stays live in its block with no effect between them,
//! and a constant divisor rules the trap out only when the dividend is the
//! extension of its low half (x86 divides `EDX:EAX`; junk in `EDX`
//! overflows the quotient).

use iced_x86::code_asm::*;
use vect_analysis::{
    CodeSource, build_ssa, eliminate_dead, fold_conditions, fold_slices, lift_function,
    propagate_copies, recover_cfg,
};
use vect_disasm::Disassembler;
use vect_ir::{OpCode, Operand, SsaFunc};
use vect_lift::x86::X86Lifter;

const ORIGIN: u64 = 0x1_4000_1000;

struct Slice {
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| std::borrow::Cow::Borrowed(&self.bytes[off..end]))
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

/// SSA after every pass but DCE.
fn before_dce(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    let mut a = CodeAssembler::new(64).expect("assembler");
    f(&mut a).expect("assembles");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifter = X86Lifter::new(64);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&lifted, &cfg, &lifter.layout()).expect("builds");
    fold_slices(&mut ssa);
    propagate_copies(&mut ssa);
    fold_conditions(&mut ssa);
    ssa.validate().expect("valid SSA");
    ssa
}

fn count(ssa: &SsaFunc, codes: &[OpCode]) -> usize {
    ssa.blocks.iter().flat_map(|b| &b.ops).filter(|op| codes.contains(&op.code)).count()
}

const DIVISIONS: &[OpCode] = &[OpCode::IntDiv, OpCode::IntRem];

/// The live quotient covers the dead remainder only with nothing that has
/// an effect between them: moved past a store, the remainder stays.
#[test]
fn a_dead_twin_past_an_effect_stays() {
    for moved in [false, true] {
        let mut ssa = before_dce(|a| {
            a.mov(eax, ecx)?;
            a.xor(edx, edx)?;
            a.div(r8d)?;
            a.mov(dword_ptr(r9), 5u32)?;
            a.mov(edx, 0u32)?;
            a.ret()
        });
        if moved {
            // The store between the quotient and the remainder: same
            // inputs, an effect between.
            let b = &mut ssa.blocks[0];
            let store = b.ops.iter().position(|op| op.code == OpCode::Store).expect("store");
            let op = b.ops.remove(store);
            let div = b.ops.iter().position(|op| op.code == OpCode::IntDiv).expect("quotient");
            b.ops.insert(div + 1, op);
            ssa.validate().expect("still valid");
        }
        eliminate_dead(&mut ssa);
        let rems = count(&ssa, &[OpCode::IntRem]);
        assert_eq!(rems, usize::from(moved), "moved {moved}:\n{ssa}");
        assert_eq!(count(&ssa, &[OpCode::IntDiv]), 1, "{ssa}");
    }
}

/// `div` by the constant 3 whose results both die: with `edx` zeroed the
/// quotient fits and nothing traps (both go); with `edx` a parameter it
/// may not fit — `#DE` — so the first division stays.
#[test]
fn a_constant_divisor_is_safe_only_over_an_extended_dividend() {
    for zeroed in [true, false] {
        let mut ssa = before_dce(|a| {
            a.mov(eax, ecx)?;
            if zeroed {
                a.xor(edx, edx)?;
            } else {
                a.mov(edx, r9d)?;
            }
            a.mov(r8d, 3u32)?;
            a.div(r8d)?;
            a.mov(eax, 1u32)?;
            a.mov(edx, 0u32)?;
            a.ret()
        });
        // The lifter divides by `zext(r8d)`; no pass folds it to the
        // constant, so put the constant in.
        for op in ssa.blocks.iter_mut().flat_map(|b| &mut b.ops) {
            if DIVISIONS.contains(&op.code) {
                op.inputs[1] = Operand::Const { value: 3, size: 8 };
            }
        }
        eliminate_dead(&mut ssa);
        let kept = count(&ssa, DIVISIONS);
        assert_eq!(kept, usize::from(!zeroed), "zeroed {zeroed}:\n{ssa}");
    }
}

/// `cdq; idiv` by a constant whose results both die: the dividend is the
/// sign extension of `eax`, so 7 cannot trap (both go), but `-1` traps on
/// `INT_MIN / -1` — the first division stays.
#[test]
fn a_signed_minus_one_divisor_traps_over_an_extended_dividend() {
    for (divisor, kept) in [(7u64, 0), (u64::MAX, 1)] {
        let mut ssa = before_dce(|a| {
            a.mov(eax, ecx)?;
            a.cdq()?;
            a.mov(r8d, 7u32)?;
            a.idiv(r8d)?;
            a.mov(eax, 1u32)?;
            a.mov(edx, 0u32)?;
            a.ret()
        });
        // The lifter divides by `sext(r8d)`, and `cdq` reaches the dividend
        // through register slices the check does not follow: divide `cdq`'s
        // own `sext(eax)` by the constant.
        let sext = ssa
            .blocks
            .iter()
            .flat_map(|b| &b.ops)
            .find(|op| op.code == OpCode::IntSExt)
            .and_then(|op| op.output)
            .expect("cdq sign-extends eax");
        for op in ssa.blocks.iter_mut().flat_map(|b| &mut b.ops) {
            if [OpCode::IntSDiv, OpCode::IntSRem].contains(&op.code) {
                op.inputs[0] = Operand::Value(sext);
                op.inputs[1] = Operand::Const { value: divisor, size: 8 };
            }
        }
        eliminate_dead(&mut ssa);
        let left = count(&ssa, &[OpCode::IntSDiv, OpCode::IntSRem]);
        assert_eq!(
            left, kept,
            "divisor {divisor:#x}:
{ssa}"
        );
    }
}
