//! S1's normal-return model, separate from the MSVC/PDB witness in vect-db.

use std::borrow::Cow;

use iced_x86::code_asm::*;
use vect_analysis::oracle2::{FUEL, Outcome, STACK, compare_one, seed_machine};
use vect_analysis::{
    CodeSource, FrameCallEffect, StackEffect, apply_frame_calls, build_ssa, lift_function,
    own_exits, recover_cfg, stack_effect,
};
use vect_disasm::Disassembler;
use vect_ir::{ImageHashMap, OpCode, Varnode};
use vect_lift::x86::X86Lifter;
use vect_vir_interp::{Stop, states};

const START: u64 = 0x401000;
const ENTER: u64 = 0x405000;
const LEAVE: u64 = 0x405100;
const TAIL: u64 = 0x405200;
const SAVED: [(u8, i32); 3] = [(3, 12), (6, 8), (7, 4)];

struct Code(Vec<u8>);

impl CodeSource for Code {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(START)?).ok()?;
        self.0.get(off..off.checked_add(len)?).map(Cow::Borrowed)
    }

    fn is_executable(&self, addr: u64) -> bool {
        (START..START + self.0.len() as u64).contains(&addr)
    }
}

fn code(dynamic: bool, tail: bool) -> Code {
    let mut a = CodeAssembler::new(32).unwrap();
    if dynamic {
        a.push(eax).unwrap();
    } else {
        a.push(12i32).unwrap();
    }
    a.push(42i32).unwrap(); // Stand-in for the scope pointer (opaque in S1).
    a.call(ENTER).unwrap();
    a.mov(dword_ptr(ebp - 28), 0x1234u32).unwrap();
    a.mov(eax, dword_ptr(ebp - 28)).unwrap();
    a.mov(ebx, 0x8888u32).unwrap();
    a.mov(esi, 0x9999u32).unwrap();
    a.mov(edi, 0xaaaau32).unwrap();
    a.call(LEAVE).unwrap();
    if tail {
        a.jmp(TAIL).unwrap();
    } else {
        a.ret().unwrap();
    }
    Code(a.assemble(START).unwrap())
}

fn facts() -> ImageHashMap<u64, FrameCallEffect> {
    [
        (
            ENTER,
            FrameCallEffect::Enter {
                ebp: 4,
                esp: -28,
                locals: Some(1),
                saved: SAVED.to_vec(),
                clobbered: 1,
            },
        ),
        (LEAVE, FrameCallEffect::Leave { restored: SAVED.to_vec(), clobbered: 2 }),
    ]
    .into_iter()
    .collect()
}

#[test]
fn enter_and_leave_preserve_certified_registers_and_return_to_the_caller() {
    for dynamic in [false, true] {
        let code = code(dynamic, false);
        let dis = Disassembler::new(32).unwrap();
        let lifter = X86Lifter::new(32);
        let cfg = recover_cfg(&code, &dis, START, None);
        let low = apply_frame_calls(lift_function(&code, &dis, &cfg, &lifter), &facts(), true);
        assert!(low.is_complete());
        assert_eq!(stack_effect(&low), StackEffect::Purge(0));
        let st = &states::states()[0];
        let mut m = seed_machine(st, 32, None);
        let reg = |n: u64| Varnode::reg(n * 8, 4);
        let old_bp = m.read(&reg(5)).unwrap();
        let old_regs = [3, 6, 7].map(|n| m.read(&reg(n)).unwrap());
        m.write(&reg(0), 12).unwrap();
        m.write(&Varnode::ram(STACK, 4), 0x410000).unwrap();
        assert_eq!(m.run(&low.ir, low.entry, low.end, FUEL).unwrap(), Stop::Left(0x410000));
        assert_eq!(m.read(&reg(4)).unwrap(), STACK + 4);
        assert_eq!(m.read(&reg(5)).unwrap(), old_bp);
        assert_eq!([3, 6, 7].map(|n| m.read(&reg(n)).unwrap()), old_regs);
        assert_eq!(m.read(&reg(0)).unwrap(), 0x1234, "observed epilog preserves EAX");
        assert_eq!(m.read(&Varnode::ram(STACK - 32, 4)).unwrap(), 0x1234);
        let ssa = build_ssa(&low, &cfg, &lifter.layout()).expect("SSA sees the same return model");
        ssa.validate().expect("valid SSA");
        assert!(matches!(
            compare_one(&low, &ssa, 32, st, None, &ImageHashMap::default()),
            Outcome::Same(_)
        ));
    }
}

#[test]
fn stale_certificates_do_not_install_guessed_frame_arithmetic() {
    let code = code(false, false);
    let dis = Disassembler::new(32).unwrap();
    let cfg = recover_cfg(&code, &dis, START, None);
    let low =
        apply_frame_calls(lift_function(&code, &dis, &cfg, &X86Lifter::new(32)), &facts(), false);
    let opaque = low.ir.ops().filter(|(_, op)| matches!(op.code, OpCode::Intrinsic(_))).count();
    assert_eq!(opaque, 16, "both sites explicitly lose the x86 GPRs");
    assert_eq!(stack_effect(&low), StackEffect::Unknown);
    assert_eq!(low.ir.ops().filter(|(_, op)| op.code == OpCode::Call).count(), 2);
}

#[test]
fn modeled_frame_restoration_does_not_invent_an_unknown_abi_purge_before_a_tail() {
    let code = code(true, true);
    let dis = Disassembler::new(32).unwrap();
    let cfg = recover_cfg(&code, &dis, START, None);
    let low =
        apply_frame_calls(lift_function(&code, &dis, &cfg, &X86Lifter::new(32)), &facts(), true);
    assert_eq!(own_exits(&low, &|_| false).tails, vec![TAIL]);
}
