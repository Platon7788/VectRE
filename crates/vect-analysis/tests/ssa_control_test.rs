//! Internal control exits carry register and temporary versions by the edge.
use vect_analysis::oracle2::{Outcome, compare_one};
use vect_analysis::{LiftedFunc, SsaBuildError, build_ssa, run_passes};
use vect_ir::{Cfg, CfgBuilder, FuncIr, ImageHashMap, Op, OpCode, Operand, Varnode};
use vect_lift::x86::X86Lifter;
use vect_vir_interp::states::states;

fn early_exit(next_instruction: bool, back_edge: bool) -> (LiftedFunc, Cfg) {
    let mut cfg = CfgBuilder::new(0x100);
    let head = cfg.add_block(0x100, 0x102);
    let exit = cfg.add_block(0x102, 0x103);
    if back_edge {
        cfg.add_edge(head, head);
    }
    cfg.add_edge(head, exit);
    let mut ir = FuncIr::new();
    let rax = Varnode::reg(0, 8);
    let temp = Varnode::temp(0, 8);
    ir.push(0x100, Op::with_output(OpCode::IntAdd, temp, &[rax, Varnode::constant(10, 8)]));
    ir.push(
        0x100,
        Op::new(
            OpCode::CBranch,
            &[Varnode::constant(if back_edge { 0x100 } else { 0x102 }, 8), Varnode::reg(8, 8)],
        ),
    );
    ir.push(
        if next_instruction { 0x101 } else { 0x100 },
        Op::with_output(OpCode::Copy, rax, &[temp]),
    );
    ir.push(0x101, Op::new(OpCode::Branch, &[Varnode::constant(0x102, 8)]));
    ir.add_block(head, 0x100, 0x102, 0..ir.len());
    let first = ir.len();
    ir.push(0x102, Op::new(OpCode::Return, &[Varnode::constant(0, 8)]));
    ir.add_block(exit, 0x102, 0x103, first..ir.len());
    (LiftedFunc { ir, refused: vec![], entry: 0x100, end: 0x103, bits: 64 }, cfg.build())
}

#[test]
fn a_temporary_survives_only_a_continuation_of_its_instruction() {
    let (low, cfg) = early_exit(false, false);
    let mut ssa = build_ssa(&low, &cfg, &X86Lifter::new(64).layout()).unwrap();
    assert_eq!(ssa.blocks.len(), cfg.len() + 1);
    ssa.validate().unwrap();
    let purges = ImageHashMap::default();
    for optimized in [false, true] {
        if optimized {
            run_passes(&mut ssa);
        }
        for st in &states() {
            assert!(matches!(compare_one(&low, &ssa, 64, st, None, &purges), Outcome::Same(_)));
        }
    }
    // Falsifier: forcing the guard to take changes an observed register.
    let mut bad = ssa.clone();
    let guard = bad
        .blocks
        .iter_mut()
        .flat_map(|b| &mut b.ops)
        .find(|op| op.code == OpCode::CBranch)
        .unwrap();
    guard.inputs[1] = Operand::Const { value: 1, size: 8 };
    assert!(states().iter().any(|st| matches!(
        compare_one(&low, &bad, 64, st, None, &purges),
        Outcome::Diverged { .. }
    )));

    let (low, cfg) = early_exit(true, false);
    assert!(matches!(
        build_ssa(&low, &cfg, &X86Lifter::new(64).layout()),
        Err(SsaBuildError::TempReadBeforeWrite(_))
    ));
}

#[test]
fn fallthrough_distinguishes_an_internal_body_from_a_same_address_back_edge() {
    let (low, cfg) = early_exit(false, true);
    let mut ssa = build_ssa(&low, &cfg, &X86Lifter::new(64).layout()).unwrap();
    assert!(ssa.synthetic_entry);
    let mut initial = states()[0].clone();
    initial.gp[1] = 0;
    for optimized in [false, true] {
        if optimized {
            run_passes(&mut ssa);
        }
        let result = compare_one(&low, &ssa, 64, &initial, None, &ImageHashMap::default());
        assert!(matches!(result, Outcome::Same(_)), "optimized={optimized}: {result:?}");
    }
}
