//! Nested switch/default tails must obey the same copy budget as ordinary edges.
mod common;
use common::ORIGIN;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Budget, Profile, Region, Signature, build_structure, copy_stats, emit_c, eval_high,
    eval_structure,
};
use vect_ir::{BlockId, CfgBuilder, OpCode, Varnode};
use vect_vir_interp::states::states;

const LEVELS: usize = 8;

fn shared_defaults() -> HighFunc {
    let mut high = HighFunc::empty();
    let eax = high.intern_var(
        "eax".into(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let ecx = high.intern_var(
        "ecx".into(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 8 },
    );
    let selector = high.intern(ExprKind::Var(ecx));
    let cmp = |h: &mut HighFunc, value| {
        let k = h.intern(ExprKind::Const { value, size: 4 });
        h.intern(ExprKind::Op {
            code: OpCode::IntEqual,
            args: [selector, k].into_iter().collect(),
            size: 1,
        })
    };
    let c1 = cmp(&mut high, 1);
    let c2 = cmp(&mut high, 2);
    let mut cfg = CfgBuilder::new(ORIGIN);
    let ids: Vec<_> = (0..LEVELS * 4 + 1)
        .map(|i| cfg.add_block(ORIGIN + i as u64 * 0x10, ORIGIN + (i + 1) as u64 * 0x10))
        .collect();
    high.entry = Some(ids[0]);
    let branch = |cond, taken, fall, addr| Stmt::Branch { cond, taken, fall, leave: None, addr };
    for (i, &id) in ids.iter().enumerate() {
        let addr = ORIGIN + i as u64 * 0x10;
        let mut stmts = Vec::new();
        let succs = if i == LEVELS * 4 {
            stmts.push(Stmt::Return { val: None, addr });
            Vec::new()
        } else {
            let next = ids[i / 4 * 4 + 4];
            match i % 4 {
                0 => {
                    stmts.push(branch(Some(c1), ids[i + 2], Some(ids[i + 1]), addr));
                    vec![ids[i + 2], ids[i + 1]]
                }
                1 => {
                    stmts.push(branch(Some(c2), next, Some(ids[i + 2]), addr));
                    vec![next, ids[i + 2]]
                }
                2 | 3 => {
                    let value = (i / 4 + 1) as u64 * if i % 4 == 2 { 1 } else { 10 };
                    let old = high.intern(ExprKind::Var(eax));
                    let k = high.intern(ExprKind::Const { value, size: 4 });
                    let src = high.intern(ExprKind::Op {
                        code: OpCode::IntAdd,
                        args: [old, k].into_iter().collect(),
                        size: 4,
                    });
                    stmts.push(Stmt::Assign { dst: eax, src, addr });
                    let to = if i % 4 == 2 { ids[i + 1] } else { next };
                    stmts.push(branch(None, to, None, addr + 4));
                    vec![to]
                }
                _ => unreachable!(),
            }
        };
        high.blocks.push(HighBlock {
            id,
            start: addr,
            end: addr + 0x10,
            stmts,
            succs,
            preds: Vec::new(),
        });
    }
    let edges: Vec<(BlockId, BlockId)> =
        high.blocks.iter().flat_map(|b| b.succs.iter().map(move |&s| (b.id, s))).collect();
    for (from, to) in edges {
        high.blocks.iter_mut().find(|b| b.id == to).unwrap().preds.push(from);
    }
    high
}

#[test]
fn nested_shared_switch_defaults_do_not_multiply_large_tails() {
    let high = shared_defaults();
    let tree = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(tree.done, "{:?}", tree.diagnostics);
    assert!(
        tree.value.regions.iter().filter(|r| matches!(r, Region::Switch { .. })).count() >= LEVELS
    );
    let stats = copy_stats(&high, &tree.value);
    assert!(stats.copied() <= 2048, "switch copies must consume the shared budget: {stats:?}");
    let c = emit_c(&high, &tree.value, &Signature::bottom(&Abi::for_bits(64)), ORIGIN, 64, None);
    assert!(c.text.len() < 200_000, "bounded C, not a byte-limit refusal: {}", c.text.len());
    for label in tree.value.regions.iter().filter_map(|r| match r {
        Region::Goto(label) => Some(label),
        _ => None,
    }) {
        assert!(
            c.text.contains(&format!("L_{}:", label.0)),
            "goto label missing from C: {label:?}"
        );
    }
}

#[test]
fn shared_switch_defaults_preserve_selector_paths_and_register_effects() {
    let high = shared_defaults();
    let tree = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(tree.done, "{:?}", tree.diagnostics);
    let sum = (LEVELS * (LEVELS + 1) / 2) as u32;
    for selector in [0, 1, 2, 3, u32::MAX] {
        for initial in [0, 1, u32::MAX, 0x12345678] {
            let mut state = states()[0].clone();
            state.gp[0] = u64::from(initial);
            state.gp[1] = u64::from(selector);
            let mut a = seed_machine(&state, 64, None);
            let mut b = seed_machine(&state, 64, None);
            let end = ORIGIN + (LEVELS * 4 + 1) as u64 * 0x10;
            let hs = eval_high(&mut a, &high, ORIGIN, end).unwrap();
            let ts = eval_structure(&mut b, &tree.value, &high, ORIGIN, end).unwrap();
            let expected = initial.wrapping_add(match selector {
                1 => sum * 11,
                2 => 0,
                _ => sum * 10,
            });
            assert_eq!(a.read(&Varnode::reg(0, 4)).unwrap(), u64::from(expected));
            assert_eq!(b.read(&Varnode::reg(0, 4)).unwrap(), u64::from(expected));
            assert_eq!(hs, ts, "selector={selector} initial={initial:#x}");
        }
    }
}
