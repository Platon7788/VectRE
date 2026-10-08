//! A store whose local-overwrite proof runs out of budget is kept
//! (conservative), and `BudgetExhausted` is written once (DEC-21).
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::high::{ExprKind, HighFunc, Stmt, build_high};
use vect_decomp::{Abi, Budget, DiagnosticKind, Signature, analyze_frame};

fn stores_of(high: &HighFunc, value: u64) -> usize {
    high.blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter(|s| match s {
            Stmt::Store { val, .. } => {
                matches!(high.expr(*val), ExprKind::Const { value: v, .. } if *v == value)
            }
            _ => false,
        })
        .count()
}

#[test]
fn an_overwrite_proof_out_of_budget_keeps_the_store() {
    // `[ebp-4] = 7` is overwritten by `[ebp-4] = 9` after a run of register
    // arithmetic: the proof walks those ops, one budget op each.
    let ssa = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 8)?;
        a.mov(dword_ptr(ebp - 4), 7)?;
        for _ in 0..12 {
            a.add(eax, 1)?;
        }
        a.mov(dword_ptr(ebp - 4), 9)?;
        a.mov(eax, dword_ptr(ebp - 4))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let sig = Signature::bottom(&abi);

    let full = build_high(&ssa, &frame.value, &abi, &sig, &[], budget());
    assert!(full.done, "{:?}", full.diagnostics);
    assert_eq!(stores_of(&full.value, 7), 0, "with budget the overwrite is proven");

    let mut kept_on_exhaustion = false;
    for ops in 0..400 {
        let tight = Budget { ops, iterations: 1_000, egraph_nodes: 1_000, wall: None };
        let p = build_high(&ssa, &frame.value, &abi, &sig, &[], tight);
        let noted =
            p.diagnostics.iter().filter(|d| d.kind == DiagnosticKind::BudgetExhausted).count();
        assert!(noted <= 1, "ops {ops}: one BudgetExhausted at most: {:?}", p.diagnostics);
        assert_eq!(noted == 1, !p.done, "ops {ops}: partial iff noted");
        if noted == 1 && stores_of(&p.value, 7) == 1 {
            // Exhausted inside the proof: the store stays, nothing after it.
            assert_eq!(stores_of(&p.value, 9), 0, "ops {ops}: emission stops after it");
            kept_on_exhaustion = true;
        }
    }
    assert!(kept_on_exhaustion, "some budget runs out inside the overwrite proof");
}
