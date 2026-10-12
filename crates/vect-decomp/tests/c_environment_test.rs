//! Segment bases are explicit environment inputs, not uninitialized C locals.
mod common;
use common::{budget, build, origin};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Frame, Return, Signature, ValueKind, build_high, build_structure, emit_c,
};

#[test]
fn fs_and_gs_inputs_survive_the_entire_x86_and_x64_pipeline() {
    for bits in [32, 64] {
        for is_gs in [false, true] {
            let ssa = build(bits, |a| {
                if bits == 32 {
                    a.mov(eax, if is_gs { dword_ptr(0x30).gs() } else { dword_ptr(0x30).fs() })?;
                } else {
                    a.mov(rax, if is_gs { qword_ptr(0x60).gs() } else { qword_ptr(0x60).fs() })?;
                }
                a.ret()
            });
            let abi = Abi::for_bits(bits);
            let mut sig = Signature::bottom(&abi);
            sig.ret = Some(Return {
                kind: ValueKind::Int,
                size: (bits / 8) as u16,
                confidence: Confidence::Confirmed,
            });
            let high = build_high(&ssa, &Frame::empty(), &abi, &sig, &[], budget());
            assert!(high.done, "{:?}", high.diagnostics);
            let structure = build_structure(&high.value, Some(&ssa), None, budget());
            let c = emit_c(&high.value, &structure.value, &sig, origin(bits), bits, None);
            let helper = if is_gs { "__vect_gs_base" } else { "__vect_fs_base" };
            assert!(c.text.contains(&format!("uint64_t {helper}(void);")), "{}", c.text);
            assert!(c.text.contains(&format!(" = {helper}();")), "{}", c.text);
            assert!(!c.text.contains(if is_gs { "__vect_fs_base" } else { "__vect_gs_base" }));
            assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
        }
    }
}

#[test]
fn segment_projection_rejects_wide_mutated_nonentry_and_phi_inputs() {
    use vect_decomp::DiagnosticKind;
    use vect_decomp::high::{AliasClass, ExprKind, Stmt, VarOrigin};
    use vect_ir::OpCode;
    for is_gs in [false, true] {
        for case in ["wide", "mutated", "nonentry", "phi"] {
            let ssa = build(32, |a| {
                a.mov(eax, if is_gs { dword_ptr(0x30).gs() } else { dword_ptr(0x30).fs() })?;
                a.ret()
            });
            let abi = Abi::for_bits(32);
            let mut sig = Signature::bottom(&abi);
            sig.ret =
                Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
            let mut high = build_high(&ssa, &Frame::empty(), &abi, &sig, &[], budget()).value;
            let slot = if is_gs {
                vect_decomp::abi::GS_BASE.offset
            } else {
                vect_decomp::abi::FS_BASE.offset
            };
            let var = high
                .vars
                .iter()
                .find(|v| matches!(v.origin, VarOrigin::LiveOut { slot: s } if s == slot))
                .unwrap()
                .id;
            match case {
                "nonentry" => high.entry_values.retain(|&(v, _)| v != var),
                "phi" => high.phi[var.index()] = true,
                "mutated" => {
                    let value = high.intern(ExprKind::Const { value: 1, size: 8 });
                    high.blocks[0]
                        .stmts
                        .insert(0, Stmt::Assign { dst: var, src: value, addr: origin(32) });
                }
                "wide" => {
                    let read = high.intern(ExprKind::Var(var));
                    let one = high.intern(ExprKind::Const { value: 1, size: 8 });
                    let value = high.intern(ExprKind::Op {
                        code: OpCode::IntAdd,
                        args: [read, one].into_iter().collect(),
                        size: 8,
                    });
                    let addr = high.intern(ExprKind::Const { value: 0x200000, size: 4 });
                    high.blocks[0].stmts.insert(
                        0,
                        Stmt::Store {
                            addr,
                            val: value,
                            size: 8,
                            class: AliasClass::Unknown,
                            addr_insn: origin(32),
                        },
                    );
                }
                _ => unreachable!(),
            }
            let structure = build_structure(&high, Some(&ssa), None, budget());
            let original = high.clone();
            let c = emit_c(&high, &structure.value, &sig, origin(32), 32, None);
            assert!(
                c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
                "{case} {is_gs}: {c:?}"
            );
            assert_eq!(high, original);
        }
    }
}

#[test]
fn shared_segment_read_with_low_parent_still_rejects_bare_control_consumers() {
    use vect_decomp::high::{ExprKind, Stmt, VarOrigin};
    use vect_decomp::{DiagnosticKind, Region};
    for case in [
        "if",
        "while",
        "do",
        "for-init",
        "for-cond",
        "for-step",
        "switch",
        "return",
        "jump",
        "high-branch",
        "high-jump",
    ] {
        let ssa = build(32, |a| {
            a.mov(eax, dword_ptr(0x30).fs())?;
            a.ret()
        });
        let abi = Abi::for_bits(32);
        let mut sig = Signature::bottom(&abi);
        sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
        let mut high = build_high(&ssa, &Frame::empty(), &abi, &sig, &[], budget()).value;
        let var = high.vars.iter().find(|v| matches!(v.origin, VarOrigin::LiveOut { slot } if slot == vect_decomp::abi::FS_BASE.offset)).unwrap().id;
        // Reuse the actual read ID already consumed by native low32 addressing.
        let read = high
            .exprs
            .iter()
            .find_map(|e| {
                let ExprKind::Op { args, .. } = e else { return None };
                args.iter()
                    .copied()
                    .find(|&id| matches!(high.expr(id), ExprKind::Var(v) if *v == var))
            })
            .unwrap();
        let mut structure = build_structure(&high, Some(&ssa), None, budget()).value;
        let empty = structure.intern(Region::Seq(vec![]));
        let zero = high.intern(ExprKind::Const { value: 0, size: 1 });
        let region = match case {
            "if" => Region::If { cond: read, then: empty, els: None },
            "while" => Region::While { cond: read, body: empty },
            "do" => Region::DoWhile { cond: read, body: empty },
            "for-init" => Region::For { init: Some(read), cond: zero, step: None, body: empty },
            "for-cond" => Region::For { init: None, cond: read, step: None, body: empty },
            "for-step" => Region::For { init: None, cond: zero, step: Some(read), body: empty },
            "switch" => Region::Switch { val: read, cases: vec![], default: None, dispatch: None },
            "return" => Region::Return { val: Some(read) },
            "jump" => Region::JumpInd { target: read },
            "high-branch" => {
                let id = high.blocks[0].id;
                *high.blocks[0].stmts.last_mut().unwrap() = Stmt::Branch {
                    cond: Some(read),
                    taken: id,
                    fall: None,
                    leave: Some(origin(32) + 0x100),
                    addr: origin(32) + 1,
                };
                Region::Seq(vec![])
            }
            "high-jump" => {
                *high.blocks[0].stmts.last_mut().unwrap() =
                    Stmt::JumpInd { target: read, addr: origin(32) + 1 };
                Region::Seq(vec![])
            }
            _ => unreachable!(),
        };
        let control = structure.intern(region);
        let original_root = structure.root.unwrap();
        structure.root = Some(structure.intern(Region::Seq(vec![control, original_root])));
        let original_high = high.clone();
        let original_st = structure.clone();
        let c = emit_c(&high, &structure, &sig, origin(32), 32, None);
        assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{case}: {c:?}");
        assert_eq!(high, original_high);
        assert_eq!(structure, original_st);
        if case == "if" {
            assert!(c.text.contains("if (v1)"), "{}", c.text);
        }
    }
}
