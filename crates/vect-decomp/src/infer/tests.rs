//! Alias identity is a semantic claim, including non-copy writes and byte overlaps.
use super::*;
use crate::high::HighBlock;
use vect_ir::CfgBuilder;

fn fixture() -> (HighFunc, VarId, ExprId) {
    let mut h = HighFunc::empty();
    let p = h.intern_var("a0".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Param { index: 0 });
    let e = h.intern(ExprKind::Var(p));
    let id = CfgBuilder::new(0x1000).add_block(0x1000, 0x1010);
    h.blocks.push(HighBlock {
        id,
        start: 0x1000,
        end: 0x1010,
        succs: vec![],
        preds: vec![],
        stmts: vec![],
    });
    h.entry = Some(id);
    (h, p, e)
}

fn assign(h: &mut HighFunc, dst: VarId, src: ExprId) {
    h.blocks[0].stmts.push(Stmt::Assign { dst, src, addr: 0x1000 });
}

fn frame_store(h: &mut HighFunc, offset: i64, size: u16, val: ExprId) {
    let addr = h.intern(ExprKind::Const { value: 0x2000, size: 8 });
    h.blocks[0].stmts.push(Stmt::Store {
        addr,
        val,
        size,
        class: AliasClass::Frame { offset },
        addr_insn: 0x1001,
    });
}

#[test]
fn a_noncopy_reassignment_invalidates_the_old_parameter_identity() {
    let (mut h, _, e) = fixture();
    let v = h.intern_var("cursor".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Scratch);
    assign(&mut h, v, e);
    let old = h.intern(ExprKind::Var(v));
    let one = h.intern(ExprKind::Const { value: 1, size: 8 });
    let advanced =
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: [old, one].into(), size: 8 });
    assign(&mut h, v, advanced);
    assert_eq!(param_aliases(&h).of(&h, v), None);
}

#[test]
fn truncating_a_pointer_does_not_preserve_its_address() {
    let (mut h, _, e) = fixture();
    let v = h.intern_var("low".into(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
    let zero = h.intern(ExprKind::Const { value: 0, size: 8 });
    let low = h.intern(ExprKind::Op { code: OpCode::SubPiece, args: [e, zero].into(), size: 4 });
    assign(&mut h, v, low);
    assert_eq!(param_aliases(&h).of(&h, v), None);
    assert_eq!(peel_param(&h, low, &param_aliases(&h)), None);
}

#[test]
fn an_unwritten_home_slot_is_not_an_initialized_argument() {
    let (mut h, _, _) = fixture();
    let addr = h.intern(ExprKind::Const { value: 0x2000, size: 8 });
    let load = h.intern(ExprKind::Load { addr, size: 8, class: AliasClass::Frame { offset: 8 } });
    assert_eq!(peel_param(&h, load, &param_aliases(&h)), None);
}

#[test]
fn a_partial_overwrite_invalidates_the_entire_home_pointer() {
    let (mut h, _, e) = fixture();
    frame_store(&mut h, 8, 8, e);
    let high = h.intern(ExprKind::Const { value: 0x1234, size: 4 });
    frame_store(&mut h, 12, 4, high);
    assert_eq!(param_aliases(&h).of_frame(8), None);
}

#[test]
fn an_immutable_same_width_copy_preserves_identity() {
    let (mut h, _, e) = fixture();
    let v = h.intern_var("copy".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Scratch);
    assign(&mut h, v, e);
    assert_eq!(param_aliases(&h).of(&h, v), Some(0));
}

#[test]
fn assigning_another_argument_does_not_rename_all_earlier_uses() {
    let (mut h, p, e) = fixture();
    let q = h.intern_var("a1".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Param { index: 1 });
    let snapshot =
        h.intern_var("snapshot".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Scratch);
    assign(&mut h, snapshot, e);
    let other = h.intern(ExprKind::Var(q));
    assign(&mut h, p, other);
    let aliases = param_aliases(&h);
    assert_eq!(aliases.of(&h, p), None);
    assert_eq!(aliases.of(&h, snapshot), None);
    assert_eq!(aliases.of(&h, q), Some(1));
}

#[test]
fn a_phi_or_call_result_cannot_be_an_entry_pointer_alias() {
    let (mut h, _, e) = fixture();
    let v = h.intern_var("merged".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Scratch);
    assign(&mut h, v, e);
    h.phi[v.index()] = true;
    assert_eq!(param_aliases(&h).of(&h, v), None);
    h.phi[v.index()] = false;
    let target = crate::high::CallTarget::Direct(0x4000);
    h.blocks[0].stmts.push(Stmt::Call { target, args: vec![], ret: Some(v), addr: 0x1002 });
    assert_eq!(param_aliases(&h).of(&h, v), None);
}

#[test]
fn long_copy_chains_are_resolved_without_a_depth_cap_or_recursive_walk() {
    let (mut h, _, mut value) = fixture();
    let mut last = None;
    for index in 0..8192 {
        let v =
            h.intern_var(format!("copy{index}"), TypeHint::Pointer { size: 8 }, VarOrigin::Scratch);
        assign(&mut h, v, value);
        value = h.intern(ExprKind::Var(v));
        last = Some(v);
    }
    let aliases = param_aliases(&h);
    assert_eq!(aliases.of(&h, last.unwrap()), Some(0));
    assert_eq!(aliases.by_var.len(), 8193);
}

#[test]
fn a_copy_cycle_without_an_argument_root_has_no_proven_identity() {
    let (mut h, _, _) = fixture();
    let a = h.intern_var("a".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Scratch);
    let b = h.intern_var("b".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Scratch);
    let ea = h.intern(ExprKind::Var(a));
    let eb = h.intern(ExprKind::Var(b));
    assign(&mut h, a, eb);
    assign(&mut h, b, ea);
    assert_eq!(param_aliases(&h).of(&h, a), None);
    assert_eq!(param_aliases(&h).of(&h, b), None);
}

fn frame_load(h: &mut HighFunc, offset: i64, size: u16) -> ExprId {
    let addr = h.intern(ExprKind::Const { value: 0x2000, size: 8 });
    h.intern(ExprKind::Load { addr, size, class: AliasClass::Frame { offset } })
}

#[test]
fn initialized_immutable_homes_preserve_only_full_width_reads() {
    for width in [4, 8] {
        for offset in [-64, 8, 16, 4096] {
            let (mut h, p, _) = fixture();
            h.vars[p.index()].hint = TypeHint::Pointer { size: width };
            let e = h.intern(ExprKind::Var(p));
            frame_store(&mut h, offset, width, e);
            let load = frame_load(&mut h, offset, width);
            let copy = h.intern_var(
                "snapshot".into(),
                TypeHint::Pointer { size: width },
                VarOrigin::Scratch,
            );
            assign(&mut h, copy, load);
            let aliases = param_aliases(&h);
            assert_eq!(aliases.of_frame(offset), Some(0));
            assert_eq!(aliases.of(&h, copy), Some(0));
            assert_eq!(peel_param(&h, load, &aliases), Some((0, 0)));
            let narrow = frame_load(&mut h, offset, width / 2);
            assert_eq!(peel_param(&h, narrow, &aliases), None);
        }
    }
}

#[test]
fn early_reads_unknown_writes_calls_and_mutable_frame_names_poison_homes() {
    for scenario in 0..6 {
        let (mut h, _, e) = fixture();
        let load = frame_load(&mut h, 8, 8);
        let slot = h.intern_var(
            "s8".into(),
            TypeHint::Pointer { size: 8 },
            VarOrigin::Frame { offset: 8 },
        );
        if scenario == 0 {
            assign(&mut h, slot, load);
        }
        frame_store(&mut h, 8, 8, e);
        match scenario {
            0 => {}
            1 => h.blocks[0].stmts.push(Stmt::Call {
                target: crate::high::CallTarget::Direct(0x3000),
                args: vec![],
                ret: None,
                addr: 0x1002,
            }),
            2 => {
                frame_store(&mut h, 8, 8, e);
                if let Stmt::Store { class, .. } = h.blocks[0].stmts.last_mut().unwrap() {
                    *class = AliasClass::Unknown;
                }
            }
            3 => assign(&mut h, slot, e),
            4 => h.phi[slot.index()] = true,
            5 => {
                let id = h.blocks[0].id;
                h.blocks[0].succs.push(id);
            }
            _ => unreachable!(),
        }
        assert_eq!(param_aliases(&h).of_frame(8), None, "scenario {scenario}");
    }
}

#[test]
fn every_overlapping_byte_write_rejects_but_adjacent_writes_do_not() {
    for width in [4, 8] {
        for relative in -8..=8 {
            let (mut h, _, e) = fixture();
            h.vars[0].hint = TypeHint::Pointer { size: width };
            frame_store(&mut h, 8, width, e);
            let byte = h.intern(ExprKind::Const { value: 0xAA, size: 1 });
            frame_store(&mut h, 8 + relative, 1, byte);
            let expected = if (0..i64::from(width)).contains(&relative) { None } else { Some(0) };
            assert_eq!(param_aliases(&h).of_frame(8), expected, "width {width}, byte {relative}");
        }
    }
}

#[test]
fn entry_initialization_dominates_loop_reads_but_loop_writes_are_mutable() {
    for mutation in [false, true] {
        let (mut h, _, e) = fixture();
        frame_store(&mut h, 8, 8, e);
        let mut cfg = CfgBuilder::new(0x1000);
        let first = cfg.add_block(0x1000, 0x1010);
        let second = cfg.add_block(0x1010, 0x1020);
        h.blocks[0].succs.push(second);
        let load = frame_load(&mut h, 8, 8);
        let out = h.intern_var("loaded".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Scratch);
        h.blocks.push(HighBlock {
            id: second,
            start: 0x1010,
            end: 0x1020,
            preds: vec![first, second],
            succs: vec![second],
            stmts: vec![Stmt::Assign { dst: out, src: load, addr: 0x1010 }],
        });
        if mutation {
            frame_store(&mut h, 8, 8, e);
            let write = h.blocks[0].stmts.pop().unwrap();
            h.blocks[1].stmts.push(write);
        }
        assert_eq!(param_aliases(&h).of_frame(8), if mutation { None } else { Some(0) });
        // Moving initialization onto the loop loses dominance of the first read.
        let initialization = h.blocks[0].stmts.remove(0);
        h.blocks[1].stmts.push(initialization);
        assert_eq!(param_aliases(&h).of_frame(8), None);
    }
}

#[test]
fn a_single_copy_does_not_authorize_reads_before_its_definition() {
    let (mut h, _, e) = fixture();
    let v = h.intern_var("later".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Scratch);
    let before = h.intern(ExprKind::Var(v));
    let load = h.intern(ExprKind::Load { addr: before, size: 1, class: AliasClass::Unknown });
    let byte = h.intern_var("byte".into(), TypeHint::Unsigned { size: 1 }, VarOrigin::Scratch);
    assign(&mut h, byte, load);
    assign(&mut h, v, e);
    assert_eq!(param_aliases(&h).of(&h, v), None);
}

#[test]
fn exhausted_reverse_chain_hints_do_not_weaken_linear_identity_proofs() {
    let (mut h, _, mut value) = fixture();
    let mut last = None;
    for index in 0..8192 {
        let var = h.intern_var(
            format!("reverse{index}"),
            TypeHint::Pointer { size: 8 },
            VarOrigin::Scratch,
        );
        assign(&mut h, var, value);
        value = h.intern(ExprKind::Var(var));
        last = Some(var);
    }
    h.blocks[0].stmts.reverse();
    assert!(
        param_hints(&h).by_var.is_empty(),
        "bounded hints must fall back, not expose partial evidence"
    );
    // Definitions now follow reads, so they cannot authorize C substitution.
    assert_eq!(param_aliases(&h).of(&h, last.unwrap()), None);
}

/// `cursor = a0; cursor = cursor + 1`: some reads of `cursor` are not the
/// parameter, so not even a shape hint (a cast of the current value) names a
/// field of the parameter's struct through it.
#[test]
fn a_mutable_pointer_takes_no_parameter_view() {
    let (mut h, _, e) = fixture();
    let var = h.intern_var("cursor".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Scratch);
    assign(&mut h, var, e);
    let current = h.intern(ExprKind::Var(var));
    let one = h.intern(ExprKind::Const { value: 1, size: 8 });
    let next =
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: [current, one].into(), size: 8 });
    assign(&mut h, var, next);
    let aliases = param_aliases(&h);
    assert_eq!(peel_param(&h, current, &aliases), None);
    assert_eq!(typed_base(&h, current, &aliases), None);
}
