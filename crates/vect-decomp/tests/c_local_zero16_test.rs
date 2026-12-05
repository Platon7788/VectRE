//! Reaching-value controls use hand-built High so SSA folding cannot hide them.
use vect_decomp::high::{
    AliasClass, ExprId, ExprKind, HighBlock, Stmt, TypeHint, VarId, VarOrigin,
};
use vect_decomp::{Abi, Decompiled, HighFunc, Region, Signature, Structured, emit_c};
use vect_ir::{CfgBuilder, OpCode};

struct Fixture {
    high: HighFunc,
    x: VarId,
    y: VarId,
    ex: ExprId,
    ey: ExprId,
    zero: ExprId,
    nonzero: ExprId,
    address: ExprId,
}

impl Fixture {
    fn new() -> Self {
        let mut high = HighFunc::empty();
        let x = high.intern_var("x".into(), TypeHint::Unknown { size: 16 }, VarOrigin::Scratch);
        let y = high.intern_var("y".into(), TypeHint::Unknown { size: 16 }, VarOrigin::Scratch);
        let ex = high.intern(ExprKind::Var(x));
        let ey = high.intern(ExprKind::Var(y));
        let zero = high.intern(ExprKind::Const { value: 0, size: 16 });
        let nonzero = high.intern(ExprKind::Const { value: 1, size: 16 });
        let address = high.intern(ExprKind::Const { value: 0, size: 8 });
        Self { high, x, y, ex, ey, zero, nonzero, address }
    }

    fn assign(&self, dst: VarId, src: ExprId) -> Stmt {
        Stmt::Assign { dst, src, addr: 0x1000 }
    }

    fn store(&self, val: ExprId) -> Stmt {
        Stmt::Store {
            addr: self.address,
            val,
            size: 16,
            class: AliasClass::Frame { offset: -32 },
            addr_insn: 0x1001,
        }
    }

    fn print(self, blocks: Vec<Vec<Stmt>>) -> Decompiled {
        self.print_with(blocks, |_, _| {})
    }

    fn print_with(
        mut self,
        blocks: Vec<Vec<Stmt>>,
        reshape: impl FnOnce(&mut HighFunc, &mut Structured),
    ) -> Decompiled {
        let mut cfg = CfgBuilder::new(0x1000);
        let ids: Vec<_> = (0..blocks.len())
            .map(|i| cfg.add_block(0x1000 + i as u64 * 16, 0x100F + i as u64 * 16))
            .collect();
        let mut tree = Structured::empty();
        let mut regions = Vec::new();
        for (i, stmts) in blocks.into_iter().enumerate() {
            self.high.blocks.push(HighBlock {
                id: ids[i],
                start: 0x1000 + i as u64 * 16,
                end: 0x100F + i as u64 * 16,
                preds: i.checked_sub(1).map(|j| ids[j]).into_iter().collect(),
                succs: ids.get(i + 1).copied().into_iter().collect(),
                stmts,
            });
            regions.push(tree.intern(Region::Leaf(ids[i])));
        }
        self.high.entry = ids.first().copied();
        tree.root = Some(tree.intern(Region::Seq(regions)));
        reshape(&mut self.high, &mut tree);
        let sig = Signature::bottom(&Abi::for_bits(64));
        emit_c(&self.high, &tree, &sig, 0x1000, 64, None)
    }
}

fn check(c: &Decompiled, clears: usize, unknown_stores: usize) {
    assert_eq!(c.text.matches("memset(__vect_frame_").count(), clears, "{}", c.text);
    // One occurrence is the explicit helper declaration, the rest are calls.
    assert_eq!(
        c.text.matches("__vect_unknown_frame_store16(").count(),
        unknown_stores + 1,
        "{}",
        c.text
    );
}

#[test]
fn copied_local_zero_clears_the_full_width_and_survives_source_reassignment() {
    let f = Fixture::new();
    let body = vec![
        f.assign(f.x, f.zero),
        f.assign(f.y, f.ex),
        f.assign(f.x, f.nonzero),
        f.store(f.ey),
        f.store(f.ex),
    ];
    let c = f.print(vec![body]);
    check(&c, 1, 1);
    assert!(c.text.contains(", 0, 16)"), "{}", c.text);
    // This proof does not make unrelated 128-bit C locals/ABI supported.
    assert!(!c.diagnostics.is_empty());
}

#[test]
fn a_later_definition_cannot_initialize_an_earlier_store() {
    let f = Fixture::new();
    let body = vec![f.store(f.ex), f.assign(f.x, f.zero), f.store(f.ex)];
    check(&f.print(vec![body]), 1, 1);
}

#[test]
fn redefinition_and_unknown_self_copy_kill_or_preserve_the_correct_value() {
    let f = Fixture::new();
    let body = vec![
        f.assign(f.x, f.ex),
        f.store(f.ex),
        f.assign(f.x, f.zero),
        f.assign(f.x, f.ex),
        f.store(f.ex),
        f.assign(f.x, f.ey),
        f.store(f.ex),
    ];
    check(&f.print(vec![body]), 1, 2);
}

#[test]
fn a_call_result_invalidates_its_destination_but_not_other_value_copies() {
    let f = Fixture::new();
    let body = vec![
        f.assign(f.x, f.zero),
        f.assign(f.y, f.ex),
        Stmt::Call {
            target: vect_decomp::high::CallTarget::Direct(0x2000),
            args: vec![],
            ret: Some(f.x),
            addr: 0x1002,
        },
        f.store(f.ex),
        f.store(f.ey),
    ];
    check(&f.print(vec![body]), 1, 1);
}

#[test]
fn facts_do_not_cross_leaf_boundaries_even_with_a_single_predecessor() {
    let f = Fixture::new();
    let first = vec![f.assign(f.x, f.zero)];
    let second = vec![f.store(f.ex), f.assign(f.x, f.zero), f.store(f.ex)];
    check(&f.print(vec![first, second]), 1, 1);
}

#[test]
fn wrong_width_sources_and_destinations_are_not_proof_of_zero16() {
    for destination_width in [8, 16] {
        let mut f = Fixture::new();
        f.high.vars[f.x.index()].hint = TypeHint::Unknown { size: destination_width };
        let source = if destination_width == 16 {
            f.high.intern(ExprKind::Const { value: 0, size: 8 })
        } else {
            f.zero
        };
        let body = vec![f.assign(f.x, source), f.store(f.ex)];
        check(&f.print(vec![body]), 0, 1);
    }
}

#[test]
fn addressable_frame_variables_are_not_treated_as_immutable_copies() {
    let mut f = Fixture::new();
    f.high.vars[f.x.index()].origin = VarOrigin::Frame { offset: -64 };
    let body = vec![f.assign(f.x, f.zero), f.store(f.ex)];
    check(&f.print(vec![body]), 0, 1);
}

/// `Piece(1, 0)`: the low half is zero, the upper bytes are not. A call
/// reading the whole value keeps it 16 bytes (`c_print::lanes::split`
/// leaves it whole), so the store is the explicit 16-byte boundary.
#[test]
fn a_zero_low_piece_does_not_hide_unknown_or_nonzero_upper_bytes() {
    let mut f = Fixture::new();
    let piece = zero_low_piece(&mut f);
    let read = Stmt::Call {
        target: vect_decomp::high::CallTarget::Direct(0x2000),
        args: vec![f.ex],
        ret: None,
        addr: 0x1002,
    };
    let body = vec![f.assign(f.x, piece), f.store(f.ex), read];
    check(&f.print(vec![body]), 0, 1);
}

/// The same value only moved: it splits into 8-byte halves, and the
/// nonzero upper half is stored as such — still no `memset`.
#[test]
fn a_moved_zero_low_piece_stores_its_nonzero_upper_half() {
    let mut f = Fixture::new();
    let piece = zero_low_piece(&mut f);
    let body = vec![f.assign(f.x, piece), f.store(f.ex)];
    let c = f.print(vec![body]);
    assert_eq!(c.text.matches("memset(__vect_frame_").count(), 0, "{}", c.text);
    assert!(!c.text.contains("__vect_unknown_frame_store16("), "{}", c.text);
    assert!(c.text.contains("x_hi = 1;") && c.text.contains("= x_hi;"), "{}", c.text);
}

fn zero_low_piece(f: &mut Fixture) -> ExprId {
    let low = f.high.intern(ExprKind::Const { value: 0, size: 8 });
    let high = f.high.intern(ExprKind::Const { value: 1, size: 8 });
    f.high.intern(ExprKind::Op {
        code: OpCode::Piece,
        args: [high, low].into_iter().collect(),
        size: 16,
    })
}

#[test]
fn a_zero_on_one_branch_is_not_a_zero_at_the_join() {
    let f = Fixture::new();
    // A call reading `x` whole keeps it 16 bytes (`c_print::lanes::split`
    // would otherwise move it as halves), so the store stays the boundary.
    let read = Stmt::Call {
        target: vect_decomp::high::CallTarget::Direct(0x2000),
        args: vec![f.ex],
        ret: None,
        addr: 0x1032,
    };
    let blocks = vec![vec![], vec![f.assign(f.x, f.zero)], vec![], vec![f.store(f.ex), read]];
    let c = f.print_with(blocks, |high, tree| {
        let Region::Seq(leaves) = tree.region(tree.root.unwrap()).clone() else { panic!() };
        let ids: Vec<_> = high.blocks.iter().map(|b| b.id).collect();
        let address = high.intern(ExprKind::Const { value: 0x8000, size: 8 });
        let cond = high.intern(ExprKind::Load {
            addr: address,
            size: 1,
            class: AliasClass::Global { addr: 0x8000 },
        });
        high.blocks[0].succs = vec![ids[1], ids[2]];
        high.blocks[0].stmts.push(Stmt::Branch {
            cond: Some(cond),
            taken: ids[1],
            fall: Some(ids[2]),
            leave: None,
            addr: 0x1000,
        });
        high.blocks[1].preds = vec![ids[0]];
        high.blocks[2].preds = vec![ids[0]];
        high.blocks[1].succs = vec![ids[3]];
        high.blocks[2].succs = vec![ids[3]];
        high.blocks[3].preds = vec![ids[1], ids[2]];
        let branch = tree.intern(Region::If { cond, then: leaves[1], els: Some(leaves[2]) });
        tree.root = Some(tree.intern(Region::Seq(vec![leaves[0], branch, leaves[3]])));
    });
    check(&c, 0, 1);
    assert!(c.text.contains("if ("), "{}", c.text);
}

#[test]
fn a_backedge_definition_cannot_initialize_the_first_iteration() {
    let f = Fixture::new();
    let body = vec![f.store(f.ex), f.assign(f.x, f.zero), f.store(f.ex)];
    let c = f.print_with(vec![body], |high, tree| {
        let id = high.blocks[0].id;
        high.blocks[0].preds = vec![id];
        high.blocks[0].succs = vec![id];
        let cond = high.intern(ExprKind::Const { value: 1, size: 1 });
        high.blocks[0].stmts.push(Stmt::Branch {
            cond: Some(cond),
            taken: id,
            fall: None,
            leave: None,
            addr: 0x100F,
        });
        tree.root = Some(tree.intern(Region::While { cond, body: tree.root.unwrap() }));
    });
    check(&c, 1, 1);
    assert!(c.text.contains("while ("), "{}", c.text);
}

#[test]
fn a_live_register_requires_a_definition_and_no_intervening_call() {
    let mut f = Fixture::new();
    f.high.vars[f.x.index()].origin = VarOrigin::LiveOut { slot: 0x200 };
    let body = vec![
        f.store(f.ex),
        f.assign(f.x, f.zero),
        f.store(f.ex),
        Stmt::Call {
            target: vect_decomp::high::CallTarget::Direct(0x2000),
            args: vec![],
            ret: None,
            addr: 0x1002,
        },
        f.store(f.ex),
    ];
    check(&f.print(vec![body]), 1, 2);
}
