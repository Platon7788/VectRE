//! Unflatten: `state = const` arms stitch to a line; missing next keeps dispatcher.

use rustc_hash::FxHashSet;
use vect_decomp::high::{AliasClass, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{Budget, DiagnosticKind, Meter, Profile};
use vect_ir::{BlockId, RegisterLayout, SsaFunc, Varnode};

const STATE: i64 = -20;

fn dummy_ssa() -> SsaFunc {
    let layout = RegisterLayout::new(vec![Varnode::reg(0, 8)], vec![]);
    SsaFunc::new(layout, BlockId::after([]), 0, 1)
}

fn budget() -> Budget {
    Budget::deterministic(Profile::Default)
}

fn apply(high: &mut HighFunc) -> Vec<vect_decomp::Diagnostic> {
    let ssa = dummy_ssa();
    let mut meter = Meter::new(budget());
    vect_deobf::deobf(high, &ssa, None, &mut meter)
}

fn ids(n: usize) -> Vec<BlockId> {
    let mut id = BlockId::after([]);
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(id);
        id = id.next();
    }
    v
}

fn store_state(h: &mut HighFunc, val: u64, at: u64) -> Stmt {
    let c = h.intern(ExprKind::Const { value: val, size: 4 });
    let ea = h.intern(ExprKind::Const { value: 0, size: 8 });
    Stmt::Store {
        addr: ea,
        val: c,
        size: 4,
        class: AliasClass::Frame { offset: STATE },
        addr_insn: at,
    }
}

fn br(taken: BlockId, at: u64) -> Stmt {
    Stmt::Branch { cond: None, taken, fall: None, leave: None, addr: at }
}

fn ret(h: &mut HighFunc, at: u64) -> Stmt {
    let z = h.intern(ExprKind::Const { value: 0, size: 8 });
    Stmt::Return { val: Some(z), addr: at }
}

fn push(
    h: &mut HighFunc,
    id: BlockId,
    start: u64,
    succs: Vec<BlockId>,
    preds: Vec<BlockId>,
    stmts: Vec<Stmt>,
) {
    h.blocks.push(HighBlock { id, start, end: start + 0x10, succs, preds, stmts });
}

/// 0→3→2→5→1→4 like `trap_flatten`.
fn flatten_high(case0_writes_next: bool) -> (HighFunc, Vec<BlockId>) {
    let id = ids(12);
    let mut h = HighFunc::empty();
    h.entry = Some(id[0]);
    let dummy_addr = h.intern(ExprKind::Const { value: 0, size: 8 });
    let dummy = h.intern(ExprKind::Load {
        addr: dummy_addr,
        size: 4,
        class: AliasClass::Frame { offset: STATE },
    });
    let entry_st = vec![store_state(&mut h, 0, 0x100), br(id[1], 0x108)];
    push(&mut h, id[0], 0x100, vec![id[1]], vec![], entry_st);
    let hdr = vec![Stmt::Branch {
        cond: Some(dummy),
        taken: id[9],
        fall: Some(id[2]),
        leave: None,
        addr: 0x11c,
    }];
    push(&mut h, id[1], 0x110, vec![id[9], id[2]], vec![id[0], id[10]], hdr);
    let disp_ret = ret(&mut h, 0x128);
    push(&mut h, id[2], 0x120, id[3..9].to_vec(), vec![id[1]], vec![disp_ret]);
    let nexts = [3u64, 4, 5, 2, 0, 1];
    for (i, &nxt) in nexts.iter().enumerate() {
        let b = id[3 + i];
        let start = 0x130 + (i as u64) * 0x10;
        let (succs, preds, stmts) = if i == 4 {
            (vec![id[11]], vec![id[2]], vec![br(id[11], start + 8)])
        } else {
            let mut stmts = Vec::new();
            if !(i == 0 && !case0_writes_next) {
                stmts.push(store_state(&mut h, nxt, start));
            }
            stmts.push(br(id[10], start + 8));
            (vec![id[10]], vec![id[2]], stmts)
        };
        push(&mut h, b, start, succs, preds, stmts);
    }
    push(&mut h, id[9], 0x190, vec![id[11]], vec![id[1]], vec![br(id[11], 0x198)]);
    push(
        &mut h,
        id[10],
        0x1a0,
        vec![id[1]],
        vec![id[3], id[4], id[5], id[6], id[8]],
        vec![br(id[1], 0x1a4)],
    );
    let ep = ret(&mut h, 0x1b8);
    push(&mut h, id[11], 0x1b0, vec![], vec![id[7], id[9]], vec![ep]);
    (h, id)
}

fn line(high: &HighFunc) -> Vec<BlockId> {
    let mut cur = high.entry.expect("entry");
    let mut out = vec![cur];
    let mut seen = FxHashSet::default();
    seen.insert(cur);
    while let Some(b) = high.blocks.iter().find(|b| b.id == cur) {
        match b.succs.as_slice() {
            [s] if seen.insert(*s) => {
                cur = *s;
                out.push(cur);
            }
            _ => break,
        }
    }
    out
}

#[test]
fn trap_flatten_shape_stitches_0_3_2_5_1_4() {
    let (mut high, id) = flatten_high(true);
    let diags = apply(&mut high);
    assert!(
        diags
            .iter()
            .any(|d| d.kind == DiagnosticKind::Flattening && d.message.contains("recovered")),
        "diags={diags:?}"
    );
    let got = line(&high);
    let want = vec![id[0], id[3], id[6], id[5], id[8], id[4], id[7], id[11]];
    assert_eq!(got, want, "stitched {:?}", got);
    let disp = high.blocks.iter().find(|b| b.id == id[2]).expect("disp");
    assert!(disp.succs.is_empty() && disp.stmts.is_empty(), "dispatcher still live");
}

#[test]
fn recovered_flatten_drops_unreachable_dispatcher_vars() {
    let (mut high, _) = flatten_high(true);
    high.intern_var("junk".to_owned(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
    apply(&mut high);
    assert!(
        high.vars.iter().all(|v| v.name != "junk"),
        "junk survived DCE: {:?}",
        high.vars.iter().map(|v| &v.name).collect::<Vec<_>>()
    );
}

#[test]
fn missing_state_transition_keeps_dispatcher() {
    let (mut high, id) = flatten_high(false);
    let diags = apply(&mut high);
    assert!(
        !diags
            .iter()
            .any(|d| d.kind == DiagnosticKind::Flattening && d.message.contains("recovered")),
        "claimed recovered: {diags:?}"
    );
    let disp = high.blocks.iter().find(|b| b.id == id[2]).expect("disp");
    assert_eq!(disp.succs.len(), 6, "dispatcher succs {:?}", disp.succs);
}

#[test]
fn return_without_state_machine_is_untouched() {
    let mut high = HighFunc::empty();
    let id = BlockId::after([]);
    high.entry = Some(id);
    let z = high.intern(ExprKind::Const { value: 1, size: 4 });
    high.blocks.push(HighBlock {
        id,
        start: 0x100,
        end: 0x108,
        succs: vec![],
        preds: vec![],
        stmts: vec![Stmt::Return { val: Some(z), addr: 0x100 }],
    });
    let diags = apply(&mut high);
    assert!(!diags.iter().any(|d| d.kind == DiagnosticKind::Flattening), "{diags:?}");
    assert_eq!(high.blocks[0].stmts.len(), 1);
}
