//! Деобфускатор на враждебном High (quality hardening 2026-09-23, поток C):
//! правила вывода направленные (DEOBF-7), чтение памяти не переносится через
//! запись (DEOBF-6), ANF не растёт экспоненциально (DEOBF-2).

use vect_decomp::high::{
    AliasClass, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarId, VarOrigin,
};
use vect_decomp::{Budget, DiagnosticKind, Meter, Profile};
use vect_ir::{BlockId, OpCode, RegisterLayout, SsaFunc, Varnode};

const G: u64 = 0x40_8000;

fn dummy_ssa() -> SsaFunc {
    let layout = RegisterLayout::new(vec![Varnode::reg(0, 8)], vec![]);
    SsaFunc::new(layout, BlockId::after([]), 0, 1)
}

fn deobf(high: &mut HighFunc) -> Vec<vect_decomp::Diagnostic> {
    let ssa = dummy_ssa();
    let mut meter = Meter::new(Budget::deterministic(Profile::Default));
    vect_deobf::deobf(high, &ssa, None, &mut meter)
}

fn param(h: &mut HighFunc, i: usize, size: u16) -> VarId {
    h.intern_var(format!("a{i}"), TypeHint::Unknown { size }, VarOrigin::Param { index: i })
}

fn op(h: &mut HighFunc, code: OpCode, args: &[ExprId], size: u16) -> ExprId {
    h.intern(ExprKind::Op { code, args: args.iter().copied().collect(), size })
}

fn k(h: &mut HighFunc, value: u64, size: u16) -> ExprId {
    h.intern(ExprKind::Const { value, size })
}

fn load_g(h: &mut HighFunc) -> ExprId {
    let a = k(h, G, 4);
    h.intern(ExprKind::Load { addr: a, size: 4, class: AliasClass::Global { addr: G } })
}

/// Вход: `pre`, затем `if (cond) goto T else goto F`; T и F — `return`.
fn diamond(h: &mut HighFunc, pre: Vec<Stmt>, cond: ExprId) -> [BlockId; 3] {
    let e = BlockId::after([]);
    let t = e.next();
    let f = t.next();
    h.entry = Some(e);
    let mut stmts = pre;
    stmts.push(Stmt::Branch { cond: Some(cond), taken: t, fall: Some(f), leave: None, addr: 0x10 });
    h.blocks.push(HighBlock {
        id: e,
        start: 0,
        end: 0x20,
        succs: vec![t, f],
        preds: vec![],
        stmts,
    });
    for (id, at) in [(t, 0x20u64), (f, 0x30)] {
        h.blocks.push(HighBlock {
            id,
            start: at,
            end: at + 0x10,
            succs: vec![],
            preds: vec![e],
            stmts: vec![Stmt::Return { val: None, addr: at }],
        });
    }
    [e, t, f]
}

fn folded(diags: &[vect_decomp::Diagnostic]) -> bool {
    diags.iter().any(|d| d.kind == DiagnosticKind::OpaquePredicate)
}

/// DEOBF-7: `~1` — не ноль (0xFFFFFFFE). Прежнее правило
/// `nz(~v) = !nz(v)` называло его нулём и сворачивало ветку в «ложь».
#[test]
fn not_of_a_nonzero_is_not_proven_zero() {
    let mut h = HighFunc::empty();
    let one = k(&mut h, 1, 4);
    let cond = op(&mut h, OpCode::IntNot, &[one], 4);
    let [e, t, _] = diamond(&mut h, vec![], cond);
    let diags = deobf(&mut h);
    let entry = h.blocks.iter().find(|b| b.id == e).expect("entry");
    // Либо ветка осталась, либо свернута в верную (taken) руку.
    assert!(!folded(&diags) || entry.succs == vec![t], "folded to the wrong arm: {diags:?}");
}

/// DEOBF-7: `Piece(hi, 0) != 0` — старшая половина может быть не нулём.
/// Прежний `peel` снимал `Piece` до младшей половины и доказывал «ноль».
#[test]
fn piece_with_a_zero_low_half_is_not_proven_zero() {
    let mut h = HighFunc::empty();
    let hi = param(&mut h, 0, 4);
    let hi_e = h.intern(ExprKind::Var(hi));
    let lo = k(&mut h, 0, 4);
    let piece = op(&mut h, OpCode::Piece, &[hi_e, lo], 8);
    let zero = k(&mut h, 0, 8);
    let cond = op(&mut h, OpCode::IntNotEqual, &[piece, zero], 1);
    diamond(&mut h, vec![], cond);
    let diags = deobf(&mut h);
    assert!(!folded(&diags), "Piece(hi, 0) proven zero: {diags:?}");
}

/// DEOBF-6: `t = [G]; [G] = a0; if ((t ^ [G]) == 0)` — два чтения одного
/// адреса через запись — разные значения. Прежде `x ^ x == 0` сворачивало
/// ветку.
#[test]
fn loads_across_a_store_are_not_the_same_value() {
    let mut h = HighFunc::empty();
    let a0 = param(&mut h, 0, 4);
    let a0e = h.intern(ExprKind::Var(a0));
    let t = h.intern_var("t".into(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
    let l1 = load_g(&mut h);
    let te = h.intern(ExprKind::Var(t));
    let l2 = load_g(&mut h);
    let x = op(&mut h, OpCode::IntXor, &[te, l2], 4);
    let zero = k(&mut h, 0, 4);
    let cond = op(&mut h, OpCode::IntEqual, &[x, zero], 1);
    let gaddr = k(&mut h, G, 4);
    let pre = vec![
        Stmt::Assign { dst: t, src: l1, addr: 0 },
        Stmt::Store {
            addr: gaddr,
            val: a0e,
            size: 4,
            class: AliasClass::Global { addr: G },
            addr_insn: 4,
        },
    ];
    diamond(&mut h, pre, cond);
    let diags = deobf(&mut h);
    assert!(!folded(&diags), "t ^ [G] after a store proven zero: {diags:?}");
}

/// Контроль к предыдущему: без записи между чтениями `t ^ [G] == 0` —
/// доказуемо истинно.
#[test]
fn loads_in_one_memory_epoch_are_the_same_value() {
    let mut h = HighFunc::empty();
    let t = h.intern_var("t".into(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
    let l1 = load_g(&mut h);
    let te = h.intern(ExprKind::Var(t));
    let l2 = load_g(&mut h);
    let x = op(&mut h, OpCode::IntXor, &[te, l2], 4);
    let zero = k(&mut h, 0, 4);
    let cond = op(&mut h, OpCode::IntEqual, &[x, zero], 1);
    let [e, t_arm, _] = diamond(&mut h, vec![Stmt::Assign { dst: t, src: l1, addr: 0 }], cond);
    let diags = deobf(&mut h);
    assert!(folded(&diags), "{diags:?}");
    let entry = h.blocks.iter().find(|b| b.id == e).expect("entry");
    assert_eq!(entry.succs, vec![t_arm]);
}

/// DEOBF-6: MBA `(x & y) + (x | y) → x + y` не переносит чтение памяти из
/// определения переменной через запись: `A = [G] & a1; [G] = a0;
/// O = [G] | a1; r = A + O` не переписывается.
#[test]
fn mba_does_not_move_a_load_across_a_store() {
    let mut h = HighFunc::empty();
    let a0 = param(&mut h, 0, 4);
    let a1 = param(&mut h, 1, 4);
    let a0e = h.intern(ExprKind::Var(a0));
    let a1e = h.intern(ExprKind::Var(a1));
    let va = h.intern_var("A".into(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
    let vr = h.intern_var("r".into(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
    let l1 = load_g(&mut h);
    let and = op(&mut h, OpCode::IntAnd, &[l1, a1e], 4);
    let l2 = load_g(&mut h);
    let or = op(&mut h, OpCode::IntOr, &[l2, a1e], 4);
    let ae = h.intern(ExprKind::Var(va));
    let sum = op(&mut h, OpCode::IntAdd, &[ae, or], 4);
    let gaddr = k(&mut h, G, 4);
    let e = BlockId::after([]);
    h.entry = Some(e);
    h.blocks.push(HighBlock {
        id: e,
        start: 0,
        end: 0x20,
        succs: vec![],
        preds: vec![],
        stmts: vec![
            Stmt::Assign { dst: va, src: and, addr: 0 },
            Stmt::Store {
                addr: gaddr,
                val: a0e,
                size: 4,
                class: AliasClass::Global { addr: G },
                addr_insn: 4,
            },
            Stmt::Assign { dst: vr, src: sum, addr: 8 },
            Stmt::Return { val: None, addr: 0x10 },
        ],
    });
    let before = h.expr(sum).clone();
    deobf(&mut h);
    assert_eq!(h.expr(sum), &before, "MBA moved [G] across the store");
}

/// DEOBF-2: младший бит произведения 24 сумм — 2^24 мономов ANF. Раньше
/// обход рос экспоненциально; теперь — предел мономов, «не доказано», быстро.
#[test]
fn a_huge_anf_gives_up_quickly() {
    let mut h = HighFunc::empty();
    let mut prod = k(&mut h, 1, 4);
    for i in 0..24 {
        let x = param(&mut h, 2 * i, 4);
        let y = param(&mut h, 2 * i + 1, 4);
        let xe = h.intern(ExprKind::Var(x));
        let ye = h.intern(ExprKind::Var(y));
        let s = op(&mut h, OpCode::IntAdd, &[xe, ye], 4);
        prod = op(&mut h, OpCode::IntMult, &[prod, s], 4);
    }
    let one = k(&mut h, 1, 4);
    let lsb = op(&mut h, OpCode::IntAnd, &[prod, one], 4);
    let zero = k(&mut h, 0, 4);
    let cond = op(&mut h, OpCode::IntEqual, &[lsb, zero], 1);
    diamond(&mut h, vec![], cond);
    let started = std::time::Instant::now();
    let diags = deobf(&mut h);
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
    assert!(!folded(&diags), "{diags:?}");
}
