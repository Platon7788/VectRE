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

// --- RV-H H1 (3): абстрактный домен младшего бита и равенство по месту ---

fn var(h: &mut HighFunc, name: &str, size: u16) -> VarId {
    h.intern_var(name.into(), TypeHint::Unknown { size }, VarOrigin::Scratch)
}

fn lsb_is_zero(h: &mut HighFunc, e: ExprId) -> ExprId {
    let one = k(h, 1, 4);
    let lsb = op(h, OpCode::IntAnd, &[e, one], 4);
    let zero = k(h, 0, 4);
    op(h, OpCode::IntEqual, &[lsb, zero], 1)
}

fn is_zero(h: &mut HighFunc, e: ExprId) -> ExprId {
    let zero = k(h, 0, 4);
    op(h, OpCode::IntEqual, &[e, zero], 1)
}

/// RV-H (3): `((x << y) ^ x) & 1 == 0` — при `y == 0` это `0`, при `y ≠ 0` —
/// `x & 1`. Сдвиг на неизвестное считался «без сдвига», и живая ветка
/// `else` удалялась.
#[test]
fn shift_by_an_unknown_count_is_not_no_shift() {
    let mut h = HighFunc::empty();
    let x = param(&mut h, 0, 4);
    let y = param(&mut h, 1, 4);
    let (xe, ye) = (h.intern(ExprKind::Var(x)), h.intern(ExprKind::Var(y)));
    let sh = op(&mut h, OpCode::IntLeft, &[xe, ye], 4);
    let x2 = op(&mut h, OpCode::IntXor, &[sh, xe], 4);
    let cond = lsb_is_zero(&mut h, x2);
    diamond(&mut h, vec![], cond);
    let diags = deobf(&mut h);
    assert!(!folded(&diags), "((x << y) ^ x) & 1 proven zero: {diags:?}");
}

/// Контроль: счётчик `y | 1` — не ноль, и младший бит `x << (y | 1)` — 0.
#[test]
fn shift_by_a_provably_nonzero_count_clears_bit0() {
    let mut h = HighFunc::empty();
    let x = param(&mut h, 0, 4);
    let y = param(&mut h, 1, 4);
    let (xe, ye) = (h.intern(ExprKind::Var(x)), h.intern(ExprKind::Var(y)));
    let one = k(&mut h, 1, 4);
    let cnt = op(&mut h, OpCode::IntOr, &[ye, one], 4);
    let sh = op(&mut h, OpCode::IntLeft, &[xe, cnt], 4);
    let cond = lsb_is_zero(&mut h, sh);
    let [e, t, _] = diamond(&mut h, vec![], cond);
    let diags = deobf(&mut h);
    assert!(folded(&diags), "{diags:?}");
    assert_eq!(h.blocks.iter().find(|b| b.id == e).expect("entry").succs, vec![t]);
}

/// RV-H (3): `!v` — это `v == 0`, не `v ^ 1`. `(!(x & 2) ^ 1) & 1` при
/// `x & 2 == 2` — единица (`!2 == 0`); прежнее правило считало младший бит
/// `!v` инверсией младшего бита `v` и «доказывало» ноль.
#[test]
fn bool_not_of_a_non_boolean_is_not_bit_flip() {
    let mut h = HighFunc::empty();
    let x = param(&mut h, 0, 4);
    let xe = h.intern(ExprKind::Var(x));
    let two = k(&mut h, 2, 4);
    let and = op(&mut h, OpCode::IntAnd, &[xe, two], 4);
    let not = op(&mut h, OpCode::BoolNot, &[and], 4);
    let one = k(&mut h, 1, 4);
    let flip = op(&mut h, OpCode::IntXor, &[not, one], 4);
    let cond = lsb_is_zero(&mut h, flip);
    diamond(&mut h, vec![], cond);
    let diags = deobf(&mut h);
    assert!(!folded(&diags), "lsb(!(x & 2) ^ 1) proven zero: {diags:?}");
}

/// Контроль: у сравнения (`0` или `1`) инверсия `!` — это инверсия бита.
#[test]
fn bool_not_of_a_comparison_flips_bit0() {
    let mut h = HighFunc::empty();
    let x = param(&mut h, 0, 4);
    let xe = h.intern(ExprKind::Var(x));
    let zero = k(&mut h, 0, 4);
    let eq = op(&mut h, OpCode::IntEqual, &[xe, zero], 1);
    let not = op(&mut h, OpCode::BoolNot, &[eq], 1);
    // `!e ^ e` — всегда 1, `^ 1` — всегда 0.
    let both = op(&mut h, OpCode::IntXor, &[not, eq], 1);
    let one = k(&mut h, 1, 1);
    let flip = op(&mut h, OpCode::IntXor, &[both, one], 1);
    let lsb = op(&mut h, OpCode::IntAnd, &[flip, one], 1);
    let z1 = k(&mut h, 0, 1);
    let cond = op(&mut h, OpCode::IntEqual, &[lsb, z1], 1);
    let [e, t, _] = diamond(&mut h, vec![], cond);
    let diags = deobf(&mut h);
    assert!(folded(&diags), "{diags:?}");
    assert_eq!(h.blocks.iter().find(|b| b.id == e).expect("entry").succs, vec![t]);
}

/// RV-H (3): переменная с двумя `Assign` читается в двух местах —
/// `s = a1; t = s; s = a0; if (((t ^ s) & 1) == 0)` (и `(t ^ s) == 0`) не
/// ноль: `t` — прежнее `s`.
#[test]
fn a_reassigned_variable_read_in_two_places_is_two_values() {
    for through_lsb in [true, false] {
        let mut h = HighFunc::empty();
        let a0 = param(&mut h, 0, 4);
        let a1 = param(&mut h, 1, 4);
        let (a0e, a1e) = (h.intern(ExprKind::Var(a0)), h.intern(ExprKind::Var(a1)));
        let s = var(&mut h, "s", 4);
        let t = var(&mut h, "t", 4);
        let (se, te) = (h.intern(ExprKind::Var(s)), h.intern(ExprKind::Var(t)));
        let x = op(&mut h, OpCode::IntXor, &[te, se], 4);
        let cond = if through_lsb { lsb_is_zero(&mut h, x) } else { is_zero(&mut h, x) };
        let pre = vec![
            Stmt::Assign { dst: s, src: a1e, addr: 0 },
            Stmt::Assign { dst: t, src: se, addr: 1 },
            Stmt::Assign { dst: s, src: a0e, addr: 2 },
        ];
        diamond(&mut h, pre, cond);
        let diags = deobf(&mut h);
        assert!(!folded(&diags), "lsb={through_lsb}: t ^ s proven zero: {diags:?}");
    }
}

/// RV-H (3): результат двух вызовов в одной переменной — два значения;
/// раньше `Defs` вызов определением не считал.
#[test]
fn a_variable_written_by_two_calls_is_two_values() {
    let mut h = HighFunc::empty();
    let r = var(&mut h, "r", 4);
    let t = var(&mut h, "t", 4);
    let (re, te) = (h.intern(ExprKind::Var(r)), h.intern(ExprKind::Var(t)));
    let x = op(&mut h, OpCode::IntXor, &[te, re], 4);
    let cond = lsb_is_zero(&mut h, x);
    let call = |target, ret, addr| Stmt::Call {
        target: vect_decomp::high::CallTarget::Direct(target),
        args: vec![],
        ret: Some(ret),
        addr,
    };
    let pre =
        vec![call(0x5000, r, 0), Stmt::Assign { dst: t, src: re, addr: 1 }, call(0x6000, r, 2)];
    diamond(&mut h, pre, cond);
    let diags = deobf(&mut h);
    assert!(!folded(&diags), "t ^ r across a second call proven zero: {diags:?}");
}

/// RV-H (3): один и тот же узел с чтением памяти в двух местах — два
/// значения: `t = [G] >> 3; [G] = a0; if ((t ^ ([G] >> 3)) ...)`, где
/// `[G] >> 3` — общий узел. Атом `Expr` и равенство «тот же узел» места не
/// помнили.
#[test]
fn a_shared_node_with_a_load_differs_across_a_store() {
    for through_lsb in [true, false] {
        let mut h = HighFunc::empty();
        let a0 = param(&mut h, 0, 4);
        let a0e = h.intern(ExprKind::Var(a0));
        let t = var(&mut h, "t", 4);
        let te = h.intern(ExprKind::Var(t));
        let g = load_g(&mut h);
        let three = k(&mut h, 3, 4);
        let sh = op(&mut h, OpCode::IntRight, &[g, three], 4);
        let x = op(&mut h, OpCode::IntXor, &[te, sh], 4);
        let cond = if through_lsb { lsb_is_zero(&mut h, x) } else { is_zero(&mut h, x) };
        let gaddr = k(&mut h, G, 4);
        let pre = vec![
            Stmt::Assign { dst: t, src: sh, addr: 0 },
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
        assert!(!folded(&diags), "lsb={through_lsb}: shared [G] >> 3 across a store: {diags:?}");
    }
}

/// RV-H (3): `[Piece(a0, p)]` и `[Piece(a1, p)]` — разные адреса. Ключ
/// адреса снимал `Piece` до младшей половины, и два чтения становились
/// одним атомом.
#[test]
fn loads_through_different_high_halves_are_different_atoms() {
    let mut h = HighFunc::empty();
    let a0 = param(&mut h, 0, 4);
    let a1 = param(&mut h, 1, 4);
    let p = param(&mut h, 2, 4);
    let (a0e, a1e, pe) =
        (h.intern(ExprKind::Var(a0)), h.intern(ExprKind::Var(a1)), h.intern(ExprKind::Var(p)));
    let ad0 = op(&mut h, OpCode::Piece, &[a0e, pe], 8);
    let ad1 = op(&mut h, OpCode::Piece, &[a1e, pe], 8);
    let l0 = h.intern(ExprKind::Load { addr: ad0, size: 4, class: AliasClass::Unknown });
    let l1 = h.intern(ExprKind::Load { addr: ad1, size: 4, class: AliasClass::Unknown });
    let x = op(&mut h, OpCode::IntXor, &[l0, l1], 4);
    let cond = lsb_is_zero(&mut h, x);
    diamond(&mut h, vec![], cond);
    let diags = deobf(&mut h);
    assert!(!folded(&diags), "[Piece(a0,p)] ^ [Piece(a1,p)] proven even: {diags:?}");
}

/// MBA переписывает узел только операндами его же ширины: `A:8 = a0 & a1`
/// (4 байта), `O:8 = a0 | a1`, `A + O` в 8 байтах — не `IntAdd:8(a0:4, a1:4)`.
#[test]
fn mba_keeps_operand_widths() {
    let mut h = HighFunc::empty();
    let a0 = param(&mut h, 0, 4);
    let a1 = param(&mut h, 1, 4);
    let (a0e, a1e) = (h.intern(ExprKind::Var(a0)), h.intern(ExprKind::Var(a1)));
    let va = var(&mut h, "A", 8);
    let vo = var(&mut h, "O", 8);
    let vr = var(&mut h, "r", 8);
    let and = op(&mut h, OpCode::IntAnd, &[a0e, a1e], 4);
    let or = op(&mut h, OpCode::IntOr, &[a0e, a1e], 4);
    let (ae, oe) = (h.intern(ExprKind::Var(va)), h.intern(ExprKind::Var(vo)));
    let sum = op(&mut h, OpCode::IntAdd, &[ae, oe], 8);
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
            Stmt::Assign { dst: vo, src: or, addr: 4 },
            Stmt::Assign { dst: vr, src: sum, addr: 8 },
            Stmt::Return { val: None, addr: 0x10 },
        ],
    });
    let before = h.expr(sum).clone();
    deobf(&mut h);
    assert_eq!(h.expr(sum), &before, "MBA mixed operand widths");
}

/// Точный ключ адреса видит тождества сужения: `SubPiece(Piece(a1, p), 0)`
/// шириной `p` — это `p`, и `[lo(Piece(a1, p)) + 8]` с `[p + 8]` — одно
/// чтение (x86 `/Od`: `ebp` — младшая половина `Piece`).
#[test]
fn loads_through_the_low_half_of_a_piece_are_one_atom() {
    let mut h = HighFunc::empty();
    let a1 = param(&mut h, 1, 4);
    let p = param(&mut h, 2, 4);
    let (a1e, pe) = (h.intern(ExprKind::Var(a1)), h.intern(ExprKind::Var(p)));
    let wide = op(&mut h, OpCode::Piece, &[a1e, pe], 8);
    let z = k(&mut h, 0, 1);
    let lo = op(&mut h, OpCode::SubPiece, &[wide, z], 4);
    let eight = k(&mut h, 8, 4);
    let ad0 = op(&mut h, OpCode::IntAdd, &[lo, eight], 4);
    let ad1 = op(&mut h, OpCode::IntAdd, &[pe, eight], 4);
    let l0 = h.intern(ExprKind::Load { addr: ad0, size: 4, class: AliasClass::Unknown });
    let l1 = h.intern(ExprKind::Load { addr: ad1, size: 4, class: AliasClass::Unknown });
    let x = op(&mut h, OpCode::IntXor, &[l0, l1], 4);
    let cond = lsb_is_zero(&mut h, x);
    let [e, t, _] = diamond(&mut h, vec![], cond);
    let diags = deobf(&mut h);
    assert!(folded(&diags), "{diags:?}");
    assert_eq!(h.blocks.iter().find(|b| b.id == e).expect("entry").succs, vec![t]);
}
