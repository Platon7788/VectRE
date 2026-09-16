//! Непрозрачные предикаты (спек G §5): алгебра по модулю 2, не SMT.
//!
//! `x*(x+1)` чётно на `int`; `% 2 == 0` (и MSVC `cdq`/`and 1`/`xor`/`sub`)
//! всегда истинно. Доказанный `Branch` сворачивается в живую руку; мёртвая
//! удаляется из CFG. Недоказанная ветка остаётся веткой.

use std::collections::BTreeSet;

use rustc_hash::{FxHashMap, FxHashSet};
use vect_decomp::high::{ExprId, ExprKind, HighBlock, HighFunc, Stmt, VarId, VarOrigin};
use vect_decomp::{Diagnostic, DiagnosticKind, Exhausted, Meter};
use vect_ir::{BlockId, OpCode};

/// Свернуть доказанно-константные условные переходы. [`Meter::tick`] — один
/// проход; [`Meter::spend_ops`] — число блоков.
pub(crate) fn apply(high: &mut HighFunc, meter: &mut Meter) -> Result<Vec<Diagnostic>, Exhausted> {
    meter.tick()?;
    let assigns = unique_assigns(high);
    let mut diags = Vec::new();
    let mut changed = false;
    for i in 0..high.blocks.len() {
        let Some((cond, taken, fall, addr)) = cond_branch(&high.blocks[i]) else {
            continue;
        };
        let Some(nonzero) = pred_nonzero(high, cond, &assigns) else {
            continue;
        };
        let live = if nonzero { Some(taken) } else { fall };
        let Some(dest) = live else {
            continue;
        };
        rewrite_uncond(&mut high.blocks[i], dest, addr);
        changed = true;
        diags.push(Diagnostic {
            kind: DiagnosticKind::OpaquePredicate,
            addr,
            message: "opaque predicate recovered".to_owned(),
        });
    }
    if changed {
        rebuild_preds(high);
    }
    let n = u64::try_from(high.blocks.len()).unwrap_or(u64::MAX);
    meter.spend_ops(n)?;
    Ok(diags)
}

fn cond_branch(
    block: &vect_decomp::high::HighBlock,
) -> Option<(ExprId, BlockId, Option<BlockId>, u64)> {
    match block.stmts.last() {
        Some(Stmt::Branch { cond: Some(c), taken, fall, leave: None, addr }) => {
            Some((*c, *taken, *fall, *addr))
        }
        _ => None,
    }
}

fn rewrite_uncond(block: &mut vect_decomp::high::HighBlock, dest: BlockId, addr: u64) {
    let stmt = Stmt::Branch { cond: None, taken: dest, fall: None, leave: None, addr };
    match block.stmts.iter().rposition(|s| matches!(s, Stmt::Branch { .. } | Stmt::Return { .. })) {
        Some(i) => block.stmts[i] = stmt,
        None => block.stmts.push(stmt),
    }
    block.succs = vec![dest];
}

fn rebuild_preds(high: &mut HighFunc) {
    for b in &mut high.blocks {
        b.preds.clear();
    }
    let edges: Vec<(BlockId, BlockId)> =
        high.blocks.iter().flat_map(|b| b.succs.iter().map(|&s| (b.id, s))).collect();
    let ix: FxHashMap<BlockId, usize> =
        high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    for (from, to) in edges {
        if let Some(&i) = ix.get(&to) {
            high.blocks[i].preds.push(from);
        }
    }
}

fn unique_assigns(high: &HighFunc) -> FxHashMap<VarId, ExprId> {
    let mut map = FxHashMap::default();
    let mut dup = FxHashSet::default();
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Assign { dst, src, .. } = s {
                if high.phi[dst.index()] {
                    continue;
                }
                if map.insert(*dst, *src).is_some() {
                    dup.insert(*dst);
                }
            }
        }
    }
    for d in dup {
        map.remove(&d);
    }
    map
}

fn peek(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> ExprId {
    let mut cur = id;
    let mut seen = FxHashSet::default();
    loop {
        match high.expr(cur) {
            ExprKind::Var(v) if !high.phi[v.index()] => {
                if !seen.insert(*v) {
                    return cur;
                }
                match assigns.get(v) {
                    Some(&src) => cur = src,
                    None => return cur,
                }
            }
            _ => return cur,
        }
    }
}

/// Снять `zext`/`sext`/`subpiece` младших байт и единственный Assign.
fn peel(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> ExprId {
    let mut cur = peek(high, id, assigns);
    let mut seen = FxHashSet::default();
    loop {
        if !seen.insert(cur.index()) {
            return cur;
        }
        match high.expr(cur) {
            ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt, args, .. }
                if args.len() == 1 =>
            {
                cur = peek(high, args[0], assigns);
            }
            ExprKind::Op { code: OpCode::SubPiece, args, .. }
                if args.len() == 2 && is_const(high, args[1], assigns, 0) =>
            {
                cur = peek(high, args[0], assigns);
            }
            ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
                cur = peek(high, args[1], assigns);
            }
            _ => return cur,
        }
    }
}

fn width_mask(size: u16) -> u64 {
    match size {
        0 => 0,
        1..=7 => (1u64 << (8 * size)) - 1,
        _ => u64::MAX,
    }
}

fn is_const(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>, want: u64) -> bool {
    match high.expr(peel(high, id, assigns)) {
        ExprKind::Const { value, size } => {
            let m = width_mask(*size);
            (value & m) == (want & m)
        }
        _ => false,
    }
}

fn as_binop(
    high: &HighFunc,
    id: ExprId,
    code: OpCode,
    assigns: &FxHashMap<VarId, ExprId>,
) -> Option<(ExprId, ExprId)> {
    match high.expr(peel(high, id, assigns)) {
        ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 2 => {
            Some((args[0], args[1]))
        }
        _ => None,
    }
}

fn as_unop(
    high: &HighFunc,
    id: ExprId,
    code: OpCode,
    assigns: &FxHashMap<VarId, ExprId>,
) -> Option<ExprId> {
    match high.expr(peel(high, id, assigns)) {
        ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 1 => Some(args[0]),
        _ => None,
    }
}

fn same_core(high: &HighFunc, a: ExprId, b: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> bool {
    expr_eq(high, peel(high, a, assigns), peel(high, b, assigns), assigns)
}

fn expr_eq(high: &HighFunc, a: ExprId, b: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> bool {
    let a = peel(high, a, assigns);
    let b = peel(high, b, assigns);
    if a == b {
        return true;
    }
    match (high.expr(a), high.expr(b)) {
        (ExprKind::Const { value: va, size: sa }, ExprKind::Const { value: vb, size: sb }) => {
            va == vb && sa == sb
        }
        (ExprKind::Var(x), ExprKind::Var(y)) => x == y,
        (
            ExprKind::Op { code: ca, args: aa, size: sa },
            ExprKind::Op { code: cb, args: ab, size: sb },
        ) => {
            ca == cb
                && sa == sb
                && aa.len() == ab.len()
                && aa.iter().zip(ab.iter()).all(|(&x, &y)| expr_eq(high, x, y, assigns))
        }
        (
            ExprKind::Load { addr: aa, size: sa, class: ca },
            ExprKind::Load { addr: ab, size: sb, class: cb },
        ) => sa == sb && ca == cb && expr_eq(high, *aa, *ab, assigns),
        _ => false,
    }
}

/// Условие CBranch: `Some(true)` — ненуль (взять taken), `Some(false)` — ноль.
fn pred_nonzero(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<bool> {
    let e = peel(high, id, assigns);
    if let Some(v) = as_unop(high, e, OpCode::BoolNot, assigns) {
        return pred_nonzero(high, v, assigns).map(|b| !b);
    }
    if let Some(v) = as_unop(high, e, OpCode::IntNot, assigns) {
        return pred_nonzero(high, v, assigns).map(|b| !b);
    }
    if let Some((a, b)) = as_binop(high, e, OpCode::IntEqual, assigns) {
        return eq_zeroish(high, a, b, assigns);
    }
    if let Some((a, b)) = as_binop(high, e, OpCode::IntNotEqual, assigns) {
        return eq_zeroish(high, a, b, assigns).map(|b| !b);
    }
    match high.expr(e) {
        ExprKind::Const { value, .. } => Some(*value != 0),
        _ if identically_zero(high, e, assigns) => Some(false),
        _ => None,
    }
}

fn eq_zeroish(
    high: &HighFunc,
    a: ExprId,
    b: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
) -> Option<bool> {
    if identically_zero(high, a, assigns) && identically_zero(high, b, assigns) {
        return Some(true);
    }
    if is_const(high, b, assigns, 0) {
        return is_zero_value(high, a, assigns);
    }
    if is_const(high, a, assigns, 0) {
        return is_zero_value(high, b, assigns);
    }
    if same_core(high, a, b, assigns) {
        return Some(true);
    }
    None
}

fn is_zero_value(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<bool> {
    if identically_zero(high, id, assigns) {
        return Some(true);
    }
    if let Some((x, y)) = as_binop(high, id, OpCode::IntAnd, assigns)
        && same_core(high, x, y, assigns)
    {
        return is_zero_value(high, x, assigns);
    }
    if let Some(n) = rem2_of(high, id, assigns) {
        return lsb_const(high, n, assigns).map(|odd| !odd);
    }
    None
}

fn identically_zero(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> bool {
    if is_const(high, id, assigns, 0) {
        return true;
    }
    if let Some(n) = rem2_of(high, id, assigns)
        && lsb_const(high, n, assigns) == Some(false)
    {
        return true;
    }
    if let Some(n) = and1_of(high, id, assigns)
        && lsb_const(high, n, assigns) == Some(false)
    {
        return true;
    }
    if let Some((a, b)) = as_binop(high, id, OpCode::IntAnd, assigns) {
        return identically_zero(high, a, assigns) || identically_zero(high, b, assigns);
    }
    if let Some((a, b)) = as_binop(high, id, OpCode::IntMult, assigns) {
        return identically_zero(high, a, assigns) || identically_zero(high, b, assigns);
    }
    if let Some((a, b)) = as_binop(high, id, OpCode::IntXor, assigns)
        .or_else(|| as_binop(high, id, OpCode::IntSub, assigns))
    {
        return same_core(high, a, b, assigns);
    }
    false
}

/// `n % 2` как `IntSRem`/`IntRem`, MSVC `cdq`: `((n&1)^s)-s`, или x86
/// `and 0x80000001` + `jns` + `((t-1)|-2)+1`.
fn rem2_of(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<ExprId> {
    let peeled = peel(high, id, assigns);
    if let ExprKind::Var(v) = high.expr(peeled)
        && high.phi.get(v.index()) == Some(&true)
        && let Some(n) = msvc32_srem2(high, *v, assigns)
    {
        return Some(n);
    }
    if let Some((n, d)) = as_binop(high, id, OpCode::IntSRem, assigns)
        .or_else(|| as_binop(high, id, OpCode::IntRem, assigns))
        && is_const(high, d, assigns, 2)
    {
        return Some(n);
    }
    let (xor_e, sign) = as_binop(high, id, OpCode::IntSub, assigns)?;
    let (a, b) = as_binop(high, xor_e, OpCode::IntXor, assigns)?;
    let n = if let Some(n) = and1_of(high, a, assigns)
        && same_core(high, b, sign, assigns)
    {
        n
    } else if let Some(n) = and1_of(high, b, assigns)
        && same_core(high, a, sign, assigns)
    {
        n
    } else {
        return None;
    };
    is_cdq_sign(high, sign, n, assigns).then_some(n)
}

const SIGN_AND_LSB: u64 = 0x8000_0001;
const MINUS_TWO_U32: u64 = 0xFFFF_FFFE;

/// MSVC x86 `/Od`: `t = n & 0x80000001; jns join; t = ((t-1)|-2)+1; join: φ`.
fn msvc32_srem2(high: &HighFunc, v: VarId, assigns: &FxHashMap<VarId, ExprId>) -> Option<ExprId> {
    let origin = high.vars[v.index()].origin;
    let join =
        high.blocks.iter().find(|b| block_uses_var(high, b, v) && !block_assigns_var(b, v))?;
    let preds: Vec<_> = if join.preds.len() >= 2 {
        join.preds.clone()
    } else {
        high.blocks.iter().filter(|b| b.succs.contains(&join.id)).map(|b| b.id).collect()
    };
    if preds.len() != 2 {
        return None;
    }
    let mut fork: Option<&HighBlock> = None;
    let mut adjust: Option<&HighBlock> = None;
    for &pid in &preds {
        let pb = high.blocks.iter().find(|b| b.id == pid)?;
        match pb.stmts.last() {
            Some(Stmt::Branch { cond: Some(_), .. }) if fork.is_none() => fork = Some(pb),
            _ if adjust.is_none() => adjust = Some(pb),
            _ => return None,
        }
    }
    let fork = fork?;
    let adjust = adjust?;
    let Some(Stmt::Branch { cond: Some(c), .. }) = fork.stmts.last() else {
        return None;
    };
    let t = sless_arg(high, *c, assigns)?;
    let n = and_sign_lsb(high, t, assigns)?;
    let adj = last_def(high, adjust, origin)?;
    is_srem2_adjust(high, adj, t, assigns).then_some(n)
}

fn sless_arg(high: &HighFunc, cond: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<ExprId> {
    let inner = as_unop(high, cond, OpCode::BoolNot, assigns).unwrap_or(cond);
    let (a, b) = as_binop(high, inner, OpCode::IntSLess, assigns)?;
    if is_const(high, b, assigns, 0) {
        Some(a)
    } else if is_const(high, a, assigns, 0) {
        Some(b)
    } else {
        None
    }
}

fn and_sign_lsb(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<ExprId> {
    let (a, b) = as_binop(high, id, OpCode::IntAnd, assigns)?;
    if is_const(high, b, assigns, SIGN_AND_LSB) {
        Some(a)
    } else if is_const(high, a, assigns, SIGN_AND_LSB) {
        Some(b)
    } else {
        None
    }
}

fn is_srem2_adjust(
    high: &HighFunc,
    e: ExprId,
    t: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
) -> bool {
    let Some((x, y)) = as_binop(high, e, OpCode::IntAdd, assigns) else {
        return false;
    };
    let or_e = if is_const(high, y, assigns, 1) {
        x
    } else if is_const(high, x, assigns, 1) {
        y
    } else {
        return false;
    };
    let Some((a, b)) = as_binop(high, or_e, OpCode::IntOr, assigns) else {
        return false;
    };
    let sub_e = if is_const(high, b, assigns, MINUS_TWO_U32) {
        a
    } else if is_const(high, a, assigns, MINUS_TWO_U32) {
        b
    } else {
        return false;
    };
    let Some((s, one)) = as_binop(high, sub_e, OpCode::IntSub, assigns) else {
        return false;
    };
    is_const(high, one, assigns, 1) && same_core(high, s, t, assigns)
}

fn last_def(high: &HighFunc, block: &HighBlock, origin: VarOrigin) -> Option<ExprId> {
    for s in block.stmts.iter().rev() {
        if let Stmt::Assign { dst, src, .. } = s
            && high.vars[dst.index()].origin == origin
        {
            return Some(*src);
        }
    }
    None
}

fn block_assigns_var(block: &HighBlock, v: VarId) -> bool {
    block.stmts.iter().any(|s| matches!(s, Stmt::Assign { dst, .. } if *dst == v))
}

fn block_uses_var(high: &HighFunc, block: &HighBlock, v: VarId) -> bool {
    block.stmts.iter().any(|s| stmt_uses_var(high, s, v))
}

fn stmt_uses_var(high: &HighFunc, s: &Stmt, v: VarId) -> bool {
    match s {
        Stmt::Assign { src, .. } => expr_uses_var(high, *src, v),
        Stmt::Store { addr, val, .. } => {
            expr_uses_var(high, *addr, v) || expr_uses_var(high, *val, v)
        }
        Stmt::Call { args, .. } => args.iter().any(|&a| expr_uses_var(high, a, v)),
        Stmt::Branch { cond: Some(c), .. } => expr_uses_var(high, *c, v),
        Stmt::Return { val: Some(e), .. } => expr_uses_var(high, *e, v),
        _ => false,
    }
}

fn expr_uses_var(high: &HighFunc, id: ExprId, v: VarId) -> bool {
    match high.expr(id) {
        ExprKind::Var(x) => *x == v,
        ExprKind::Op { args, .. } => args.iter().any(|&a| expr_uses_var(high, a, v)),
        ExprKind::Load { addr, .. } => expr_uses_var(high, *addr, v),
        ExprKind::Const { .. } => false,
    }
}

fn and1_of(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<ExprId> {
    let (a, b) = as_binop(high, id, OpCode::IntAnd, assigns)?;
    if is_const(high, b, assigns, 1) {
        Some(a)
    } else if is_const(high, a, assigns, 1) {
        Some(b)
    } else {
        None
    }
}

fn is_cdq_sign(
    high: &HighFunc,
    sign: ExprId,
    n: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
) -> bool {
    let s = peel_keep_hi(high, sign, assigns);
    match high.expr(s) {
        ExprKind::Op { code: OpCode::SubPiece, args, .. }
            if args.len() == 2 && is_const(high, args[1], assigns, 4) =>
        {
            match high.expr(peel_keep_hi(high, args[0], assigns)) {
                ExprKind::Op { code: OpCode::IntSExt, args: inner, .. } if inner.len() == 1 => {
                    same_core(high, inner[0], n, assigns)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn peel_keep_hi(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> ExprId {
    let mut cur = peek(high, id, assigns);
    let mut seen = FxHashSet::default();
    loop {
        if !seen.insert(cur.index()) {
            return cur;
        }
        match high.expr(cur) {
            ExprKind::Op { code: OpCode::IntZExt, args, .. } if args.len() == 1 => {
                cur = peek(high, args[0], assigns);
            }
            ExprKind::Op { code: OpCode::SubPiece, args, .. }
                if args.len() == 2 && is_const(high, args[1], assigns, 0) =>
            {
                cur = peek(high, args[0], assigns);
            }
            _ => return cur,
        }
    }
}

fn lsb_const(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<bool> {
    let mut memo = FxHashMap::default();
    anf_const(&lsb_anf(high, id, assigns, &mut memo))
}

/// XOR мономов над LSB атомов. Пустое множество — 0; `{∅}` — 1.
type Anf = BTreeSet<BTreeSet<Atom>>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Atom {
    Var(u32),
    Load { base: u32, offset: i64, size: u16 },
    Expr(u32),
}

fn anf_const(anf: &Anf) -> Option<bool> {
    if anf.is_empty() {
        Some(false)
    } else if anf.len() == 1 && anf.iter().next().is_some_and(|m| m.is_empty()) {
        Some(true)
    } else {
        None
    }
}

fn bit(v: bool) -> Anf {
    if v {
        let mut s = Anf::new();
        s.insert(BTreeSet::new());
        s
    } else {
        Anf::new()
    }
}

fn atom(a: Atom) -> Anf {
    let mut m = BTreeSet::new();
    m.insert(a);
    let mut s = Anf::new();
    s.insert(m);
    s
}

fn anf_xor(a: &Anf, b: &Anf) -> Anf {
    let mut out = a.clone();
    for m in b {
        if !out.remove(m) {
            out.insert(m.clone());
        }
    }
    out
}

fn anf_and(a: &Anf, b: &Anf) -> Anf {
    let mut out = Anf::new();
    for m1 in a {
        for m2 in b {
            let mut m = m1.clone();
            m.extend(m2.iter().copied());
            if !out.remove(&m) {
                out.insert(m);
            }
        }
    }
    out
}

fn lsb_anf(
    high: &HighFunc,
    id: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
    memo: &mut FxHashMap<u32, Anf>,
) -> Anf {
    let e = peel(high, id, assigns);
    let key = e.index() as u32;
    if let Some(hit) = memo.get(&key) {
        return hit.clone();
    }
    let anf = match high.expr(e) {
        ExprKind::Const { value, .. } => bit(*value & 1 != 0),
        ExprKind::Var(v) => atom(Atom::Var(v.index() as u32)),
        ExprKind::Load { addr, size, .. } => atom(load_atom(high, *addr, *size, assigns)),
        ExprKind::Op { code, args, .. } => match (*code, args.as_slice()) {
            (OpCode::IntAdd | OpCode::IntXor | OpCode::IntSub, [a, b]) => {
                anf_xor(&lsb_anf(high, *a, assigns, memo), &lsb_anf(high, *b, assigns, memo))
            }
            (OpCode::IntMult | OpCode::IntAnd, [a, b]) => {
                anf_and(&lsb_anf(high, *a, assigns, memo), &lsb_anf(high, *b, assigns, memo))
            }
            (OpCode::IntOr, [a, b]) => {
                let x = lsb_anf(high, *a, assigns, memo);
                let y = lsb_anf(high, *b, assigns, memo);
                anf_xor(&anf_xor(&x, &y), &anf_and(&x, &y))
            }
            (OpCode::IntNot | OpCode::BoolNot, [a]) => {
                anf_xor(&lsb_anf(high, *a, assigns, memo), &bit(true))
            }
            (OpCode::IntNegate | OpCode::IntZExt | OpCode::IntSExt, [a]) => {
                lsb_anf(high, *a, assigns, memo)
            }
            (OpCode::IntLeft, [a, s]) => match high.expr(peel(high, *s, assigns)) {
                ExprKind::Const { value, .. } if *value >= 1 => bit(false),
                _ => lsb_anf(high, *a, assigns, memo),
            },
            (OpCode::SubPiece, [a, off]) if is_const(high, *off, assigns, 0) => {
                lsb_anf(high, *a, assigns, memo)
            }
            (OpCode::Piece, [_, lo]) => lsb_anf(high, *lo, assigns, memo),
            _ => atom(Atom::Expr(key)),
        },
    };
    memo.insert(key, anf.clone());
    anf
}

fn load_atom(high: &HighFunc, addr: ExprId, size: u16, assigns: &FxHashMap<VarId, ExprId>) -> Atom {
    match addr_key(high, addr, assigns) {
        Some((base, offset)) => Atom::Load { base, offset, size },
        None => Atom::Expr(peel(high, addr, assigns).index() as u32),
    }
}

fn addr_key(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<(u32, i64)> {
    let e = peel(high, id, assigns);
    match high.expr(e) {
        ExprKind::Const { value, .. } => Some((u32::MAX, *value as i64)),
        ExprKind::Var(v) => Some((v.index() as u32, 0)),
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            let (b1, o1) = addr_key(high, args[0], assigns)?;
            let (b2, o2) = addr_key(high, args[1], assigns)?;
            match (b1, b2) {
                (u32::MAX, b) | (b, u32::MAX) => Some((b, o1.wrapping_add(o2))),
                _ => None,
            }
        }
        ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 => {
            let (b1, o1) = addr_key(high, args[0], assigns)?;
            let (b2, o2) = addr_key(high, args[1], assigns)?;
            if b2 == u32::MAX { Some((b1, o1.wrapping_sub(o2))) } else { None }
        }
        _ => None,
    }
}
