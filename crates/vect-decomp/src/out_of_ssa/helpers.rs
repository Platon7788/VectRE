//! Statement and expression helpers shared by the passes.
use super::*;

// ── Вспомогательное ─────────────────────────────────────────────────────────

/// Порядок определений для ключа общей `M`.
pub(super) fn def_key(d: &Def) -> (u8, u32, u32, u32) {
    match *d {
        Def::Entry(v) => (0, 0, 0, v.0),
        Def::Undef => (1, 0, 0, 0),
        Def::Stmt { block, stmt, var } => (2, block, stmt, var.0),
        Def::Phi { block, var } => (3, block, 0, var.0),
        Def::Clobber { block, stmt } => (4, block, stmt, 0),
    }
}

pub(super) fn hint_size(h: TypeHint) -> u16 {
    match h {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

pub(super) fn var_size(v: &Var) -> u16 {
    match v.hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

/// Начало хвоста переходов блока (`Branch`/`Return`/`JumpInd`); без
/// перехода — длина.
/// Копии рёбер встают перед ним: условие перехода печать выводит в дереве,
/// после операторов листа.
pub(super) fn terminator_start(stmts: &[Stmt]) -> usize {
    let mut k = stmts.len();
    while k > 0 && stmts[k - 1].is_terminator() {
        k -= 1;
    }
    k
}

pub(super) fn is_self_assign(high: &HighFunc, s: &Stmt) -> bool {
    matches!(s, Stmt::Assign { dst, src, .. } if matches!(high.expr(*src), ExprKind::Var(v) if v == dst))
}

pub(super) fn stmt_def(high: &HighFunc, s: &Stmt) -> Option<VarId> {
    match s {
        Stmt::Assign { dst, .. } if !is_self_assign(high, s) => Some(*dst),
        Stmt::Call { ret, .. } => *ret,
        _ => None,
    }
}

pub(super) fn stmt_addr(s: &Stmt) -> Option<u64> {
    match s {
        Stmt::Assign { addr, .. }
        | Stmt::Call { addr, .. }
        | Stmt::Branch { addr, .. }
        | Stmt::Return { addr, .. }
        | Stmt::JumpInd { addr, .. } => Some(*addr),
        Stmt::Store { addr_insn, .. } => Some(*addr_insn),
    }
}

/// x86: переменные-произведения `v = x * y`, у которых где-то читается
/// старшая половина `subpiece(v, k ≥ 4)`, → переменные операндов. Печать
/// выводит такую половину как `__vect_umulh(x, y)` по присваиванию `v`
/// (у C нет 64-битного произведения без `__allmul`), т. е. читает `x`, `y` в
/// точке чтения половины, а не в точке умножения.
pub(super) fn mulh_products(high: &HighFunc) -> FxHashMap<VarId, Vec<VarId>> {
    let mut mult: FxHashMap<VarId, ExprId> = FxHashMap::default();
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Assign { dst, src, .. } = s
                && matches!(high.expr(*src), ExprKind::Op { code: OpCode::IntMult, .. })
            {
                mult.insert(*dst, *src);
            }
        }
    }
    let mut out = FxHashMap::default();
    if mult.is_empty() {
        return out;
    }
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    let mut stack: Vec<ExprId> = Vec::new();
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { src, .. } => stack.push(*src),
                Stmt::Store { addr, val, .. } => stack.extend([*addr, *val]),
                Stmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(e) = target {
                        stack.push(*e);
                    }
                    stack.extend(args.iter().copied());
                }
                Stmt::Branch { cond: Some(c), .. } => stack.push(*c),
                Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. } => {
                    stack.push(*v)
                }
                Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => {}
            }
        }
    }
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Op { code: OpCode::SubPiece, args, .. } => {
                let high_half = args.get(1).is_some_and(
                    |&k| matches!(high.expr(k), ExprKind::Const { value, .. } if *value >= 4),
                );
                if high_half
                    && let Some(&a) = args.first()
                    && let ExprKind::Var(v) = high.expr(a)
                    && let Some(&m) = mult.get(v)
                {
                    out.entry(*v).or_insert_with(|| expr_vars(high, m));
                }
                stack.extend(args.iter().copied());
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
        }
    }
    out
}

pub(super) fn stmt_uses(high: &HighFunc, s: &Stmt) -> Vec<VarId> {
    let mut roots: Vec<ExprId> = Vec::new();
    match s {
        Stmt::Assign { src, .. } => {
            if is_self_assign(high, s) {
                return Vec::new();
            }
            roots.push(*src);
        }
        Stmt::Store { addr, val, .. } => roots.extend([*addr, *val]),
        Stmt::Call { target, args, .. } => {
            if let CallTarget::Indirect(e) = target {
                roots.push(*e);
            }
            roots.extend(args.iter().copied());
        }
        Stmt::Branch { cond: Some(c), .. } => roots.push(*c),
        Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. } => roots.push(*v),
        Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => {}
    }
    let mut out = Vec::new();
    for r in roots {
        for v in expr_vars(high, r) {
            if !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

pub(super) fn expr_vars(high: &HighFunc, id: ExprId) -> Vec<VarId> {
    let mut out = Vec::new();
    let mut stack = vec![id];
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { .. } => {}
            ExprKind::Var(v) => {
                if !out.contains(v) {
                    out.push(*v);
                }
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
        }
    }
    out
}

/// Переменные, которые печать C выводит в тексте выражения (см.
/// [`Cx::printed_uses_all`]).
pub(super) fn printed_vars(
    high: &HighFunc,
    id: ExprId,
    bits32: bool,
    mulh: &FxHashMap<VarId, Vec<VarId>>,
) -> Vec<VarId> {
    let mut out = Vec::new();
    let mut stack = vec![id];
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { .. } => {}
            ExprKind::Var(v) => {
                if !out.contains(v) {
                    out.push(*v);
                }
            }
            ExprKind::Load { addr, class, .. } => {
                if !matches!(class, crate::high::AliasClass::Frame { .. }) {
                    stack.push(*addr);
                }
            }
            ExprKind::Op { code: OpCode::Piece, args, .. } => {
                if let Some(&lo) = args.get(1).or(args.first()) {
                    stack.push(lo);
                }
            }
            ExprKind::Op { code: OpCode::SubPiece, args, .. } if bits32 => {
                let high_half = args.get(1).is_some_and(
                    |&k| matches!(high.expr(k), ExprKind::Const { value, .. } if *value >= 4),
                );
                match args.first() {
                    Some(&a) if !high_half => stack.push(a),
                    Some(&a) => match high.expr(a) {
                        ExprKind::Op { code: OpCode::IntMult, args: m, .. } => {
                            stack.extend(m.iter().copied());
                        }
                        ExprKind::Op { code: OpCode::IntSExt, args: m, .. } => {
                            stack.extend(m.first().copied());
                        }
                        // `__vect_umulh` по операндам присваивания
                        // произведения; иначе печать выводит `0`.
                        ExprKind::Var(v) => {
                            for &x in mulh.get(v).into_iter().flatten() {
                                if !out.contains(&x) {
                                    out.push(x);
                                }
                            }
                        }
                        _ => {}
                    },
                    None => {}
                }
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
        }
    }
    out
}

/// Значение выведено из SP/FP копиями, расширениями и `±` — печать такое
/// присваивание не выводит.
pub(super) fn expr_sp_fp(cx: &Cx<'_>, id: ExprId) -> bool {
    let mut stack = vec![id];
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match cx.high.expr(e) {
            ExprKind::Var(v) => {
                if cx.vars.get(v.index()).is_some_and(|x| cx.is_sp_fp(x)) {
                    return true;
                }
            }
            // Адрес — только младшая часть: `piece(старое, адрес)`; старшая
            // половина регистра поверх адреса (`subpiece(sp, 4)`) — не адрес.
            ExprKind::Op { code: OpCode::Piece, args, .. } => stack.extend(args.get(1).copied()),
            ExprKind::Op { code: OpCode::SubPiece, args, .. } => {
                if args
                    .get(1)
                    .is_some_and(|&k| matches!(cx.high.expr(k), ExprKind::Const { value: 0, .. }))
                {
                    stack.extend(args.first().copied());
                }
            }
            ExprKind::Op {
                code:
                    OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::IntAdd | OpCode::IntSub,
                args,
                ..
            } => stack.extend(args.iter().copied()),
            _ => {}
        }
    }
    false
}

/// Выражение без чтений памяти и интринсиков: его можно не вычислять.
pub(super) fn expr_pure(high: &HighFunc, id: ExprId) -> bool {
    let mut stack = vec![id];
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
            ExprKind::Load { .. } => return false,
            ExprKind::Op { code: OpCode::Intrinsic(_), .. } => return false,
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
        }
    }
    true
}

/// Выражения дерева регионов: условия, значения `switch`, возвраты, цели
/// косвенных переходов.
pub(super) fn region_exprs(st: &Structured) -> Vec<ExprId> {
    let mut out = Vec::new();
    for r in &st.regions {
        match r {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                out.push(*cond);
            }
            Region::For { init, cond, step, .. } => {
                out.extend(*init);
                out.push(*cond);
                out.extend(*step);
            }
            Region::Switch { val, .. } => out.push(*val),
            Region::Return { val: Some(v) } | Region::JumpInd { target: v } => out.push(*v),
            _ => {}
        }
    }
    out
}

/// Листья дерева (напечатанные блоки) и блоки внутри `Opaque`.
pub(super) fn printed_blocks(
    st: &Structured,
    idx: &FxHashMap<BlockId, usize>,
) -> (FxHashSet<usize>, FxHashSet<usize>) {
    let mut leaves = FxHashSet::default();
    let mut opaque = FxHashSet::default();
    let Some(root) = st.root else {
        return (leaves, opaque);
    };
    let mut stack: Vec<RegionId> = vec![root];
    let mut seen: FxHashSet<RegionId> = FxHashSet::default();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match st.region(id) {
            Region::Seq(ids) => stack.extend(ids.iter().copied()),
            Region::If { then, els, .. } => {
                stack.push(*then);
                stack.extend(*els);
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => {
                stack.push(*body);
            }
            Region::Switch { cases, default, dispatch, .. } => {
                stack.extend(cases.iter().map(|(_, b)| *b));
                stack.extend(*default);
                // Блок таблицы исполняется перед рукой; печать ставит его
                // копии (и нужные им определения) перед `switch`.
                if let Some(&i) = dispatch.as_ref().and_then(|d| idx.get(d)) {
                    leaves.insert(i);
                }
            }
            Region::Leaf(b) => {
                if let Some(&i) = idx.get(b) {
                    leaves.insert(i);
                }
            }
            Region::Opaque { blocks, .. } => {
                for b in blocks {
                    if let Some(&i) = idx.get(b) {
                        opaque.insert(i);
                    }
                }
            }
            Region::Break
            | Region::Continue
            | Region::Return { .. }
            | Region::JumpInd { .. }
            | Region::Goto(_) => {}
        }
    }
    (leaves, opaque)
}

/// Блок `Return`/`JumpInd`-региона — лист прямо перед ним в `Seq` (как
/// строит `structure_build`: `seq([leaf, ret])`).
pub(crate) fn return_blocks(st: &Structured) -> FxHashMap<RegionId, BlockId> {
    let mut out = FxHashMap::default();
    for r in &st.regions {
        let Region::Seq(ids) = r else { continue };
        for w in ids.windows(2) {
            if !matches!(st.region(w[1]), Region::Return { .. } | Region::JumpInd { .. }) {
                continue;
            }
            if let Some(b) = last_leaf(st, w[0]) {
                out.insert(w[1], b);
            }
        }
    }
    out
}

pub(super) fn last_leaf(st: &Structured, mut id: RegionId) -> Option<BlockId> {
    for _ in 0..4096 {
        match st.region(id) {
            Region::Leaf(b) => return Some(*b),
            Region::Seq(ids) => id = *ids.last()?,
            _ => return None,
        }
    }
    None
}
