//! A vector register that only carries a narrow scalar is that scalar.
//!
//! `movq xmm0, [src]; movq [dst], xmm0` (an 8-byte copy through SSE — MSVC
//! moves `lua_Integer` and `TValue` halves this way, on x86 and x64) lifts to
//! `xmm0 = IntZExt(load8)` (16 bytes) and `store8(SubPiece(xmm0, 0))`. C has
//! no 16-byte integer, so the printer refused the whole function. When every
//! definition of the variable zero-extends a value of one width `W ≤ 8` and
//! every read takes only its low bytes (`SubPiece(v, 0)` of at most `W`), the
//! upper bytes are never observed: the variable is the `W`-byte value itself.
//! Anything else — a φ that is read, an entry value, a direct whole-register
//! read, a call result — keeps the variable as it is. A φ nobody reads (the
//! builder merging `xmm0` with a call's clobber at a join) does not count.
use super::*;
use smallvec::SmallVec;

/// Upper bound on visited expression nodes (bounded like the other passes).
const MAX_NODES: usize = 1 << 18;

pub(super) fn project(high: &mut HighFunc, st: &Structured) {
    let n = high.vars.len();
    // Width of the zero-extended source of every definition; `None` once a
    // definition of another shape is seen.
    let mut width: Vec<Option<Option<u16>>> = vec![None; n];
    let mut roots: Vec<ExprId> = Vec::new();
    let mut disqualify = vec![false; n];
    for (v, _) in &high.entry_values {
        if let Some(d) = disqualify.get_mut(v.index()) {
            *d = true;
        }
    }
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, src, .. } => {
                    roots.push(*src);
                    let w = zext_source_width(high, *src);
                    if let Some(slot) = width.get_mut(dst.index()) {
                        *slot = match (*slot, w) {
                            (None, Some(w)) => Some(Some(w)),
                            (Some(Some(a)), Some(w)) if a == w => Some(Some(a)),
                            _ => Some(None),
                        };
                    }
                }
                Stmt::Store { addr, val, .. } => roots.extend([*addr, *val]),
                Stmt::Call { target, args, ret, .. } => {
                    if let Some(v) = ret
                        && let Some(d) = disqualify.get_mut(v.index())
                    {
                        *d = true;
                    }
                    if let CallTarget::Indirect(e) = target {
                        roots.push(*e);
                    }
                    roots.extend(args.iter().copied());
                }
                Stmt::Branch { cond, .. } => roots.extend(*cond),
                Stmt::Return { val, .. } => roots.extend(*val),
                Stmt::JumpInd { target, .. } => roots.push(*target),
            }
        }
    }
    for r in &st.regions {
        match r {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                roots.push(*cond);
            }
            Region::For { init, cond, step, .. } => {
                roots.extend(*init);
                roots.push(*cond);
                roots.extend(*step);
            }
            Region::Switch { val, .. } => roots.push(*val),
            Region::Return { val: Some(e) } => roots.push(*e),
            Region::JumpInd { target } => roots.push(*target),
            _ => {}
        }
    }
    // Every variable some statement or region reads (φs aside): a φ whose
    // output nobody reads, directly or through another read φ, is the
    // builder's bookkeeping (`xmm0` merged with a call's clobber at a join of
    // an int function) and does not make its arguments wide.
    let mut occurs = vec![false; n];
    {
        let mut seen = HashSet::new();
        let mut stack = roots.clone();
        while let Some(e) = stack.pop() {
            if seen.len() >= MAX_NODES {
                return;
            }
            if !seen.insert(e) {
                continue;
            }
            match high.expr(e) {
                ExprKind::Var(v) => {
                    if let Some(o) = occurs.get_mut(v.index()) {
                        *o = true;
                    }
                }
                ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                ExprKind::Load { addr, .. } => stack.push(*addr),
                ExprKind::Const { .. } => {}
            }
        }
    }
    let mut live_phi = occurs.clone();
    loop {
        let mut changed = false;
        for &(p, _, a) in &high.phi_args {
            if live_phi.get(p.index()).copied().unwrap_or(false)
                && let Some(l) = live_phi.get_mut(a.index())
                && !*l
            {
                *l = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for &(p, _, a) in &high.phi_args {
        if live_phi.get(p.index()).copied().unwrap_or(false) {
            for v in [p, a] {
                if let Some(d) = disqualify.get_mut(v.index()) {
                    *d = true;
                }
            }
        }
    }
    for (i, &is_phi) in high.phi.iter().enumerate() {
        if is_phi && live_phi.get(i).copied().unwrap_or(false) {
            disqualify[i] = true;
        }
    }
    // A root that is the variable itself reads all of it.
    for &r in &roots {
        if let ExprKind::Var(v) = high.expr(r)
            && let Some(d) = disqualify.get_mut(v.index())
        {
            *d = true;
        }
    }
    // Every child occurrence: a low-bytes `SubPiece` is fine, anything else
    // reads the whole variable.
    let mut low_reads: Vec<(ExprId, VarId, u16)> = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = roots;
    while let Some(e) = stack.pop() {
        if seen.len() >= MAX_NODES {
            return;
        }
        if !seen.insert(e) {
            continue;
        }
        let children: SmallVec<[ExprId; 4]> = match high.expr(e) {
            ExprKind::Op { args, .. } => args.iter().copied().collect(),
            ExprKind::Load { addr, .. } => [*addr].into_iter().collect(),
            ExprKind::Var(_) | ExprKind::Const { .. } => SmallVec::new(),
        };
        let low = match high.expr(e) {
            ExprKind::Op { code: OpCode::SubPiece, args, size }
                if args.len() == 2 && semantic::subpiece_offset(high, args) == Some(0) =>
            {
                Some((args[0], *size))
            }
            _ => None,
        };
        for (i, &c) in children.iter().enumerate() {
            if let ExprKind::Var(v) = high.expr(c) {
                match low {
                    Some((src, size)) if i == 0 && src == c => low_reads.push((e, *v, size)),
                    _ => {
                        if let Some(d) = disqualify.get_mut(v.index()) {
                            *d = true;
                        }
                    }
                }
            } else {
                stack.push(c);
            }
        }
    }
    let mut oversized = Vec::new();
    for &(_, v, size) in &low_reads {
        if let Some(w) = target(high, &disqualify, &width, v)
            && size > w
        {
            oversized.push(v);
        }
    }
    for v in oversized {
        disqualify[v.index()] = true;
    }
    let narrowed: Vec<(VarId, u16)> = (0..n)
        .map(|i| VarId(i as u32))
        .filter_map(|v| target(high, &disqualify, &width, v).map(|w| (v, w)))
        .collect();
    if narrowed.is_empty() {
        return;
    }
    let widths: HashMap<VarId, u16> = narrowed.iter().copied().collect();
    for &(v, w) in &narrowed {
        high.vars[v.index()].hint = TypeHint::Unknown { size: w };
    }
    for b in &mut high.blocks {
        for s in &mut b.stmts {
            if let Stmt::Assign { dst, src, .. } = s
                && widths.contains_key(dst)
                && let ExprKind::Op { code: OpCode::IntZExt, args, .. } = &high.exprs[src.index()]
                && let Some(&inner) = args.first()
            {
                *src = inner;
            }
        }
    }
    for (e, v, size) in low_reads {
        if widths.get(&v) == Some(&size) {
            high.exprs[e.index()] = ExprKind::Var(v);
        }
    }
}

/// The narrow width of `v`, if it qualifies.
fn target(
    high: &HighFunc,
    disqualify: &[bool],
    width: &[Option<Option<u16>>],
    v: VarId,
) -> Option<u16> {
    let i = v.index();
    if disqualify.get(i).copied().unwrap_or(true) {
        return None;
    }
    let w = width.get(i).copied().flatten().flatten()?;
    (expr_var_size(high, v) > w).then_some(w)
}

/// `IntZExt(x)` to more than eight bytes from at most eight: the width of `x`.
fn zext_source_width(high: &HighFunc, src: ExprId) -> Option<u16> {
    let ExprKind::Op { code: OpCode::IntZExt, args, size } = high.expr(src) else { return None };
    if args.len() != 1 || *size <= 8 {
        return None;
    }
    let w = expr_size(high, args[0]);
    matches!(w, 1 | 2 | 4 | 8).then_some(w)
}

fn expr_var_size(high: &HighFunc, v: VarId) -> u16 {
    match high.vars.get(v.index()).map(|x| x.hint) {
        Some(
            TypeHint::Unsigned { size }
            | TypeHint::Signed { size }
            | TypeHint::Pointer { size }
            | TypeHint::Unknown { size },
        ) => size,
        None => 0,
    }
}
