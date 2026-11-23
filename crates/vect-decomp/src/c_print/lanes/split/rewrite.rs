//! The rewrite of a [`Plan`]: halves of the members, their definitions,
//! stores and slices; addresses eight bytes further.
//!
//! An address that reads memory (or an intrinsic) is evaluated once, into a
//! temporary, before the first 8-byte store: the store may change what it
//! reads (`[[p]] = v` where `[p]` points at itself). A definition whose high
//! half reads the variable it defines (non-SSA High) computes that half
//! before the low half is written.
use super::*;

pub(super) fn rewrite(high: &mut HighFunc, plan: &Plan) {
    let n = plan.members.len();
    let mut hi: Vec<Option<VarId>> = vec![None; n];
    for i in (0..n).filter(|&i| plan.members[i]) {
        let var = high.vars[i].clone();
        let origin = match var.origin {
            VarOrigin::LiveOut { slot } => VarOrigin::LiveOut { slot: slot + u64::from(HALF) },
            _ => VarOrigin::Scratch,
        };
        let h =
            high.intern_var(format!("{}_hi", var.name), TypeHint::Unknown { size: HALF }, origin);
        if high.phi.get(i).copied().unwrap_or(false) {
            high.phi[h.index()] = true;
            let blocks: Vec<BlockId> =
                high.phi_blocks.iter().filter(|x| x.0.index() == i).map(|x| x.1).collect();
            high.phi_blocks.extend(blocks.into_iter().map(|b| (h, b)));
        }
        hi[i] = Some(h);
    }
    let hi_of = |v: VarId| hi.get(v.index()).copied().flatten();
    let args: Vec<(VarId, BlockId, VarId)> =
        high.phi_args.iter().filter_map(|&(p, b, a)| Some((hi_of(p)?, b, hi_of(a)?))).collect();
    high.phi_args.extend(args);
    // Slices of a member: the same slice of its half. The arena may hold
    // slices nothing live reads (pure, so out of SSA removes them); they
    // are remapped too.
    for i in 0..high.exprs.len() {
        let e = ExprId(i as u32);
        let Some((v, upper, off, size)) = half_slice(high, e) else { continue };
        let ExprKind::Var(var) = *high.expr(v) else { continue };
        if !plan.members.get(var.index()).copied().unwrap_or(false) {
            continue;
        }
        let half = if upper {
            let Some(h) = hi_of(var) else { continue };
            high.intern(ExprKind::Var(h))
        } else {
            v
        };
        if off == 0 && size == HALF {
            high.copy_expr(e, half);
        } else {
            let k = high.intern(ExprKind::Const { value: off, size: 4 });
            high.exprs[i] =
                ExprKind::Op { code: OpCode::SubPiece, args: smallvec::smallvec![half, k], size };
        }
    }
    // Only now the members are eight bytes: `half_slice` above matched
    // them at sixteen.
    for i in (0..n).filter(|&i| plan.members[i]) {
        high.vars[i].hint = TypeHint::Unknown { size: HALF };
    }
    for bi in 0..high.blocks.len() {
        let stmts = std::mem::take(&mut high.blocks[bi].stmts);
        let mut out = Vec::with_capacity(stmts.len());
        for (si, s) in stmts.into_iter().enumerate() {
            match s {
                Stmt::Assign { dst, src, addr } if hi_of(dst).is_some() => {
                    let h = hi_of(dst).unwrap_or(dst);
                    if matches!(high.expr(src), ExprKind::Var(x) if *x == dst) {
                        out.push(Stmt::Assign { dst, src, addr });
                        continue;
                    }
                    let (lo, mut up) = halves(high, src, &hi);
                    if reads_var(high, up, dst) {
                        let k = high.vars.len();
                        let t = temp(high, k, "hi");
                        out.push(Stmt::Assign { dst: t, src: up, addr });
                        up = high.intern(ExprKind::Var(t));
                    }
                    out.push(Stmt::Assign { dst, src: lo, addr });
                    out.push(Stmt::Assign { dst: h, src: up, addr });
                }
                Stmt::Store { addr, val, size: WIDE, class, addr_insn } => {
                    if let Some(up) = high_half(high, val, &hi) {
                        let dst = (pin(high, &mut out, addr, addr_insn), class);
                        store_halves(high, &mut out, dst, (val, up), addr_insn);
                    } else if plan.inline_stores.contains(&(bi, si))
                        && let ExprKind::Load { addr: src, class: src_class, .. } = *high.expr(val)
                    {
                        copy_halves(high, &mut out, (src, src_class), (addr, class), addr_insn);
                    } else {
                        out.push(Stmt::Store { addr, val, size: WIDE, class, addr_insn });
                    }
                }
                s => out.push(s),
            }
        }
        high.blocks[bi].stmts = out;
    }
}

/// Whether `v` occurs in `e`.
fn reads_var(high: &HighFunc, e: ExprId, v: VarId) -> bool {
    let mut stack = vec![e];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if seen.len() >= MAX_NODES {
            return true;
        }
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Var(x) if *x == v => return true,
            _ => stack.extend(children(high, e)),
        }
    }
    false
}

/// `addr` itself when [`pure`]; else a temporary assigned it, so a store
/// in between does not change it.
fn pin(high: &mut HighFunc, out: &mut Vec<Stmt>, addr: ExprId, at: u64) -> ExprId {
    if pure(high, addr) {
        return addr;
    }
    let name = format!("addr{}", high.vars.len());
    let size = expr_size(high, addr);
    let t = high.intern_var(name, TypeHint::Unknown { size }, VarOrigin::Scratch);
    out.push(Stmt::Assign { dst: t, src: addr, addr: at });
    high.intern(ExprKind::Var(t))
}

/// The high half of a split member read whole (`Var`).
fn high_half(high: &mut HighFunc, e: ExprId, hi: &[Option<VarId>]) -> Option<ExprId> {
    let ExprKind::Var(v) = *high.expr(e) else { return None };
    let h = hi.get(v.index()).copied().flatten()?;
    Some(high.intern(ExprKind::Var(h)))
}

/// `[dst] = [src]:16` as two 8-byte copies. Unless the first store provably
/// misses the source's high half, both halves load into temporaries first,
/// as the machine loads all sixteen bytes before it stores.
fn copy_halves(
    high: &mut HighFunc,
    out: &mut Vec<Stmt>,
    (src, src_class): (ExprId, AliasClass),
    (dst, dst_class): (ExprId, AliasClass),
    addr_insn: u64,
) {
    let apart = disjoint(high, (src, src_class), (dst, dst_class));
    let src = pin(high, out, src, addr_insn);
    let dst = pin(high, out, dst, addr_insn);
    let lo = high.intern(ExprKind::Load { addr: src, size: HALF, class: src_class });
    let src8 = plus8(high, src);
    let up = high.intern(ExprKind::Load { addr: src8, size: HALF, class: shifted(src_class) });
    let halves = if apart {
        (lo, up)
    } else {
        let k = high.vars.len();
        let t_lo = temp(high, k, "lo");
        let t_hi = temp(high, k, "hi");
        out.push(Stmt::Assign { dst: t_lo, src: lo, addr: addr_insn });
        out.push(Stmt::Assign { dst: t_hi, src: up, addr: addr_insn });
        (high.intern(ExprKind::Var(t_lo)), high.intern(ExprKind::Var(t_hi)))
    };
    store_halves(high, out, (dst, dst_class), halves, addr_insn);
}

/// A fresh 8-byte temporary.
fn temp(high: &mut HighFunc, k: usize, half: &str) -> VarId {
    let name = format!("move{k}_{half}");
    high.intern_var(name, TypeHint::Unknown { size: HALF }, VarOrigin::Scratch)
}

/// `[addr] = lo; [addr+8] = up`; `addr` is [`pin`]ned.
fn store_halves(
    high: &mut HighFunc,
    out: &mut Vec<Stmt>,
    (addr, class): (ExprId, AliasClass),
    (lo, up): (ExprId, ExprId),
    addr_insn: u64,
) {
    let addr8 = plus8(high, addr);
    out.push(Stmt::Store { addr, val: lo, size: HALF, class, addr_insn });
    out.push(Stmt::Store { addr: addr8, val: up, size: HALF, class: shifted(class), addr_insn });
}

/// The low and high halves of a member's definition (accepted by `plan`).
fn halves(high: &mut HighFunc, src: ExprId, hi: &[Option<VarId>]) -> (ExprId, ExprId) {
    let zero = |high: &mut HighFunc| high.intern(ExprKind::Const { value: 0, size: HALF });
    match high.expr(src).clone() {
        ExprKind::Var(x) => {
            let up = match hi.get(x.index()).copied().flatten() {
                Some(h) => high.intern(ExprKind::Var(h)),
                None => zero(high),
            };
            (src, up)
        }
        ExprKind::Load { addr, class, .. } => {
            // Two loads with nothing between: the address reads the same.
            let lo = high.intern(ExprKind::Load { addr, size: HALF, class });
            let addr8 = plus8(high, addr);
            let up = high.intern(ExprKind::Load { addr: addr8, size: HALF, class: shifted(class) });
            (lo, up)
        }
        ExprKind::Const { value, .. } => {
            (high.intern(ExprKind::Const { value, size: HALF }), zero(high))
        }
        ExprKind::Op { code: OpCode::Piece, args, .. } => (args[1], args[0]),
        ExprKind::Op { code: OpCode::IntZExt, args, .. } => {
            let x = args[0];
            let lo = if expr_size(high, x) == HALF {
                x
            } else {
                high.intern(ExprKind::Op { code: OpCode::IntZExt, args, size: HALF })
            };
            (lo, zero(high))
        }
        // Not reached after `plan`.
        ExprKind::Op { .. } => (src, zero(high)),
    }
}

/// The alias class eight bytes further.
fn shifted(class: AliasClass) -> AliasClass {
    match class {
        AliasClass::Frame { offset } => AliasClass::Frame { offset: offset + i64::from(HALF) },
        AliasClass::Global { addr } => AliasClass::Global { addr: addr + u64::from(HALF) },
        AliasClass::Unknown => AliasClass::Unknown,
    }
}

/// `a + 8` at the width of `a`, folded into a constant or a constant
/// displacement.
fn plus8(high: &mut HighFunc, a: ExprId) -> ExprId {
    let w = expr_size(high, a);
    let (base, k, size) = match high.expr(a).clone() {
        ExprKind::Const { value, size } => {
            return high.intern(ExprKind::Const {
                value: const_in_width(value.wrapping_add(8), size),
                size,
            });
        }
        ExprKind::Op { code: OpCode::IntAdd, args, size } if args.len() == 2 => {
            match high.expr(args[1]).clone() {
                ExprKind::Const { value, size: cs } => {
                    (args[0], const_in_width(value.wrapping_add(8), cs), (cs, size))
                }
                _ => (a, 8, (w, size)),
            }
        }
        _ => (a, 8, (w, w)),
    };
    let k = high.intern(ExprKind::Const { value: k, size: size.0 });
    high.intern(ExprKind::Op {
        code: OpCode::IntAdd,
        args: smallvec::smallvec![base, k],
        size: size.1,
    })
}

/// Whether the store of the low half at `dst` provably misses the high half
/// of the 16 source bytes at `src`: `[dst, dst+8)` against `[src+8,
/// src+16)`. With `d = dst - src`, that is `d <= 0 || d >= 16`. A base that
/// reads memory proves nothing: the first store may change it.
fn disjoint(high: &HighFunc, src: (ExprId, AliasClass), dst: (ExprId, AliasClass)) -> bool {
    let apart = |d: i128| d <= 0 || d >= 16;
    match (src.1, dst.1) {
        (AliasClass::Frame { offset: s }, AliasClass::Frame { offset: d }) => {
            return apart(i128::from(d) - i128::from(s));
        }
        (AliasClass::Global { addr: s }, AliasClass::Global { addr: d }) => {
            return apart(i128::from(d) - i128::from(s));
        }
        (AliasClass::Frame { .. }, AliasClass::Global { .. })
        | (AliasClass::Global { .. }, AliasClass::Frame { .. }) => return true,
        _ => {}
    }
    let w = expr_size(high, src.0);
    let (sb, so) = base_offset(high, src.0);
    let (db, d_off) = base_offset(high, dst.0);
    let same = match (sb, db) {
        (None, None) => true,
        (Some(a), Some(b)) => pure(high, a) && pure(high, b) && same_tree(high, a, b, 8),
        _ => false,
    };
    if !same || !matches!(w, 4 | 8) {
        return false;
    }
    // The difference in the address width, signed.
    let diff = const_in_width(d_off.wrapping_sub(so), w);
    let signed = if w == 8 { i128::from(diff as i64) } else { i128::from(diff as u32 as i32) };
    apart(signed)
}

/// `base + k`: the base (none for a constant) and the displacement.
fn base_offset(high: &HighFunc, e: ExprId) -> (Option<ExprId>, u64) {
    match high.expr(e) {
        ExprKind::Const { value, .. } => (None, *value),
        ExprKind::Op { code: code @ (OpCode::IntAdd | OpCode::IntSub), args, .. }
            if args.len() == 2 =>
        {
            match high.expr(args[1]) {
                ExprKind::Const { value, .. } if *code == OpCode::IntAdd => (Some(args[0]), *value),
                ExprKind::Const { value, .. } => (Some(args[0]), value.wrapping_neg()),
                _ => (Some(e), 0),
            }
        }
        _ => (Some(e), 0),
    }
}

/// Structural equality of two [`pure`] expression trees, to `depth` levels.
fn same_tree(high: &HighFunc, a: ExprId, b: ExprId, depth: usize) -> bool {
    if a == b {
        return true;
    }
    if depth == 0 {
        return false;
    }
    match (high.expr(a), high.expr(b)) {
        (ExprKind::Var(x), ExprKind::Var(y)) => x == y,
        (ExprKind::Const { .. }, ExprKind::Const { .. }) => high.expr(a) == high.expr(b),
        (
            ExprKind::Op { code: c1, args: a1, size: s1 },
            ExprKind::Op { code: c2, args: a2, size: s2 },
        ) => {
            c1 == c2
                && s1 == s2
                && a1.len() == a2.len()
                && a1.iter().zip(a2).all(|(&x, &y)| same_tree(high, x, y, depth - 1))
        }
        _ => false,
    }
}
