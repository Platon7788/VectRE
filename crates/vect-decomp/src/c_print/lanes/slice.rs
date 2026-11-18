//! The low lane of a 16-byte bitwise operation (`andps`/`xorps`/`orps`):
//! the same operation on the operands' low bytes, and a vector variable
//! nobody reads narrowed to its scalar lane.
use super::*;

/// A vector variable nothing reads — `andps xmm0, [mask]` leaves the whole
/// register in `xmm0` while the store took the low lane inline — whose every
/// definition is an assignment [`sliceable`] to eight bytes: its upper lane
/// is never observed, so it is an 8-byte variable. Its statement survives
/// simplification only because the source loads memory; narrowed, it no
/// longer asks C for a 16-byte integer. Any occurrence of the variable in
/// any expression, a φ, an entry or call value keeps it as it is.
pub(super) fn narrow_unread(high: &mut HighFunc, st: &Structured) {
    const LANE: u16 = 8;
    let n = high.vars.len();
    let mut keep = vec![false; n];
    for &(p, _, a) in &high.phi_args {
        for v in [p, a] {
            if let Some(k) = keep.get_mut(v.index()) {
                *k = true;
            }
        }
    }
    // `ret_values`: the returned value, read by out of SSA.
    let returned = high.ret_values.iter().map(|&(_, _, v)| (v, 0));
    for (v, _) in high.entry_values.iter().chain(&high.call_values).copied().chain(returned) {
        if let Some(k) = keep.get_mut(v.index()) {
            *k = true;
        }
    }
    let mut roots: Vec<ExprId> = Vec::new();
    let mut defs: Vec<(usize, usize, VarId, ExprId)> = Vec::new();
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            match s {
                Stmt::Assign { dst, src, .. } => {
                    roots.push(*src);
                    defs.push((bi, si, *dst, *src));
                }
                Stmt::Store { addr, val, .. } => roots.extend([*addr, *val]),
                Stmt::Call { target, args, ret, .. } => {
                    if let Some(r) = ret
                        && let Some(k) = keep.get_mut(r.index())
                    {
                        *k = true;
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
    let mut seen = HashSet::new();
    while let Some(e) = roots.pop() {
        if seen.len() >= MAX_NODES {
            return;
        }
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Var(v) => {
                if let Some(k) = keep.get_mut(v.index()) {
                    *k = true;
                }
            }
            ExprKind::Op { args, .. } => roots.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => roots.push(*addr),
            ExprKind::Const { .. } => {}
        }
    }
    let wide = |high: &HighFunc, v: VarId| expr_var_size(high, v) > LANE;
    let mut ok: Vec<bool> = (0..n)
        .map(|i| {
            let v = VarId(i as u32);
            !keep[i] && wide(high, v) && !high.phi.get(i).copied().unwrap_or(false)
        })
        .collect();
    let mut defined = vec![false; n];
    for &(_, _, d, src) in &defs {
        let i = d.index();
        if i < n {
            defined[i] = true;
            ok[i] &= sliceable(high, src, LANE, SLICE_DEPTH);
        }
    }
    for (bi, si, d, src) in defs {
        let i = d.index();
        if i >= n || !ok[i] || !defined[i] {
            continue;
        }
        let low = slice_of(high, src, LANE);
        if let Stmt::Assign { src, .. } = &mut high.blocks[bi].stmts[si] {
            *src = low;
        }
    }
    for i in (0..n).filter(|&i| ok[i] && defined[i]) {
        high.vars[i].hint = TypeHint::Unknown { size: LANE };
    }
}

/// How deep [`slice_of`] follows an operation tree.
pub(super) const SLICE_DEPTH: usize = 16;

/// `SubPiece(e, 0)` of `W ≤ 8` bytes over a 16-byte `e` whose low bytes
/// depend only on its operands' low bytes ([`is_wide_low_op`]) is the same
/// operation on the low `W` bytes of its operands: bitwise operations do not
/// carry between bytes, and addition, subtraction, multiplication and
/// negation carry only upward (`adc` chains, `luaV_idiv`). `andps xmm0, [mask]` (`fabs`: `xmm0 = zext(x) &
/// load16(mask)`, then `movsd [dst], xmm0`) becomes `x & load8(mask)`; the
/// vector variable under it is then read only through its low slice, and
/// [`super::project`] narrows it. A slice of a 16-byte load is a load of `W`
/// bytes at the same address (little-endian), of a constant — its low
/// bytes, of `IntZExt(y)`/`Piece(_, y)` — `y` (or its slice). Any other
/// operand keeps the expression as it is.
pub(super) fn push_low_slices(high: &mut HighFunc) {
    for i in 0..high.exprs.len() {
        let ExprKind::Op { code: OpCode::SubPiece, args, size } = &high.exprs[i] else { continue };
        let (&[e, _], w) = (&args[..], *size) else { continue };
        if !matches!(w, 1 | 2 | 4 | 8)
            || semantic::subpiece_offset(high, &args[..]) != Some(0)
            || !(is_wide_low_op(high, e) || is_wide_extension(high, e))
            || !sliceable(high, e, w, SLICE_DEPTH)
        {
            continue;
        }
        let low = slice_of(high, e, w);
        high.exprs[i] = high.exprs[low.index()].clone();
    }
}

/// A 16-byte operation whose low bytes are the same operation on its
/// operands' low bytes: bitwise, `+`, `-`, `*`, negation, complement.
pub(super) fn is_wide_low_op(high: &HighFunc, e: ExprId) -> bool {
    match high.expr(e) {
        ExprKind::Op {
            code:
                OpCode::IntAnd
                | OpCode::IntOr
                | OpCode::IntXor
                | OpCode::IntAdd
                | OpCode::IntSub
                | OpCode::IntMult,
            args,
            size,
        } => args.len() == 2 && *size > 8,
        ExprKind::Op { code: OpCode::IntNegate | OpCode::IntNot, args, size } => {
            args.len() == 1 && *size > 8
        }
        _ => false,
    }
}

/// A widening to more than eight bytes: `IntZExt`, `IntSExt`, `Piece`.
fn is_wide_extension(high: &HighFunc, e: ExprId) -> bool {
    matches!(
        high.expr(e),
        ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt | OpCode::Piece, size, .. }
            if *size > 8
    )
}

/// The operand under a low slice that [`slice_of`] can narrow to `w` bytes.
pub(super) fn sliceable(high: &HighFunc, e: ExprId, w: u16, depth: usize) -> bool {
    let size = expr_size(high, e);
    if size == w {
        return true;
    }
    if size < w || depth == 0 {
        return false;
    }
    match high.expr(e) {
        ExprKind::Const { .. } | ExprKind::Var(_) | ExprKind::Load { .. } => true,
        ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt, args, .. } if args.len() == 1 => {
            expr_size(high, args[0]) <= w || sliceable(high, args[0], w, depth - 1)
        }
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
            sliceable(high, args[1], w, depth - 1)
        }
        ExprKind::Op { code: OpCode::SubPiece, args, .. }
            if args.len() == 2 && semantic::subpiece_offset(high, args) == Some(0) =>
        {
            sliceable(high, args[0], w, depth - 1)
        }
        ExprKind::Op { .. } if is_wide_low_op(high, e) => {
            let ExprKind::Op { args, .. } = high.expr(e) else { return false };
            args.iter().all(|&a| sliceable(high, a, w, depth - 1))
        }
        _ => false,
    }
}

/// The low `w` bytes of `e`, which [`sliceable`] accepted.
pub(super) fn slice_of(high: &mut HighFunc, e: ExprId, w: u16) -> ExprId {
    if expr_size(high, e) == w {
        return e;
    }
    match high.expr(e).clone() {
        ExprKind::Const { value, .. } => {
            let mask = if w >= 8 { u64::MAX } else { (1u64 << (w * 8)) - 1 };
            high.intern(ExprKind::Const { value: value & mask, size: w })
        }
        ExprKind::Load { addr, class, .. } => high.intern(ExprKind::Load { addr, size: w, class }),
        ExprKind::Var(_) => low_subpiece(high, e, w),
        ExprKind::Op { code: code @ (OpCode::IntZExt | OpCode::IntSExt), args, .. }
            if expr_size(high, args[0]) < w =>
        {
            high.intern(ExprKind::Op { code, args, size: w })
        }
        ExprKind::Op {
            code: OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece, args, ..
        } => slice_of(high, args[0], w),
        ExprKind::Op { code: OpCode::Piece, args, .. } => slice_of(high, args[1], w),
        ExprKind::Op { code, args, .. } if is_wide_low_op(high, e) => {
            let args = args.iter().map(|&a| slice_of(high, a, w)).collect();
            high.intern(ExprKind::Op { code, args, size: w })
        }
        // Not reached after `sliceable`; the plain slice keeps the value.
        ExprKind::Op { .. } => low_subpiece(high, e, w),
    }
}

/// `SubPiece(e, 0)` of `w` bytes.
fn low_subpiece(high: &mut HighFunc, e: ExprId, w: u16) -> ExprId {
    let zero = high.intern(ExprKind::Const { value: 0, size: 4 });
    high.intern(ExprKind::Op {
        code: OpCode::SubPiece,
        args: smallvec::smallvec![e, zero],
        size: w,
    })
}
