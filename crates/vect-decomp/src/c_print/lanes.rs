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
//! read, a call result — keeps the variable as it is. A vector variable
//! passed to a call or returned is a scalar: Win64 and x86 `__vectorcall`
//! (the only register conventions with vector registers here) pass `__m128`
//! by reference, so that read takes the low lane only. A φ nobody reads
//! (the builder merging `xmm0` with a call's clobber at a join) does not
//! count.
//!
//! A 16-byte bitwise operation (`andps xmm0, [mask]` — `fabs`; `xorps` —
//! negation) defines nothing of a fixed width: a variable it defines takes
//! the width of its reads, and its definition becomes the same operation on
//! the low bytes ([`mod@slice`]). That exposes its operands' low slices, so the
//! narrowing repeats until nothing changes.
use super::*;
use divide::narrow_divisions;
use slice::{SLICE_DEPTH, is_wide_low_op, narrow_unread, push_low_slices, slice_of, sliceable};
use smallvec::SmallVec;

mod divide;
mod slice;

/// Upper bound on visited expression nodes (bounded like the other passes).
const MAX_NODES: usize = 1 << 18;

/// Rounds of narrowing: a narrowed variable defined by a bitwise operation
/// exposes its operands' low slices, and their variables narrow next round
/// (`v77 = v67 & mask` — then the call result `v67`).
const MAX_ROUNDS: usize = 4;

pub(super) fn project(high: &mut HighFunc, st: &Structured) {
    for _ in 0..MAX_ROUNDS {
        narrow_divisions(high);
        push_low_slices(high);
        narrow_unread(high, st);
        fold_constant_slices(high);
        low_lane_arguments(high);
        if !narrow_once(high, st) {
            break;
        }
    }
}

/// One round of narrowing; `true` if a variable narrowed.
fn narrow_once(high: &mut HighFunc, st: &Structured) -> bool {
    let n = high.vars.len();
    // Call results in a vector register (`xmm0`: Win64, x86 `__vectorcall`):
    // scalars, narrowed by the width of their low-lane reads.
    let mut vector_ret = vec![false; n];
    // Width of the zero-extended source of every definition; `None` once a
    // definition of another shape is seen.
    let mut width: Vec<Option<Option<u16>>> = vec![None; n];
    // Defined (also) by a 16-byte bitwise operation whose low lane
    // [`slice_of`] can take: such a definition does not fix the width — the
    // reads do, as for a vector call result.
    let mut bitwise = vec![false; n];
    // Read whole as a call argument or a returned value: a scalar lane. The
    // returned value is not an expression here — out of SSA reads it from
    // `ret_values` — so every variable there counts.
    let mut scalar_read = vec![false; n];
    for &(_, _, v) in &high.ret_values {
        if let Some(r) = scalar_read.get_mut(v.index()) {
            *r = true;
        }
    }
    let mut roots: Vec<ExprId> = Vec::new();
    // Assignments, kept apart: one whose destination nobody reads (the
    // builder's copies of a vector register into argument and φ variables)
    // reads nothing that matters.
    let mut assign_srcs: Vec<(VarId, ExprId)> = Vec::new();
    // Win64 and `__vectorcall` pass and return only scalars in vector
    // registers (`__m128` goes by reference): a whole vector variable as a call argument or a
    // returned value is read for its low lane alone.
    let mut scalar_roots: HashSet<ExprId> = HashSet::new();
    let mut disqualify = vec![false; n];
    for (v, _) in &high.entry_values {
        // A floating parameter in a vector register (Win64, x86
        // `__vectorcall`) arrives as a scalar: like a zero-extended
        // definition, its lane is 8 bytes.
        if expr_var_size(high, *v) == 16
            && matches!(high.vars[v.index()].origin, VarOrigin::Param { .. })
        {
            width[v.index()] = Some(Some(8));
            continue;
        }
        if let Some(d) = disqualify.get_mut(v.index()) {
            *d = true;
        }
    }
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                // `v = v` (the builder's copy of a call result into itself)
                // neither defines nor reads anything new.
                Stmt::Assign { dst, src, .. } if matches!(high.expr(*src), ExprKind::Var(x) if x == dst) =>
                    {}
                Stmt::Assign { dst, src, .. } => {
                    assign_srcs.push((*dst, *src));
                    let w = zext_source_width(high, *src);
                    if w.is_none()
                        && is_wide_low_op(high, *src)
                        && sliceable(high, *src, 8, SLICE_DEPTH)
                        && let Some(b) = bitwise.get_mut(dst.index())
                    {
                        *b = true;
                        continue;
                    }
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
                    if let Some(v) = ret {
                        if expr_var_size(high, *v) == 16 && !vector_ret[v.index()] {
                            vector_ret[v.index()] = true;
                        } else if let Some(d) = disqualify.get_mut(v.index()) {
                            *d = true;
                        }
                    }
                    if let CallTarget::Indirect(e) = target {
                        roots.push(*e);
                    }
                    roots.extend(args.iter().copied());
                    scalar_roots.extend(args.iter().copied());
                }
                Stmt::Branch { cond, .. } => roots.extend(*cond),
                Stmt::Return { val, .. } => {
                    roots.extend(*val);
                    scalar_roots.extend(*val);
                }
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
            Region::Return { val: Some(e) } => {
                roots.push(*e);
                scalar_roots.insert(*e);
            }
            Region::JumpInd { target } => roots.push(*target),
            _ => {}
        }
    }
    // Every variable something live reads: statements and regions other than
    // assignments, then the sources of assignments to variables already read
    // and the arguments of φs already read. A φ nobody reads is the builder's
    // bookkeeping (`xmm0` merged with a call's clobber at a join of an int
    // function) and does not make its arguments wide.
    let mut occurs = vec![false; n];
    {
        let mut by_dst: HashMap<VarId, Vec<ExprId>> = HashMap::new();
        for &(d, e) in &assign_srcs {
            by_dst.entry(d).or_default().push(e);
        }
        let mut phi_of: HashMap<VarId, Vec<VarId>> = HashMap::new();
        for &(p, _, a) in &high.phi_args {
            phi_of.entry(p).or_default().push(a);
        }
        let mut seen = HashSet::new();
        let mut stack = roots.clone();
        let mut vars: Vec<VarId> = Vec::new();
        loop {
            while let Some(e) = stack.pop() {
                if seen.len() >= MAX_NODES {
                    return false;
                }
                if !seen.insert(e) {
                    continue;
                }
                match high.expr(e) {
                    ExprKind::Var(v) => vars.push(*v),
                    ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                    ExprKind::Load { addr, .. } => stack.push(*addr),
                    ExprKind::Const { .. } => {}
                }
            }
            let Some(v) = vars.pop() else { break };
            if occurs.get(v.index()).copied().unwrap_or(true) {
                continue;
            }
            occurs[v.index()] = true;
            if let Some(srcs) = by_dst.get(&v) {
                stack.extend(srcs.iter().copied());
                roots.extend(srcs.iter().copied());
            }
            if let Some(args) = phi_of.get(&v) {
                vars.extend(args.iter().copied());
            }
        }
    }
    let live_phi = occurs.clone();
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
    // A root that is the variable itself reads all of it — except a scalar
    // argument or return value of a vector variable.
    for &r in &roots {
        if scalar_roots.contains(&r)
            && let ExprKind::Var(v) = high.expr(r)
            && expr_var_size(high, *v) == 16
        {
            scalar_read[v.index()] = true;
            continue;
        }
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
            return false;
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
    // A vector call result takes the width of its low-lane reads; one that
    // is also assigned, or never read low, stays as it is.
    for i in 0..n {
        if !vector_ret[i] {
            continue;
        }
        // Also assigned by a bitwise operation: not only a call result.
        if bitwise[i] {
            disqualify[i] = true;
            continue;
        }
        let read = low_reads.iter().filter(|&&(_, v, _)| v.index() == i).map(|&(_, _, s)| s);
        let w = read.chain(scalar_read[i].then_some(8)).max();
        match (width[i], w) {
            (None, Some(w)) if matches!(w, 1 | 2 | 4 | 8) => width[i] = Some(Some(w)),
            _ => disqualify[i] = true,
        }
    }
    // A variable defined by a bitwise operation takes the width of its reads
    // (a scalar argument or return: eight bytes) unless a zero-extending
    // definition fixed it; every bitwise definition must slice to it.
    for i in (0..n).filter(|&i| bitwise[i] && !vector_ret[i]) {
        let read = low_reads.iter().filter(|&&(_, v, _)| v.index() == i).map(|&(_, _, s)| s);
        let w = read.chain(scalar_read[i].then_some(8)).max();
        let w = match (width[i], w) {
            // A zero-extended definition fixes the width; a whole scalar
            // read needs eight bytes of it.
            (Some(Some(a)), _) if scalar_read[i] && a < 8 => None,
            (Some(Some(a)), _) => Some(a),
            (None, Some(w)) if matches!(w, 1 | 2 | 4 | 8) => Some(w),
            _ => None,
        };
        let fits = |w: u16| {
            assign_srcs
                .iter()
                .filter(|&&(d, src)| d.index() == i && zext_source_width(high, src).is_none())
                .all(|&(_, src)| is_wide_low_op(high, src) && sliceable(high, src, w, SLICE_DEPTH))
        };
        match w {
            Some(w) if fits(w) => width[i] = Some(Some(w)),
            _ => disqualify[i] = true,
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
        return false;
    }
    let widths: HashMap<VarId, u16> = narrowed.iter().copied().collect();
    for &(v, w) in &narrowed {
        high.vars[v.index()].hint = TypeHint::Unknown { size: w };
    }
    let mut lows: Vec<(usize, usize, ExprId, u16)> = Vec::new();
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if let Stmt::Assign { dst, src, .. } = s
                && let Some(&w) = widths.get(dst)
            {
                lows.push((bi, si, *src, w));
            }
        }
    }
    let lows: Vec<(usize, usize, ExprId)> = lows
        .into_iter()
        .filter_map(|(bi, si, src, w)| {
            let inner = match low_part(high, src) {
                Some(inner) => inner,
                None if is_wide_low_op(high, src) => slice_of(high, src, w),
                None => return None,
            };
            Some((bi, si, inner))
        })
        .collect();
    for (bi, si, inner) in lows {
        if let Stmt::Assign { src, .. } = &mut high.blocks[bi].stmts[si] {
            *src = inner;
        }
    }
    for (e, v, size) in low_reads {
        if widths.get(&v) == Some(&size) {
            high.exprs[e.index()] = ExprKind::Var(v);
        }
    }
    true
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

/// `IntZExt(x)`/`IntSExt(x)` to more than eight bytes from at most eight,
/// or `Piece(hi, x)` of that width (an instruction that replaces only the low lane,
/// `movlpd`/`mulsd`): the width of `x`. Either way the low bytes are `x`.
fn zext_source_width(high: &HighFunc, src: ExprId) -> Option<u16> {
    let low = low_part(high, src)?;
    let w = expr_size(high, low);
    matches!(w, 1 | 2 | 4 | 8).then_some(w)
}

/// The low part `x` of a wide `IntZExt(x)`, `IntSExt(x)` or `Piece(hi, x)`.
fn low_part(high: &HighFunc, src: ExprId) -> Option<ExprId> {
    match high.expr(src) {
        ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt, args, size }
            if args.len() == 1 && *size > 8 =>
        {
            Some(args[0])
        }
        ExprKind::Op { code: OpCode::Piece, args, size } if args.len() == 2 && *size > 8 => {
            Some(args[1])
        }
        _ => None,
    }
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

/// A call argument or a returned value built as `Piece(hi, lo)` —
/// `mulsd xmm0, x` keeps `xmm0`'s upper lane and replaces the low one — is
/// its low lane `lo`: a vector register carries a scalar there.
fn low_lane_arguments(high: &mut HighFunc) {
    let low = |high: &HighFunc, e: ExprId| match high.expr(e) {
        ExprKind::Op { code: OpCode::Piece, args, size: 16 }
            if args.len() == 2 && matches!(expr_size(high, args[1]), 4 | 8) =>
        {
            Some(args[1])
        }
        _ => None,
    };
    let mut edits: Vec<(usize, usize, Option<usize>, ExprId)> = Vec::new();
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            match s {
                Stmt::Call { args, .. } => {
                    for (ai, &a) in args.iter().enumerate() {
                        if let Some(lo) = low(high, a) {
                            edits.push((bi, si, Some(ai), lo));
                        }
                    }
                }
                Stmt::Return { val: Some(v), .. } => {
                    if let Some(lo) = low(high, *v) {
                        edits.push((bi, si, None, lo));
                    }
                }
                _ => {}
            }
        }
    }
    for (bi, si, ai, lo) in edits {
        match (&mut high.blocks[bi].stmts[si], ai) {
            (Stmt::Call { args, .. }, Some(ai)) => args[ai] = lo,
            (Stmt::Return { val, .. }, None) => *val = Some(lo),
            _ => {}
        }
    }
}

/// `SubPiece(c, k)` of a constant wider than eight bytes (`xorps xmm0, xmm0`
/// is a 16-byte zero): the constant arena holds the value as a `u64`, so the
/// bytes above the eighth are zero and the slice is that constant's bytes.
///
/// `c` may also be a variable whose only definition is one assignment of
/// such a constant (not a φ, not a call's result): x86 `xorps xmm0, xmm0;
/// movlpd [esp+4], xmm0` keeps `xmm0` a variable when it also reaches a
/// join, and its low lane is still the constant everywhere.
fn fold_constant_slices(high: &mut HighFunc) {
    let constant = constant_vars(high);
    for i in 0..high.exprs.len() {
        let ExprKind::Op { code: OpCode::SubPiece, args, size } = &high.exprs[i] else { continue };
        let (&[c, k], size) = (&args[..], *size) else { continue };
        let wide_value = match high.exprs[c.index()] {
            ExprKind::Const { value, size } => Some((value, size)),
            ExprKind::Var(v) => constant.get(v.index()).copied().flatten(),
            _ => None,
        };
        let (Some((value, wide)), ExprKind::Const { value: off, .. }) =
            (wide_value, high.exprs[k.index()].clone())
        else {
            continue;
        };
        if wide <= 8 || size > 8 {
            continue;
        }
        let shifted = if off >= 8 { 0 } else { value >> (off * 8) };
        let mask = if size >= 8 { u64::MAX } else { (1u64 << (size * 8)) - 1 };
        high.exprs[i] = ExprKind::Const { value: shifted & mask, size };
    }
}

/// For each variable defined exactly once, by an assignment of a constant
/// wider than eight bytes, and in no other way: that constant.
fn constant_vars(high: &HighFunc) -> Vec<Option<(u64, u16)>> {
    let mut defs = vec![0u32; high.vars.len()];
    let mut value = vec![None; high.vars.len()];
    for s in high.blocks.iter().flat_map(|b| &b.stmts) {
        match s {
            Stmt::Assign { dst, src, .. } => {
                let Some(n) = defs.get_mut(dst.index()) else { continue };
                *n += 1;
                if let ExprKind::Const { value: c, size } = high.exprs[src.index()]
                    && size > 8
                {
                    value[dst.index()] = Some((c, size));
                }
            }
            Stmt::Call { ret: Some(r), .. } => {
                if let Some(n) = defs.get_mut(r.index()) {
                    *n += 2;
                }
            }
            _ => {}
        }
    }
    value
        .into_iter()
        .enumerate()
        .map(|(v, c)| c.filter(|_| defs[v] == 1 && !high.phi.get(v).copied().unwrap_or(false)))
        .collect()
}
