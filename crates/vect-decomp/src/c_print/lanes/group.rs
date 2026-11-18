//! Vector variables whose upper lane nobody reads, narrowed together.
//!
//! A scalar `double` in SSE lives in a 16-byte register: `movsd xmm0, [p]`
//! defines `zext(load8)`, `mulsd xmm0, x` defines `Piece(SubPiece(xmm0, 8),
//! mul)` — the upper lane carried along — and a loop or a join merges such
//! values in a φ. A φ and its arguments narrow together or not at all (a
//! group). A variable `u` that another one's definition reads — a copy, an
//! operand of a lane-wise operation, the upper lane a `Piece` carries —
//! narrows only if that destination does: kept whole, the destination
//! reads `u` whole. The destination may narrow alone; it then takes the
//! low bytes of `u`.
//!
//! A group narrows to `W ≤ 8` bytes when no member is read but through its
//! low `W` bytes: `SubPiece(v, 0)`, a call argument or a returned value
//! (signatures type a value in a vector register as a scalar `double` or
//! `float`; `__m128` passed or returned by value is not modelled), when
//! every assignment to a member has a low slice of width `W` ([`sliceable`]:
//! an extension, a `Piece`, a constant, a load, a lane-wise operation, a
//! packed convert, a copy), and every other definition is opaque — a call
//! result or clobber, or a floating parameter (an 8-byte scalar). `W` is
//! the narrowest of 1, 2, 4, 8 bytes that every definition has a slice of
//! and that holds the widest read and what each narrowed reader takes; any
//! whole read needs eight bytes (as does a parameter), and a group nobody
//! reads takes the widest slice. A φ whose arguments miss an incoming edge
//! keeps its group whole. Each assignment then becomes its low slice;
//! the upper lane is never computed, which is exactly what nobody observes.
//! Anything else — a 16-byte store, a read of the upper lane outside a
//! narrowed `Piece`, an unknown entry value — keeps the group as it is.
use super::slice::packed_convert;
use super::*;

/// The widest lane a group narrows to.
const LANE: u16 = 8;

pub(super) struct UnionFind(Vec<usize>);

impl UnionFind {
    /// Every element its own class.
    pub(super) fn new(n: usize) -> Self {
        UnionFind((0..n).collect())
    }

    pub(super) fn find(&mut self, mut i: usize) -> usize {
        while self.0[i] != i {
            self.0[i] = self.0[self.0[i]];
            i = self.0[i];
        }
        i
    }

    pub(super) fn union(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        if a != b {
            self.0[a] = b;
        }
    }
}

/// One round of narrowing; `true` if a variable narrowed.
pub(super) fn narrow_groups(high: &mut HighFunc, st: &Structured, ret: Option<u64>) -> bool {
    let n = high.vars.len();
    let wide: Vec<bool> = (0..n).map(|i| expr_var_size(high, VarId(i as u32)) > LANE).collect();
    let is_wide = |v: VarId| wide.get(v.index()).copied().unwrap_or(false);
    let Uses { roots, scalar_roots, assigns } = uses(high, st);
    // The returned value: out of SSA reads it from `ret_values`, whole. The
    // other registers listed there at a return are no reads.
    let returned: Vec<VarId> = high
        .ret_values
        .iter()
        .filter(|&&(_, slot, _)| Some(slot) == ret)
        .map(|&(_, _, v)| v)
        .collect();
    let Some(live) = live_vars(high, &roots, &assigns, &returned) else { return false };
    let mut uf = UnionFind::new(n);
    let mut bad = vec![false; n];
    // A floating parameter: eight bytes.
    let mut eight = vec![false; n];
    // Defined somewhere: an assignment, a call, a φ, an entry or call value.
    let mut defined = vec![false; n];
    for &(v, _) in &high.entry_values {
        let Some(i) = Some(v.index()).filter(|&i| i < n && wide[i]) else { continue };
        defined[i] = true;
        if matches!(high.vars[i].origin, VarOrigin::Param { .. }) {
            eight[i] = true;
        } else {
            bad[i] = true;
        }
    }
    for &(v, _) in &high.call_values {
        if let Some(d) = defined.get_mut(v.index()) {
            *d = true;
        }
    }
    for s in high.blocks.iter().flat_map(|b| &b.stmts) {
        if let Stmt::Call { ret: Some(r), .. } = s
            && let Some(d) = defined.get_mut(r.index())
        {
            *d = true;
        }
    }
    for &(p, _, a) in &high.phi_args {
        if !live.get(p.index()).copied().unwrap_or(false) || p.index() >= n || a.index() >= n {
            continue;
        }
        defined[p.index()] = true;
        if wide[p.index()] && wide[a.index()] {
            uf.union(p.index(), a.index());
        } else if wide[p.index()] || wide[a.index()] {
            bad[p.index()] = true;
            bad[a.index()] = true;
        }
    }
    // A φ whose arguments do not cover every incoming edge gets its inputs
    // from the slot's reaching definitions in out of SSA — maybe variables
    // outside the group.
    for v in uncovered_phis(high) {
        if let Some(b) = bad.get_mut(v.index()) {
            *b = true;
        }
    }
    // Assignments to wide variables need a low slice; `masks` holds the
    // widths each one has. A vector variable `u` the slice is computed from
    // or drops is read only through it: `u` narrows only if the destination
    // does.
    let mut edges: Vec<(usize, usize, Need)> = Vec::new();
    let mut masks: Vec<u8> = vec![0; assigns.len()];
    let mut scan: Vec<ExprId> = roots.clone();
    for (k, &(_, _, dst, src)) in assigns.iter().enumerate() {
        let d = dst.index();
        let live_dst = live.get(d).copied().unwrap_or(false);
        if d >= n || !wide[d] {
            if live_dst {
                scan.push(src);
            }
            continue;
        }
        defined[d] = true;
        masks[k] = slice_mask(high, src);
        let Some(top) = widest(masks[k]) else {
            bad[d] = true;
            if live_dst {
                scan.push(src);
            }
            continue;
        };
        let (mut joined, mark) = (Vec::new(), scan.len());
        walk_slice(high, src, top, false, SLICE_DEPTH, &mut joined, &mut scan);
        for (u, need) in joined.into_iter().filter(|&(u, _)| is_wide(u)) {
            edges.push((u.index(), d, need));
        }
        if !live_dst {
            // Not read: its kept parts are no reads either.
            scan.truncate(mark);
        }
    }
    for (i, d) in defined.iter().enumerate() {
        if wide[i] && !*d {
            bad[i] = true;
        }
    }
    // Reads: a low `SubPiece` gives a width, a whole scalar root eight
    // bytes, anything else spoils the group.
    let mut width = vec![0u16; n];
    for &v in &returned {
        if let Some(w) = width.get_mut(v.index()) {
            *w = LANE;
        }
    }
    let mut low_reads: Vec<(ExprId, VarId, u16)> = Vec::new();
    let mut seen = HashSet::new();
    let mut stack: Vec<ExprId> = Vec::new();
    for &r in &scan {
        if let ExprKind::Var(v) = high.expr(r)
            && is_wide(*v)
        {
            if scalar_roots.contains(&r) {
                width[v.index()] = LANE;
            } else {
                bad[v.index()] = true;
            }
            continue;
        }
        stack.push(r);
    }
    while let Some(e) = stack.pop() {
        if seen.len() >= MAX_NODES {
            return false;
        }
        if !seen.insert(e) {
            continue;
        }
        let low = match high.expr(e) {
            ExprKind::Op { code: OpCode::SubPiece, args, size }
                if args.len() == 2 && semantic::subpiece_offset(high, args) == Some(0) =>
            {
                Some((args[0], *size))
            }
            _ => None,
        };
        let children = children(high, e);
        for (i, &c) in children.iter().enumerate() {
            match high.expr(c) {
                ExprKind::Var(v) if is_wide(*v) => match low {
                    Some((src, size)) if i == 0 && src == c && size <= LANE => {
                        low_reads.push((e, *v, size));
                        width[v.index()] = width[v.index()].max(size);
                    }
                    _ => bad[v.index()] = true,
                },
                _ => stack.push(c),
            }
        }
    }
    // Per group: spoiled, the widths every member's definition has, and the
    // narrowest width its readers need (0: nothing read).
    let mut group_bad = vec![false; n];
    let mut allowed = vec![ALL_WIDTHS; n];
    let mut need = vec![0u16; n];
    for i in (0..n).filter(|&i| wide[i]) {
        let g = uf.find(i);
        group_bad[g] |= bad[i];
        need[g] = need[g].max(if eight[i] { LANE } else { width[i] });
    }
    for (k, &(_, _, dst, _)) in assigns.iter().enumerate() {
        if masks[k] != 0 {
            let g = uf.find(dst.index());
            allowed[g] &= masks[k];
        }
    }
    loop {
        let mut changed = false;
        for g in 0..n {
            if wide[g] && uf.find(g) == g && !group_bad[g] && pick(allowed[g], need[g]).is_none() {
                group_bad[g] = true;
                changed = true;
            }
        }
        // A destination kept whole reads its sources whole; one narrowed
        // to `W` reads `W` bytes of each (a packed convert: its lane).
        for &(u, d, how) in &edges {
            let (gu, gd) = (uf.find(u), uf.find(d));
            if group_bad[gd] {
                if !group_bad[gu] {
                    group_bad[gu] = true;
                    changed = true;
                }
                continue;
            }
            let bytes = match how {
                Need::Dropped => 0,
                Need::Same => pick(allowed[gd], need[gd]).unwrap_or(LANE),
                Need::Lane(lane) => lane,
            };
            if need[gu] < bytes {
                need[gu] = bytes;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let narrow: Vec<Option<u16>> = (0..n)
        .map(|i| {
            let g = uf.find(i);
            if wide[i] && !group_bad[g] { pick(allowed[g], need[g]) } else { None }
        })
        .collect();
    if narrow.iter().all(Option::is_none) {
        return false;
    }
    for (i, w) in narrow.iter().enumerate() {
        if let Some(w) = w {
            high.vars[i].hint = TypeHint::Unknown { size: *w };
        }
    }
    for &(bi, si, dst, src) in &assigns {
        let Some(w) = narrow.get(dst.index()).copied().flatten() else { continue };
        let low = slice_of(high, src, w);
        if let Stmt::Assign { src, .. } = &mut high.blocks[bi].stmts[si] {
            *src = low;
        }
    }
    for (e, v, size) in low_reads {
        if narrow.get(v.index()).copied().flatten() == Some(size) {
            high.exprs[e.index()] = ExprKind::Var(v);
        }
    }
    true
}

/// What a narrowed destination reads of a variable its slice uses.
#[derive(Clone, Copy)]
enum Need {
    /// Nothing: the upper part of a `Piece`, dropped.
    Dropped,
    /// As many bytes as the destination narrows to.
    Same,
    /// This many bytes whatever the destination's width: the source lane of
    /// a packed convert.
    Lane(u16),
}

/// Bit `i` of a width mask is the width `1 << i`: 1, 2, 4, 8 bytes.
const ALL_WIDTHS: u8 = 0b1111;

/// The widths `src` has a low slice of.
fn slice_mask(high: &HighFunc, src: ExprId) -> u8 {
    (0..4u8).filter(|&i| sliceable(high, src, 1 << i, SLICE_DEPTH)).fold(0, |m, i| m | (1 << i))
}

fn widest(mask: u8) -> Option<u16> {
    (0..4u16).rev().find(|&i| mask & (1 << i) != 0).map(|i| 1 << i)
}

/// The width a group narrows to: the narrowest of its `allowed` widths
/// that holds what its readers `need`; with no reader, the widest.
fn pick(allowed: u8, need: u16) -> Option<u16> {
    if need == 0 {
        return widest(allowed);
    }
    (0..4u16).find(|&i| (1 << i) >= need && allowed & (1 << i) != 0).map(|i| 1 << i)
}

/// φs whose `phi_args` miss an incoming edge of their block.
pub(super) fn uncovered_phis(high: &HighFunc) -> Vec<VarId> {
    let preds: HashMap<BlockId, &[BlockId]> =
        high.blocks.iter().map(|b| (b.id, b.preds.as_slice())).collect();
    let mut args: HashMap<VarId, HashSet<BlockId>> = HashMap::new();
    for &(p, b, _) in &high.phi_args {
        args.entry(p).or_default().insert(b);
    }
    high.phi_blocks
        .iter()
        .filter(|(v, b)| {
            let have = args.get(v);
            preds.get(b).is_none_or(|ps| ps.iter().any(|p| have.is_none_or(|h| !h.contains(p))))
        })
        .map(|&(v, _)| v)
        .collect()
}

/// Along the low slice of `e` ([`sliceable`] to `w`): the variables it is
/// computed from, with what it reads of each, or drops — `joined` — and
/// the parts kept as they are (`kept`: extended sources, load addresses),
/// whose reads are ordinary. Under a packed convert (`lane`) the width is
/// the source lane's, not the destination's.
fn walk_slice(
    high: &HighFunc,
    e: ExprId,
    w: u16,
    lane: bool,
    depth: usize,
    joined: &mut Vec<(VarId, Need)>,
    kept: &mut Vec<ExprId>,
) {
    if expr_size(high, e) <= w || depth == 0 {
        kept.push(e);
        return;
    }
    match high.expr(e) {
        ExprKind::Var(v) => joined.push((*v, if lane { Need::Lane(w) } else { Need::Same })),
        ExprKind::Const { .. } => {}
        ExprKind::Load { addr, .. } => kept.push(*addr),
        ExprKind::Op { code, args, .. } => match code {
            OpCode::IntZExt | OpCode::IntSExt if args.len() == 1 => {
                walk_slice(high, args[0], w, lane, depth - 1, joined, kept);
            }
            // The upper part is dropped with the `Piece`.
            OpCode::Piece if args.len() == 2 => {
                let mut dropped = Vec::new();
                vars_in(high, args[0], &mut dropped);
                joined.extend(dropped.into_iter().map(|v| (v, Need::Dropped)));
                walk_slice(high, args[1], w, lane, depth - 1, joined, kept);
            }
            // A packed convert reads its source's low lane.
            OpCode::Intrinsic(_) => {
                if let Some((_, bytes, src)) = packed_convert(high, e) {
                    walk_slice(high, src, bytes, true, depth - 1, joined, kept);
                }
            }
            _ => {
                for &a in args {
                    walk_slice(high, a, w, lane, depth - 1, joined, kept);
                }
            }
        },
    }
}

/// Every variable under `e`.
fn vars_in(high: &HighFunc, e: ExprId, out: &mut Vec<VarId>) {
    let mut stack = vec![e];
    let mut steps = 0usize;
    while let Some(e) = stack.pop() {
        steps += 1;
        if steps > MAX_NODES {
            return;
        }
        match high.expr(e) {
            ExprKind::Var(v) => out.push(*v),
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            ExprKind::Const { .. } => {}
        }
    }
}

/// What the function's statements and regions read.
pub(super) struct Uses {
    /// Every expression read other than an assignment's source.
    pub(super) roots: Vec<ExprId>,
    /// Call arguments and returned values: a whole vector variable there is
    /// a scalar lane.
    pub(super) scalar_roots: HashSet<ExprId>,
    /// Assignments (block, statement, destination, source), except `v = v`.
    pub(super) assigns: Vec<(usize, usize, VarId, ExprId)>,
}

pub(super) fn uses(high: &HighFunc, st: &Structured) -> Uses {
    let mut u = Uses { roots: Vec::new(), scalar_roots: HashSet::new(), assigns: Vec::new() };
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            match s {
                Stmt::Assign { dst, src, .. } => {
                    if !matches!(high.expr(*src), ExprKind::Var(x) if x == dst) {
                        u.assigns.push((bi, si, *dst, *src));
                    }
                }
                Stmt::Store { addr, val, .. } => u.roots.extend([*addr, *val]),
                Stmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(e) = target {
                        u.roots.push(*e);
                    }
                    u.roots.extend(args.iter().copied());
                    u.scalar_roots.extend(args.iter().copied());
                }
                Stmt::Branch { cond, .. } => u.roots.extend(*cond),
                Stmt::Return { val, .. } => {
                    u.roots.extend(*val);
                    u.scalar_roots.extend(*val);
                }
                Stmt::JumpInd { target, .. } => u.roots.push(*target),
            }
        }
    }
    for (e, scalar) in region_roots(st) {
        u.roots.push(e);
        if scalar {
            u.scalar_roots.insert(e);
        }
    }
    u
}

/// The expressions the structured regions read; `true`: a returned value.
pub(super) fn region_roots(st: &Structured) -> Vec<(ExprId, bool)> {
    let mut out = Vec::new();
    for r in &st.regions {
        match r {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                out.push((*cond, false));
            }
            Region::For { init, cond, step, .. } => {
                out.extend(init.map(|e| (e, false)));
                out.push((*cond, false));
                out.extend(step.map(|e| (e, false)));
            }
            Region::Switch { val, .. } => out.push((*val, false)),
            Region::Return { val: Some(e) } => out.push((*e, true)),
            Region::JumpInd { target } => out.push((*target, false)),
            _ => {}
        }
    }
    out
}

/// Every variable something live reads: the roots and returned values,
/// then the sources of assignments to variables already read and the
/// arguments of φs already read. An assignment nobody reads (the builder's
/// copies of a vector register into argument and φ variables) and a φ
/// nobody reads (`xmm0` merged with a call's clobber at a join) read
/// nothing that matters.
pub(super) fn live_vars(
    high: &HighFunc,
    roots: &[ExprId],
    assigns: &[(usize, usize, VarId, ExprId)],
    returned: &[VarId],
) -> Option<Vec<bool>> {
    let n = high.vars.len();
    let mut by_dst: HashMap<VarId, Vec<ExprId>> = HashMap::new();
    for &(_, _, d, e) in assigns {
        by_dst.entry(d).or_default().push(e);
    }
    let mut phi_of: HashMap<VarId, Vec<VarId>> = HashMap::new();
    for &(p, _, a) in &high.phi_args {
        phi_of.entry(p).or_default().push(a);
    }
    let mut live = vec![false; n];
    let mut seen = HashSet::new();
    let mut stack = roots.to_vec();
    let mut vars: Vec<VarId> = returned.to_vec();
    loop {
        while let Some(e) = stack.pop() {
            if seen.len() >= MAX_NODES {
                return None;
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
        if live.get(v.index()).copied().unwrap_or(true) {
            continue;
        }
        live[v.index()] = true;
        if let Some(srcs) = by_dst.get(&v) {
            stack.extend(srcs.iter().copied());
        }
        if let Some(args) = phi_of.get(&v) {
            vars.extend(args.iter().copied());
        }
    }
    Some(live)
}
