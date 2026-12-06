//! Byte demand for partial PE32 integer-register writes materialized in High.
//!
//! Use a monotone union, not the width of one reader: a value can feed two
//! assignments, a loop φ, and a call at once. The result changes expressions
//! on the printable clone only. It never changes evaluation order, variable
//! storage, a read's address, or the signature that describes the function.
use super::*;
use crate::byte_mask::{Part, equal_width_part, whole};
use crate::signature::ParamLoc;

/// Bound the whole proof, including edges and the worklist, not just depth.
const MAX_STEPS: usize = 1 << 20;

#[derive(Clone, Copy)]
enum Node {
    Expr(ExprId),
    Var(VarId),
}

#[derive(Clone, Copy)]
enum Reads {
    None,
    Var(VarId),
    One(ExprId, Part),
    Two((ExprId, Part), (ExprId, Part)),
}

struct Proof<'a> {
    high: &'a HighFunc,
    widths: Vec<u16>,
    gp: Vec<bool>,
    reads: Vec<Reads>,
    defs: Vec<SmallVec<[ExprId; 1]>>,
    incoming: Vec<SmallVec<[(BlockId, VarId); 2]>>,
    exprs: Vec<u64>,
    vars: Vec<u64>,
    work: Vec<Node>,
    candidates: Vec<(ExprId, ExprId, u16)>,
    left: usize,
}

/// Return true only if there are edits from a complete proof.
pub(super) fn project_partial_gp(
    high: &mut HighFunc,
    st: &Structured,
    sig: &Signature,
    abi: &Abi,
    ret: Option<Varnode>,
    fallback: &BTreeSet<u64>,
) -> bool {
    let Some(edits) = prove(high, st, sig, abi, ret, fallback) else { return false };
    let changed = !edits.is_empty();
    for (e, lo, hi_size) in edits {
        // Keep the Piece's exact representation (including odd widths such
        // as a three-byte upper part). Only its pure old-register input goes.
        let size = expr_size(high, e);
        let zero = high.intern(ExprKind::Const { value: 0, size: hi_size });
        let z = high.intern(ExprKind::Op {
            code: OpCode::Piece,
            args: [zero, lo].into_iter().collect(),
            size,
        });
        high.copy_expr(e, z);
    }
    changed
}

fn prove(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    abi: &Abi,
    ret: Option<Varnode>,
    fallback: &BTreeSet<u64>,
) -> Option<Vec<(ExprId, ExprId, u16)>> {
    let (ne, nv) = (high.exprs.len(), high.vars.len());
    if ne.checked_add(nv)? > MAX_NODES {
        return None;
    }
    let left = MAX_STEPS.checked_sub(ne.checked_add(nv)?.checked_add(st.regions.len())?)?;
    if !high
        .exprs
        .iter()
        .any(|e| matches!(e, ExprKind::Op { code: OpCode::Piece, size: 4 | 8, .. }))
    {
        return Some(Vec::new());
    }
    let mut p = Proof {
        high,
        widths: (0..nv).map(|i| expr_var_size(high, VarId(i as u32))).collect(),
        gp: vec![false; nv],
        reads: vec![Reads::None; ne],
        defs: vec![SmallVec::new(); nv],
        incoming: vec![SmallVec::new(); nv],
        exprs: vec![0; ne],
        vars: vec![0; nv],
        work: Vec::new(),
        candidates: Vec::new(),
        left,
    };
    p.identify_gp()?;
    let (evaluated, opaque) = p.statements(st)?;
    p.scan(evaluated)?;
    if p.candidates.is_empty() {
        return Some(Vec::new());
    }
    let mut slots = fallback.clone();
    p.phis(&mut slots)?;
    // Implicit return sources need the whole register *before* GP storage
    // normalization. A missing SSA return value can read any last write of
    // this slot. The EDX half of EDX:EAX is composed in a later pass.
    if let Some(r) = ret {
        slots.insert(r.offset);
        if sig.ret.is_some_and(|r| r.kind == ValueKind::Int && r.size == 2 * abi.ptr)
            && let Some(hi) = abi.ret_hi
        {
            slots.insert(hi.offset);
        }
        p.spend(high.ret_values.len())?;
        for &(_, slot, v) in &high.ret_values {
            if slots.contains(&slot) {
                p.demand(Node::Var(v), u64::MAX)?;
            }
        }
    }
    p.spend(nv.checked_add(high.entry_values.len())?)?;
    for (i, v) in high.vars.iter().enumerate() {
        if (opaque && p.gp[i])
            || matches!(v.origin, VarOrigin::LiveOut { slot } if slots.contains(&slot))
        {
            p.demand(Node::Var(v.id), u64::MAX)?;
        }
    }
    for &(v, slot) in &high.entry_values {
        if slots.contains(&slot) {
            p.demand(Node::Var(v), u64::MAX)?;
        }
    }
    p.solve()?;
    Some(
        p.candidates
            .into_iter()
            .filter(|&(e, lo, _)| {
                let mask = p.exprs[e.index()];
                mask != 0 && mask & !whole(expr_size(high, lo)) == 0
            })
            .collect(),
    )
}

fn gp_slot(slot: u64) -> bool {
    slot < 128 && slot.is_multiple_of(8)
}

impl Proof<'_> {
    fn spend(&mut self, n: usize) -> Option<()> {
        self.left = self.left.checked_sub(n)?;
        Some(())
    }

    fn identify_gp(&mut self) -> Option<()> {
        self.spend(self.high.vars.len().checked_add(self.high.params.len())?)?;
        let params: HashSet<usize> = self
            .high
            .params
            .iter()
            .filter_map(|&(i, loc)| match loc {
                ParamLoc::Reg(r) if r.space == vect_ir::Space::Register && gp_slot(r.offset) => {
                    Some(i)
                }
                _ => None,
            })
            .collect();
        for (i, v) in self.high.vars.iter().enumerate() {
            self.gp[i] = match v.origin {
                VarOrigin::LiveOut { slot } => gp_slot(slot),
                VarOrigin::Param { index } => params.contains(&index),
                _ => false,
            };
        }
        Some(())
    }

    fn width(&self, n: Node) -> Option<u16> {
        let w = match n {
            Node::Var(v) => *self.widths.get(v.index())?,
            Node::Expr(e) => match self.high.exprs.get(e.index())? {
                ExprKind::Var(v) => *self.widths.get(v.index())?,
                ExprKind::Const { size, .. }
                | ExprKind::Op { size, .. }
                | ExprKind::Load { size, .. } => *size,
            },
        };
        (1..=64).contains(&w).then_some(w)
    }

    fn demand(&mut self, n: Node, mask: u64) -> Option<()> {
        let mask = mask & whole(self.width(n)?);
        let have = match n {
            Node::Expr(e) => &mut self.exprs[e.index()],
            Node::Var(v) => &mut self.vars[v.index()],
        };
        if mask & !*have != 0 {
            *have |= mask;
            self.work.push(n);
        }
        Some(())
    }

    /// Roots include explicit operands even when the corresponding C region
    /// is opaque; the region arena can also read expressions by itself.
    fn statements(&mut self, st: &Structured) -> Option<(Vec<ExprId>, bool)> {
        let mut evaluated = Vec::new();
        let mut opaque = st.regions.iter().any(|r| matches!(r, Region::JumpInd { .. }));
        self.spend(self.high.blocks.len())?;
        for b in &self.high.blocks {
            self.spend(b.stmts.len())?;
            for s in &b.stmts {
                if let Stmt::Call { args, .. } = s {
                    self.spend(args.len())?;
                }
                let mut root = |e, m| {
                    evaluated.push(e);
                    self.demand(Node::Expr(e), m)
                };
                match s {
                    Stmt::Assign { dst, src, .. } => {
                        let d = self.high.vars.get(dst.index())?;
                        evaluated.push(*src);
                        self.defs.get_mut(dst.index())?.push(*src);
                        // Frame variables can be observed through a memory
                        // alias rather than a Var read. Type/width changes
                        // not covered by this proof are full observations.
                        if matches!(d.origin, VarOrigin::Frame { .. })
                            || matches!(d.hint, TypeHint::Pointer { .. })
                            || self.width(Node::Var(*dst))? != self.width(Node::Expr(*src))?
                        {
                            self.demand(Node::Expr(*src), u64::MAX)?;
                        }
                    }
                    Stmt::Store { addr, val, size, .. } => {
                        root(*addr, u64::MAX)?;
                        let m = if matches!(size, 1 | 2 | 4 | 8) { whole(*size) } else { u64::MAX };
                        root(*val, m)?;
                    }
                    Stmt::Call { target, args, .. } => {
                        if let CallTarget::Indirect(e) | CallTarget::TailInd(e) = target {
                            root(*e, u64::MAX)?;
                        }
                        for &e in args {
                            root(e, u64::MAX)?;
                        }
                        // The post-call `call_values` are not inputs. But
                        // even a typed result does not prove that the argument
                        // list exhausts the registers the callee can read.
                        opaque = true;
                    }
                    Stmt::Branch { cond, leave, .. } => {
                        opaque |= leave.is_some();
                        if let Some(e) = cond {
                            root(*e, u64::MAX)?;
                        }
                    }
                    Stmt::Return { val, .. } => {
                        if let Some(e) = val {
                            root(*e, u64::MAX)?;
                        }
                    }
                    Stmt::JumpInd { target, .. } => {
                        root(*target, u64::MAX)?;
                        opaque |= b.succs.is_empty();
                    }
                }
            }
        }
        for (e, _) in group::region_roots(st) {
            evaluated.push(e);
            self.demand(Node::Expr(e), u64::MAX)?;
        }
        Some((evaluated, opaque))
    }

    fn scan(&mut self, mut todo: Vec<ExprId>) -> Option<()> {
        let mut seen = vec![false; self.reads.len()];
        while let Some(e) = todo.pop() {
            self.spend(1)?;
            if std::mem::replace(seen.get_mut(e.index())?, true) {
                continue;
            }
            self.width(Node::Expr(e))?;
            self.reads[e.index()] = match self.high.expr(e) {
                ExprKind::Const { .. } => Reads::None,
                ExprKind::Var(v) => Reads::Var(*v),
                ExprKind::Load { addr, .. } => {
                    // This address is an observation even if no byte of the
                    // loaded value survives. The Load itself is untouched.
                    todo.push(*addr);
                    self.demand(Node::Expr(*addr), u64::MAX)?;
                    Reads::None
                }
                ExprKind::Op { code, args, size } => {
                    self.spend(args.len())?;
                    todo.extend(args);
                    for &a in args {
                        self.width(Node::Expr(a))?;
                    }
                    if let Some(reads) = transfer(self.high, *code, args, *size) {
                        if let Some((lo, hi_size)) = self.old_upper(*code, args, *size) {
                            self.candidates.push((e, lo, hi_size));
                        }
                        reads
                    } else {
                        // Includes compares/flags, shifts, FP, division and
                        // intrinsics. No dependency hidden behind an unknown
                        // operation or a potentially observable trap is lost.
                        for &a in args {
                            self.demand(Node::Expr(a), u64::MAX)?;
                        }
                        Reads::None
                    }
                }
            };
        }
        Some(())
    }

    /// Only remove a literal slice of the old GP value. An effectful, nested
    /// or merely unrecognized upper producer is not a candidate.
    fn old_upper(&self, code: OpCode, args: &[ExprId], size: u16) -> Option<(ExprId, u16)> {
        let (OpCode::Piece, &[hi, lo], 4 | 8) = (code, args, size) else { return None };
        let width = expr_size(self.high, lo);
        if !matches!(width, 1 | 2) {
            return None;
        }
        let ExprKind::Op { code: OpCode::SubPiece, args, size: hi_size } = self.high.expr(hi)
        else {
            return None;
        };
        let &[src, k] = args.as_slice() else { return None };
        let ExprKind::Var(v) = self.high.exprs.get(src.index())? else { return None };
        self.high.exprs.get(k.index())?;
        (*self.gp.get(v.index())?
            && self.width(Node::Var(*v))? == size
            && semantic::subpiece_offset(self.high, args) == Some(u64::from(width))
            && !semantic::needs_boundary(self.high, OpCode::SubPiece, args, *hi_size))
        .then_some((lo, *hi_size))
    }

    fn phis(&mut self, slots: &mut BTreeSet<u64>) -> Option<()> {
        self.spend(self.high.phi_args.len().checked_add(self.high.phi_blocks.len())?)?;
        for &(dst, pred, src) in &self.high.phi_args {
            self.incoming.get_mut(dst.index())?.push((pred, src));
            self.width(Node::Var(src))?;
        }
        // Like out-of-SSA, use incoming edges inferred from successors, not
        // the advisory predecessor lists on the High blocks.
        let mut preds: HashMap<BlockId, HashSet<BlockId>> = HashMap::new();
        for b in &self.high.blocks {
            self.spend(b.succs.len().checked_add(1)?)?;
            preds.entry(b.id).or_default();
            for &succ in &b.succs {
                preds.entry(succ).or_default().insert(b.id);
            }
        }
        let mut blocks = HashMap::new();
        for &(v, b) in &self.high.phi_blocks {
            if blocks.insert(v, b).is_some() {
                return None;
            }
        }
        let entry = self.high.entry.or_else(|| self.high.blocks.first().map(|b| b.id));
        self.spend(self.high.vars.len())?;
        for (i, v) in self.high.vars.iter().enumerate() {
            if !self.high.phi.get(i).copied().unwrap_or(false) {
                if !self.incoming[i].is_empty() {
                    return None;
                }
                continue;
            }
            let rows = &self.incoming[i];
            let mut seen = HashSet::new();
            let exact = blocks
                .get(&v.id)
                .filter(|&&b| Some(b) != entry)
                .and_then(|b| preds.get(b))
                .is_some_and(|ps| {
                    !ps.is_empty()
                        && ps.len() == rows.len()
                        && rows.iter().all(|&(b, a)| {
                            ps.contains(&b)
                                && seen.insert(b)
                                && self.widths[a.index()] == self.widths[i]
                        })
                });
            if !exact {
                self.demand(Node::Var(v.id), u64::MAX)?;
                if let VarOrigin::LiveOut { slot } = v.origin {
                    slots.insert(slot);
                }
            }
        }
        Some(())
    }

    fn solve(&mut self) -> Option<()> {
        while let Some(n) = self.work.pop() {
            self.spend(1)?;
            match n {
                Node::Expr(e) => {
                    let m = self.exprs[e.index()];
                    let reads = self.reads[e.index()];
                    let mut read =
                        |(a, part): (ExprId, Part)| self.demand(Node::Expr(a), part.carry(m));
                    match reads {
                        Reads::None => {}
                        Reads::Var(v) => self.demand(Node::Var(v), m)?,
                        Reads::One(a, how) => read((a, how))?,
                        Reads::Two(a, b) => {
                            read(a)?;
                            read(b)?;
                        }
                    }
                }
                Node::Var(v) => {
                    let i = v.index();
                    let m = self.vars[i];
                    self.spend(self.defs[i].len().checked_add(self.incoming[i].len())?)?;
                    for j in 0..self.defs[i].len() {
                        let e = Node::Expr(self.defs[i][j]);
                        let need = if self.width(e)? == self.widths[i] { m } else { u64::MAX };
                        self.demand(e, need)?;
                    }
                    for j in 0..self.incoming[i].len() {
                        let a = self.incoming[i][j].1;
                        let need =
                            if self.widths[a.index()] == self.widths[i] { m } else { u64::MAX };
                        self.demand(Node::Var(a), need)?;
                    }
                }
            }
        }
        Some(())
    }
}

fn transfer(high: &HighFunc, code: OpCode, args: &[ExprId], size: u16) -> Option<Reads> {
    let width = |e| expr_size(high, e);
    let reads = match (code, args) {
        (OpCode::Copy, &[a]) if width(a) == size => Reads::One(a, Part::Same),
        (OpCode::IntZExt, &[a]) if width(a) <= size => Reads::One(a, Part::Same),
        (OpCode::IntSExt, &[a]) if width(a) <= size => Reads::One(a, Part::Sign(width(a))),
        (OpCode::SubPiece, &[a, _]) => {
            let k = semantic::subpiece_offset(high, args)?;
            if k.checked_add(u64::from(size))? > u64::from(width(a)) {
                return None;
            }
            Reads::One(a, Part::Slice(k))
        }
        (OpCode::Piece, &[hi, lo]) if width(hi).checked_add(width(lo))? == size => {
            let w = u64::from(width(lo));
            Reads::Two((hi, Part::High(w)), (lo, Part::Low(w)))
        }
        (_, &[a]) if width(a) == size => Reads::One(a, equal_width_part(code, 1)?),
        (_, &[a, b]) if width(a) == size && width(b) == size => {
            let part = equal_width_part(code, 2)?;
            Reads::Two((a, part), (b, part))
        }
        _ => return None,
    };
    (!semantic::needs_boundary(high, code, args, size)).then_some(reads)
}
