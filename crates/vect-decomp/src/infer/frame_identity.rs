//! Proof for immutable entry homes; uncertainty retains the current address.
use super::*;

const SCAN_BUDGET: usize = 200_000;

#[derive(Clone, Copy)]
struct Home {
    index: usize,
    width: u16,
    statement: usize,
}

pub(super) fn prove(high: &HighFunc, aliases: &ParamAliases) -> HashMap<i64, (usize, u16)> {
    let Some(entry) = high.entry.and_then(|id| high.block(id)) else {
        return HashMap::new();
    };
    if !entry.preds.is_empty() || !reachable_from_entry(high, entry.id) {
        return HashMap::new();
    }
    let mut homes = BTreeMap::new();
    let mut writes = Vec::new();
    let statement_count: usize = high.blocks.iter().map(|b| b.stmts.len()).sum();
    if statement_count > SCAN_BUDGET {
        return HashMap::new();
    }
    for b in &high.blocks {
        for (si, stmt) in b.stmts.iter().enumerate() {
            match stmt {
                Stmt::Call { .. } | Stmt::Store { class: AliasClass::Unknown, .. } => {
                    return HashMap::new();
                }
                Stmt::Store { class: AliasClass::Frame { offset }, size, val, .. } => {
                    writes.push((*offset, *size, b.id, si));
                    if b.id == entry.id
                        && *size != 0
                        && expr_width(high, *val) == *size
                        && let Some((index, 0)) = peel_param(high, *val, aliases)
                    {
                        homes.insert(*offset, Home { index, width: *size, statement: si });
                    }
                }
                _ => {}
            }
        }
    }
    if homes.is_empty()
        || homes.len().saturating_mul(statement_count.saturating_add(high.vars.len())) > SCAN_BUDGET
    {
        return HashMap::new();
    }
    homes.retain(|&offset, home| {
        writes.iter().all(|&(other, width, block, si)| {
            !overlaps(offset, home.width, other, width)
                || (other == offset
                    && width == home.width
                    && block == entry.id
                    && si == home.statement)
        })
    });
    // Frame-origin variables share a printed storage name. Their assignments
    // must only reload that same immutable home; phi/call/other writes poison it.
    for v in &high.vars {
        if let VarOrigin::Frame { offset } = v.origin
            && high.phi.get(v.id.index()).copied().unwrap_or(false)
        {
            invalidate(&mut homes, offset, hint_size(v.hint));
        }
    }
    for b in &high.blocks {
        for stmt in &b.stmts {
            if let Stmt::Assign { dst, src, .. } = stmt
                && let VarOrigin::Frame { offset } = high.vars[dst.index()].origin
            {
                let width = hint_size(high.vars[dst.index()].hint);
                let reload = load(high, *src) == Some((offset, width));
                let self_copy = expr_param_var(high, *src) == Some(*dst);
                if !reload && !self_copy {
                    invalidate(&mut homes, offset, width);
                }
            }
        }
    }
    let mut remaining = SCAN_BUDGET;
    for (si, stmt) in entry.stmts.iter().enumerate() {
        let roots: Vec<_> = match stmt {
            Stmt::Assign { src, .. } => vec![*src],
            Stmt::Store { addr, val, .. } => vec![*addr, *val],
            Stmt::Branch { cond, .. } => cond.iter().copied().collect(),
            Stmt::Return { val, .. } => val.iter().copied().collect(),
            Stmt::JumpInd { target, .. } => vec![*target],
            Stmt::Call { .. } => return HashMap::new(),
        };
        if !check_reads(high, roots, si, &mut homes, &mut remaining) {
            return HashMap::new();
        }
    }
    homes.into_iter().map(|(offset, h)| (offset, (h.index, h.width))).collect()
}

pub(super) fn reachable_from_entry(high: &HighFunc, entry: vect_ir::BlockId) -> bool {
    let blocks: HashMap<_, _> = high.blocks.iter().map(|b| (b.id, b)).collect();
    if blocks.len() != high.blocks.len() || blocks.len() > SCAN_BUDGET {
        return false;
    }
    let mut seen = HashSet::new();
    let mut work = vec![entry];
    let mut remaining = SCAN_BUDGET;
    while let Some(id) = work.pop() {
        if !seen.insert(id) {
            continue;
        }
        let Some(block) = blocks.get(&id) else { return false };
        for &succ in &block.succs {
            if succ == entry || remaining == 0 {
                return false;
            }
            remaining -= 1;
            work.push(succ);
        }
    }
    seen.len() == blocks.len()
}

fn check_reads(
    high: &HighFunc,
    mut work: Vec<ExprId>,
    statement: usize,
    homes: &mut BTreeMap<i64, Home>,
    remaining: &mut usize,
) -> bool {
    let mut seen = HashSet::new();
    while let Some(e) = work.pop() {
        let cost = homes.len().max(1);
        if *remaining < cost {
            return false;
        }
        *remaining -= cost;
        if !seen.insert(e) {
            continue;
        }
        let Some(expr) = high.exprs.get(e.index()) else { return false };
        match expr {
            ExprKind::Load { addr, class, size } => {
                if let AliasClass::Frame { offset } = class {
                    invalidate_early(homes, *offset, *size, statement);
                }
                work.push(*addr);
            }
            ExprKind::Var(v) => {
                let Some(v) = high.vars.get(v.index()) else { return false };
                if let VarOrigin::Frame { offset } = v.origin {
                    invalidate_early(homes, offset, hint_size(v.hint), statement);
                }
            }
            ExprKind::Op { args, .. } => work.extend(args.iter().copied()),
            ExprKind::Const { .. } => {}
        }
    }
    true
}

fn overlaps(a: i64, aw: u16, b: i64, bw: u16) -> bool {
    let (a, b) = (i128::from(a), i128::from(b));
    a < b + i128::from(bw) && b < a + i128::from(aw)
}

fn invalidate(homes: &mut BTreeMap<i64, Home>, offset: i64, width: u16) {
    homes.retain(|&base, h| !overlaps(base, h.width, offset, width));
}

fn invalidate_early(homes: &mut BTreeMap<i64, Home>, offset: i64, width: u16, si: usize) {
    homes.retain(|&base, h| si > h.statement || !overlaps(base, h.width, offset, width));
}

/// Peel only wrappers preserving every bit of the stored address.
pub(super) fn load(high: &HighFunc, mut e: ExprId) -> Option<(i64, u16)> {
    for _ in 0..MAX_CHAIN {
        match high.exprs.get(e.index())? {
            ExprKind::Load { class: AliasClass::Frame { offset }, size, .. } => {
                return Some((*offset, *size));
            }
            ExprKind::Op {
                code: OpCode::Copy | OpCode::SubPiece | OpCode::IntZExt | OpCode::IntSExt,
                args,
                ..
            } if preserves_width(high, e, args) => e = args[0],
            _ => return None,
        }
    }
    None
}
