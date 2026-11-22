//! Variables whose single definition dominates every read.
//!
//! [`super::divide`] reads an operand variable's value off its definition.
//! That is the value at a read only if the definition runs before it on
//! every path: in the same block at an earlier statement, or in a block
//! that strictly dominates the reading one. High built from SSA has this
//! shape; a read before the definition (or in a block the entry does not
//! reach) disqualifies the variable.
use super::*;
use petgraph::algo::dominators::simple_fast;
use petgraph::graph::DiGraph;

/// For each variable assigned exactly once — not a φ, an entry value or a
/// call result — whose definition dominates its reads: the source of that
/// assignment.
pub(super) fn dominating_defs(high: &HighFunc) -> Vec<Option<ExprId>> {
    let n = high.vars.len();
    let mut count = vec![0u32; n];
    let mut def: Vec<Option<(usize, usize, ExprId)>> = vec![None; n];
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            match s {
                Stmt::Assign { dst, src, .. } if dst.index() < n => {
                    count[dst.index()] += 1;
                    def[dst.index()] = Some((bi, si, *src));
                }
                Stmt::Call { ret: Some(r), .. } if r.index() < n => count[r.index()] += 2,
                _ => {}
            }
        }
    }
    for &(v, _) in high.entry_values.iter().chain(&high.call_values) {
        if let Some(c) = count.get_mut(v.index()) {
            *c += 2;
        }
    }
    let mut out: Vec<Option<(usize, usize, ExprId)>> = (0..n)
        .map(|i| def[i].filter(|_| count[i] == 1 && !high.phi.get(i).copied().unwrap_or(false)))
        .collect();
    let dominates = dominance(high);
    let mut nodes = 0usize;
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            let mut stack = stmt_exprs(s);
            let mut seen = HashSet::new();
            while let Some(e) = stack.pop() {
                nodes += 1;
                if nodes > MAX_NODES {
                    return vec![None; n];
                }
                if !seen.insert(e) {
                    continue;
                }
                match high.expr(e) {
                    ExprKind::Var(v) => {
                        let Some(slot) = out.get_mut(v.index()) else { continue };
                        if let Some((db, ds, _)) = *slot {
                            let before = if db == bi { ds < si } else { dominates(db, bi) };
                            if !before {
                                *slot = None;
                            }
                        }
                    }
                    ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                    ExprKind::Load { addr, .. } => stack.push(*addr),
                    ExprKind::Const { .. } => {}
                }
            }
        }
    }
    out.into_iter().map(|d| d.map(|(_, _, src)| src)).collect()
}

/// The expressions a statement reads.
fn stmt_exprs(s: &Stmt) -> Vec<ExprId> {
    match s {
        Stmt::Assign { src, .. } => vec![*src],
        Stmt::Store { addr, val, .. } => vec![*addr, *val],
        Stmt::Call { target, args, .. } => {
            let mut v = args.clone();
            if let CallTarget::Indirect(e) = target {
                v.push(*e);
            }
            v
        }
        Stmt::Branch { cond, .. } => cond.iter().copied().collect(),
        Stmt::Return { val, .. } => val.iter().copied().collect(),
        Stmt::JumpInd { target, .. } => vec![*target],
    }
}

/// `dominates(a, b)`: block `a` strictly dominates block `b` (indices into
/// `high.blocks`); false for blocks the entry does not reach.
fn dominance(high: &HighFunc) -> impl Fn(usize, usize) -> bool {
    let mut g: DiGraph<usize, ()> = DiGraph::new();
    let nodes: Vec<_> = (0..high.blocks.len()).map(|i| g.add_node(i)).collect();
    let index: HashMap<BlockId, usize> =
        high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    for (i, b) in high.blocks.iter().enumerate() {
        for s in &b.succs {
            if let Some(&j) = index.get(s) {
                g.add_edge(nodes[i], nodes[j], ());
            }
        }
    }
    let entry = high.entry.and_then(|e| index.get(&e).copied());
    let doms = entry.map(|e| simple_fast(&g, nodes[e]));
    move |a: usize, b: usize| {
        let Some(doms) = &doms else { return false };
        if a == b {
            return false;
        }
        doms.dominators(nodes[b]).is_some_and(|mut it| it.any(|d| d == nodes[a]))
    }
}
