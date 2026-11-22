//! Same-block evidence for immutable upper-word snapshots. (The low word of
//! an x86 64-by-32 division is narrowed earlier, for any operands extended
//! as the division reads them, by `lanes::divide`.)
use super::*;

#[derive(Clone, Copy)]
struct Definition {
    block: usize,
    position: usize,
    source: ExprId,
}
#[derive(Clone, Copy)]
struct At {
    block: usize,
    position: usize,
}

struct Evidence {
    definitions: Vec<Option<Definition>>,
    counts: Vec<u32>,
    entries: Vec<bool>,
}

pub(super) fn project(high: &mut HighFunc, budget: &mut u32) {
    let mut evidence = Evidence {
        definitions: vec![None; high.vars.len()],
        counts: vec![0; high.vars.len()],
        entries: vec![false; high.vars.len()],
    };
    for &(var, _) in &high.entry_values {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        if let Some(entry) = evidence.entries.get_mut(var.index()) {
            *entry = true;
        }
    }
    for (block, b) in high.blocks.iter().enumerate() {
        for (position, stmt) in b.stmts.iter().enumerate() {
            if *budget == 0 {
                return;
            }
            *budget -= 1;
            match stmt {
                Stmt::Assign { dst, src, .. } => {
                    if let Some(count) = evidence.counts.get_mut(dst.index()) {
                        *count += 1;
                    }
                    if let Some(definition) = evidence.definitions.get_mut(dst.index()) {
                        *definition = Some(Definition { block, position, source: *src });
                    }
                }
                Stmt::Call { ret: Some(dst), .. } => {
                    if let Some(count) = evidence.counts.get_mut(dst.index()) {
                        *count += 1;
                    }
                }
                _ => {}
            }
        }
    }
    // Calls and their implicit clobbers are outside this deliberately local proof.
    for block in 0..high.blocks.len() {
        if high.blocks[block].stmts.iter().any(|s| matches!(s, Stmt::Call { .. })) {
            continue;
        }
        for position in 0..high.blocks[block].stmts.len() {
            let root = match high.blocks[block].stmts[position] {
                Stmt::Assign { src, .. } => src,
                Stmt::Store { val, .. } => val,
                _ => continue,
            };
            let rewritten = rewrite(high, root, At { block, position }, &evidence, 0, budget);
            match &mut high.blocks[block].stmts[position] {
                Stmt::Assign { src, .. } => *src = rewritten,
                Stmt::Store { val, .. } => *val = rewritten,
                _ => {}
            }
        }
    }
}

fn step(depth: u16, budget: &mut u32) -> bool {
    if depth >= 128 || *budget == 0 {
        return false;
    }
    *budget -= 1;
    true
}

impl Evidence {
    fn definition(&self, high: &HighFunc, v: VarId, at: At) -> Option<(ExprId, At)> {
        if self.counts.get(v.index()) != Some(&1) || high.phi.get(v.index()) == Some(&true) {
            return None;
        }
        let d = self.definitions.get(v.index()).copied().flatten()?;
        (d.block == at.block && d.position < at.position)
            .then_some((d.source, At { block: d.block, position: d.position }))
    }
}

/// Availability is stronger than purity: undefined Scratch reads must not
/// disappear through x^x. Loads are allowed only in retained snapshot values.
fn available(
    high: &HighFunc,
    e: ExprId,
    at: At,
    proof: &Evidence,
    loads: bool,
    depth: u16,
    budget: &mut u32,
) -> bool {
    if !step(depth, budget) {
        return false;
    }
    match high.expr(e) {
        ExprKind::Const { size, .. } => matches!(size, 1 | 2 | 4 | 8),
        ExprKind::Var(v) => {
            if let Some((source, before)) = proof.definition(high, *v, at) {
                available(high, source, before, proof, loads, depth + 1, budget)
            } else {
                proof.counts.get(v.index()) == Some(&0)
                    && high.phi.get(v.index()) != Some(&true)
                    && (high
                        .vars
                        .get(v.index())
                        .is_some_and(|var| matches!(var.origin, VarOrigin::Param { .. }))
                        || proof.entries.get(v.index()) == Some(&true))
            }
        }
        ExprKind::Load { addr, .. } => {
            loads && available(high, *addr, at, proof, loads, depth + 1, budget)
        }
        ExprKind::Op { code, args, size } => {
            !matches!(code, OpCode::IntDiv | OpCode::IntSDiv | OpCode::IntRem | OpCode::IntSRem)
                && !semantic::needs_boundary(high, *code, args, *size)
                && args.iter().all(|&a| available(high, a, at, proof, loads, depth + 1, budget))
        }
    }
}

fn rewrite(
    high: &mut HighFunc,
    e: ExprId,
    at: At,
    proof: &Evidence,
    depth: u16,
    budget: &mut u32,
) -> ExprId {
    if !step(depth, budget) {
        return e;
    }
    let ExprKind::Op { code, args, size } = high.expr(e).clone() else { return e };
    if code == OpCode::SubPiece
        && size == 4
        && !semantic::needs_boundary(high, code, &args, size)
        && semantic::subpiece_offset(high, &args) == Some(4)
        && let ExprKind::Var(snapshot) = high.expr(args[0])
        && let Some((source, before)) = proof.definition(high, *snapshot, at)
        && identities::pure(high, source)
        && available(high, source, before, proof, true, depth + 1, budget)
    {
        let direct: smallvec::SmallVec<[ExprId; 2]> = [source, args[1]].into_iter().collect();
        if upper_word(high, &direct, size).is_some() {
            // Retain operand Vars: a prior Load remains a snapshot, never a
            // replayed memory access. Every definition is globally unique and
            // precedes the product definition in this same call-free block.
            return high.intern(ExprKind::Op { code, args: direct, size });
        }
    }
    let rewritten: smallvec::SmallVec<[ExprId; 2]> =
        args.iter().map(|&a| rewrite(high, a, at, proof, depth + 1, budget)).collect();
    if rewritten == args { e } else { high.intern(ExprKind::Op { code, args: rewritten, size }) }
}
