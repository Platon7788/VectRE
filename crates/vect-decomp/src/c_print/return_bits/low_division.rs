//! Same-block evidence for scalar division and immutable upper-word snapshots.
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

/// Expand only pure, uniquely defined, earlier snapshots in the same block.
fn expand(high: &HighFunc, e: ExprId, at: At, proof: &Evidence) -> Option<(ExprId, At)> {
    if let ExprKind::Var(v) = high.expr(e) {
        let (source, before) = proof.definition(high, *v, at)?;
        identities::pure(high, source).then_some((source, before))
    } else {
        Some((e, at))
    }
}

fn zero(
    high: &HighFunc,
    e: ExprId,
    at: At,
    proof: &Evidence,
    depth: u16,
    budget: &mut u32,
) -> bool {
    if !step(depth, budget) {
        return false;
    }
    if let ExprKind::Op { code, args, size } = high.expr(e)
        && (semantic::needs_boundary(high, *code, args, *size)
            || !available(high, e, at, proof, false, depth + 1, budget))
    {
        return false;
    }
    let Some((resolved, before)) = expand(high, e, at, proof) else { return false };
    if resolved != e {
        return zero(high, resolved, before, proof, depth + 1, budget);
    }
    match high.expr(e) {
        ExprKind::Const { value, size } => {
            matches!(size, 1 | 2 | 4 | 8) && const_in_width(*value, *size) == 0
        }
        ExprKind::Op { code, args, size }
            if identities::absorbed(high, *code, args, *size) == Some(0) =>
        {
            true
        }
        ExprKind::Op { code: OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt, args, .. }
            if args.len() == 1 =>
        {
            zero(high, args[0], at, proof, depth + 1, budget)
        }
        ExprKind::Op { code: OpCode::SubPiece, args, size: 4 }
            if semantic::subpiece_offset(high, args) == Some(0) =>
        {
            let Some((source, before)) = expand(high, args[0], at, proof) else { return false };
            if let ExprKind::Op { code: OpCode::Piece, args: pieces, size: 8 } = high.expr(source)
                && pieces.len() == 2
                && expr_size(high, pieces[0]) == 4
                && expr_size(high, pieces[1]) == 4
            {
                available(high, pieces[0], before, proof, false, depth + 1, budget)
                    && zero(high, pieces[1], before, proof, depth + 1, budget)
            } else {
                zero(high, source, before, proof, depth + 1, budget)
            }
        }
        _ => false,
    }
}

fn scalar(
    high: &mut HighFunc,
    e: ExprId,
    at: At,
    proof: &Evidence,
    depth: u16,
    budget: &mut u32,
) -> Option<ExprId> {
    if !step(depth, budget) {
        return None;
    }
    if let ExprKind::Op { code, args, size } = high.expr(e)
        && semantic::needs_boundary(high, *code, args, *size)
    {
        return None;
    }
    if expr_size(high, e) == 4 {
        return available(high, e, at, proof, true, depth + 1, budget).then_some(e);
    }
    if let Some(low) = low_word_of_widened(high, e, at, proof, depth, budget) {
        return Some(low);
    }
    let (resolved, before) = expand(high, e, at, proof)?;
    if resolved != e {
        return scalar(high, resolved, before, proof, depth + 1, budget);
    }
    match high.expr(e).clone() {
        ExprKind::Const { value, size: 8 } if value <= u64::from(u32::MAX) => {
            Some(high.intern(ExprKind::Const { value, size: 4 }))
        }
        ExprKind::Op { code: OpCode::IntZExt, args, size: 8 }
            if args.len() == 1 && expr_size(high, args[0]) == 4 =>
        {
            scalar(high, args[0], at, proof, depth + 1, budget)
        }
        ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => {
            scalar(high, args[0], at, proof, depth + 1, budget)
        }
        ExprKind::Op { code: OpCode::Piece, args, size: 8 }
            if args.len() == 2
                && expr_size(high, args[0]) == 4
                && expr_size(high, args[1]) == 4
                && zero(high, args[0], at, proof, depth + 1, budget) =>
        {
            scalar(high, args[1], at, proof, depth + 1, budget)
        }
        _ => None,
    }
}

/// A uniquely defined earlier 64-bit snapshot `v = zext(x)` or
/// `v = piece(0, x)` of a 32-bit `x` (impure: a load, which
/// [`expand`] must not replay): its scalar is `subpiece(v, 0)` — the
/// snapshot itself, read at its low word, no memory access repeated.
fn low_word_of_widened(
    high: &mut HighFunc,
    e: ExprId,
    at: At,
    proof: &Evidence,
    depth: u16,
    budget: &mut u32,
) -> Option<ExprId> {
    let ExprKind::Var(v) = *high.expr(e) else { return None };
    let (source, before) = proof.definition(high, v, at)?;
    if identities::pure(high, source) {
        return None; // [`expand`] takes the exact route.
    }
    let low = match high.expr(source).clone() {
        ExprKind::Op { code: OpCode::IntZExt, args, size: 8 }
            if args.len() == 1 && expr_size(high, args[0]) == 4 =>
        {
            args[0]
        }
        ExprKind::Op { code: OpCode::Piece, args, size: 8 }
            if args.len() == 2
                && expr_size(high, args[0]) == 4
                && expr_size(high, args[1]) == 4
                && zero(high, args[0], before, proof, depth + 1, budget) =>
        {
            args[1]
        }
        _ => return None,
    };
    if !available(high, low, before, proof, true, depth + 1, budget) {
        return None;
    }
    let offset = high.intern(ExprKind::Const { value: 0, size: 1 });
    Some(high.intern(ExprKind::Op {
        code: OpCode::SubPiece,
        args: [e, offset].into_iter().collect(),
        size: 4,
    }))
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
    if code == OpCode::SubPiece
        && size == 4
        && !semantic::needs_boundary(high, code, &args, size)
        && available(high, args[1], at, proof, false, depth + 1, budget)
        && semantic::subpiece_offset(high, &args) == Some(0)
        && let ExprKind::Op {
            code: operation @ (OpCode::IntDiv | OpCode::IntRem),
            args: operands,
            size: 8,
        } = high.expr(args[0]).clone()
        && operands.len() == 2
        && !semantic::needs_boundary(high, operation, &operands, 8)
        && let Some(dividend) = scalar(high, operands[0], at, proof, depth + 1, budget)
        && let Some(divisor) = scalar(high, operands[1], at, proof, depth + 1, budget)
    {
        // For nonzero uint32 divisors, both unsigned quotient and remainder
        // fit32. Zero retains the existing scalar domain; this is no fault proof.
        return high.intern(ExprKind::Op {
            code: operation,
            args: [dividend, divisor].into_iter().collect(),
            size: 4,
        });
    }
    let rewritten: smallvec::SmallVec<[ExprId; 2]> =
        args.iter().map(|&a| rewrite(high, a, at, proof, depth + 1, budget)).collect();
    if rewritten == args { e } else { high.intern(ExprKind::Op { code, args: rewritten, size }) }
}
