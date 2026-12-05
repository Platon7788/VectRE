//! The block of a jump table ([`Region::Switch`]'s `dispatch`).
//!
//! The machine runs it between the range check and the arm: it loads the
//! table's slot and jumps. That is not C, so the block is no leaf of the
//! tree. But the compiler also puts there what several arms need (`xor edi,
//! edi`, a parameter's reload). C has no place between the check and the
//! arm, so those assignments are printed before `switch`, which is the
//! machine's order only if
//! - the out-of-range path, where the machine does not run the block, does
//!   not read the variable;
//! - `switch (val)` does not read it either: the machine compared first;
//! - evaluating it out of range does nothing else: no load outside the
//!   frame, no division.
//!
//! Anything else the arms need is refused by name ([`DiagnosticKind::Refusal`]).
use super::*;

/// What each block reads before writing it and what it writes, as C prints
/// it, and every variable a block reads at all.
#[derive(Default)]
pub(super) struct Uses {
    blocks: HashMap<BlockId, BlockUse>,
    read: HashSet<VarId>,
}

#[derive(Default)]
struct BlockUse {
    reads: HashSet<VarId>,
    writes: HashSet<VarId>,
}

/// Bound on the blocks walked back from the table block to its range check.
const MAX_BACK: usize = 64;

pub(super) fn emit(p: &mut Printer, high: &HighFunc, d: BlockId, val: ExprId, indent: u32) {
    let Some(block) = high.block(d) else { return };
    let (keep, why) = plan(p, high, block, val);
    if let Some(why) = why {
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: block.start,
            message: format!("C emission: the block of a jump table {why}"),
        });
    }
    for i in keep {
        if let Stmt::Assign { dst, src, addr } = block.stmts[i] {
            emit_assign(p, high, dst, src, addr, indent);
        }
    }
}

/// The assignments to print before `switch (val)`, in order, and why they do
/// not say what the machine does, if they do not.
fn plan(
    p: &mut Printer,
    high: &HighFunc,
    block: &crate::high::HighBlock,
    val: ExprId,
) -> (Vec<usize>, Option<&'static str>) {
    if p.uses.is_none() {
        p.uses = Some(block_uses(p, high));
    }
    let uses = p.uses.as_ref().expect("just computed");
    let live = |v: VarId, from: &[BlockId]| live(high, uses, v, from);
    let abi = &p.abi;
    let outside = out_of_range(high, block.id);
    let mut selector = HashSet::new();
    mark_expr_print_vars(high, val, abi, &mut selector);

    let (mut keep, mut why) = (Vec::new(), None);
    // What the kept assignments read and what a later statement of the block
    // has written: the walk is backwards.
    let mut needed: HashSet<VarId> = HashSet::new();
    let mut written: HashSet<VarId> = HashSet::new();
    for (i, s) in block.stmts.iter().enumerate().rev() {
        match s {
            Stmt::Assign { dst, src, .. } => {
                if p.frame.elides_assign(high, *dst, *src, abi) || p.elided_vars.contains(dst) {
                    if traps::stack_assign_hides_trap(high, *src) {
                        why = Some("divides in an assignment C does not print");
                    }
                    continue;
                }
                let read = needed.remove(dst) || !written.contains(dst) && live(*dst, &block.succs);
                written.insert(*dst);
                if !read {
                    // A load nobody reads (the table's slot) loses no value.
                    if !quiet(high, *src, abi, true) {
                        why = Some("divides, and C drops it");
                    }
                    continue;
                }
                keep.push(i);
                mark_expr_print_vars(high, *src, abi, &mut needed);
                if selector.contains(dst) {
                    // Before `switch`, it would also select the wrong arm.
                    keep.pop();
                    why = Some("changes a variable the selector reads");
                } else if !quiet(high, *src, abi, false) {
                    why = Some("gives the arms a value it loads or divides for");
                } else if outside.as_ref().is_none_or(|o| live(*dst, o)) {
                    why = Some("changes a variable the out-of-range path reads");
                }
            }
            Stmt::Store { addr, size, class, .. } => {
                let unread = frame_slot(high, *addr, *class, abi)
                    .is_some_and(|k| !read_slot(p, high, &uses.read, k, i64::from(*size)));
                if !p.frame.elides_store(high, s, abi) && !unread {
                    why = Some("stores to memory");
                }
            }
            Stmt::Call { .. } => why = Some("calls a function"),
            Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. } => {}
        }
    }
    keep.reverse();
    (keep, why)
}

/// The successors of the range check that do not lead to `d`; `None` — not
/// found.
fn out_of_range(high: &HighFunc, d: BlockId) -> Option<Vec<BlockId>> {
    let mut out = Vec::new();
    let mut seen = HashSet::from([d]);
    let mut stack = vec![d];
    while let Some(x) = stack.pop() {
        if seen.len() > MAX_BACK {
            return None;
        }
        for b in high.block(x)?.preds.iter().filter_map(|&p| high.block(p)) {
            let before = out.len();
            out.extend(b.succs.iter().copied().filter(|&s| s != x));
            // A plain jump to the table block: the check is above it.
            if out.len() == before && seen.insert(b.id) {
                stack.push(b.id);
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// C reads `v` on some path from the start of `from` before writing it.
fn live(high: &HighFunc, uses: &Uses, v: VarId, from: &[BlockId]) -> bool {
    let mut stack = from.to_vec();
    let mut seen = HashSet::new();
    while let Some(b) = stack.pop() {
        if !seen.insert(b) {
            continue;
        }
        let Some(u) = uses.blocks.get(&b) else { continue };
        if u.reads.contains(&v) {
            return true;
        }
        if !u.writes.contains(&v)
            && let Some(block) = high.block(b)
        {
            stack.extend(block.succs.iter().copied());
        }
    }
    false
}

fn block_uses(p: &Printer, high: &HighFunc) -> Uses {
    let abi = &p.abi;
    let mut out = Uses::default();
    for b in &high.blocks {
        let mut u = BlockUse::default();
        for s in &b.stmts {
            let mut reads = HashSet::new();
            let mut write = None;
            match s {
                Stmt::Assign { dst, src, .. } => {
                    if p.frame.elides_assign(high, *dst, *src, abi) || p.elided_vars.contains(dst) {
                        continue;
                    }
                    mark_expr_print_vars(high, *src, abi, &mut reads);
                    write = Some(*dst);
                }
                Stmt::Call { target, args, ret, .. } => {
                    if let CallTarget::Indirect(e) | CallTarget::TailInd(e) = target {
                        mark_expr_print_vars(high, *e, abi, &mut reads);
                    }
                    for &a in args {
                        mark_expr_print_vars(high, a, abi, &mut reads);
                    }
                    write = *ret;
                }
                Stmt::Return { .. } => reads.extend(p.returns.get(&b.id).copied()),
                Stmt::Store { .. } | Stmt::Branch { .. } | Stmt::JumpInd { .. } => {
                    mark_stmt_print_vars(high, s, abi, &p.frame, &mut reads);
                }
            }
            out.read.extend(reads.iter().copied());
            u.reads.extend(reads.into_iter().filter(|v| !u.writes.contains(v)));
            u.writes.extend(write);
        }
        out.blocks.insert(b.id, u);
    }
    out
}

/// Evaluating `e` can neither fault nor be observed: no division, no load
/// outside the function's own frame unless `loads` allows it.
fn quiet(high: &HighFunc, e: ExprId, abi: &Abi, loads: bool) -> bool {
    let mut stack = vec![e];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
            ExprKind::Load { addr, class, .. } => {
                if loads {
                    stack.push(*addr);
                } else if frame_slot(high, *addr, *class, abi).is_none() {
                    return false;
                }
            }
            ExprKind::Op { code, args, .. } => {
                let unknown = matches!(code, OpCode::Intrinsic(_))
                    && !crate::precision::computes_float(*code);
                if unknown || high.may_trap_expr(e) {
                    return false;
                }
                stack.extend(args.iter().copied());
            }
        }
    }
    true
}

/// C may read a byte of the frame slot `[off, off + size)`: by name, with an
/// unknown index, or through an address at or below it (an object lies above
/// its address and on one side of the return address). A load into a variable
/// outside `read` — the restore of a register C never uses — does not count.
fn read_slot(p: &Printer, high: &HighFunc, read: &HashSet<VarId>, off: i64, size: i64) -> bool {
    let abi = &p.abi;
    let end = off.saturating_add(size);
    let low = if off < 0 { i64::MIN } else { 0 };
    if p.frame.taken.range(low..end).next().is_some() || !high.indexed_loads.is_empty() {
        return true;
    }
    let mut roots = Vec::new();
    for s in high.blocks.iter().flat_map(|b| &b.stmts) {
        match s {
            Stmt::Assign { dst, src, .. } => {
                if read.contains(dst) && !p.frame.elides_assign(high, *dst, *src, abi) {
                    roots.push(*src);
                }
            }
            Stmt::Store { addr, val, .. } => {
                if !p.frame.elides_store(high, s, abi) {
                    roots.extend([*addr, *val]);
                }
            }
            Stmt::Call { target, args, .. } => {
                if let CallTarget::Indirect(e) | CallTarget::TailInd(e) = target {
                    roots.push(*e);
                }
                roots.extend(args.iter().copied());
            }
            Stmt::Branch { cond: Some(e), .. } | Stmt::JumpInd { target: e, .. } => roots.push(*e),
            Stmt::Branch { cond: None, .. } | Stmt::Return { .. } => {}
        }
    }
    let mut seen = HashSet::new();
    while let Some(e) = roots.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Load { addr, size, class } => {
                if frame_slot(high, *addr, *class, abi)
                    .is_some_and(|k| k < end && off < k.saturating_add(i64::from(*size)))
                {
                    return true;
                }
                roots.push(*addr);
            }
            ExprKind::Op { args, .. } => roots.extend(args.iter().copied()),
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
        }
    }
    false
}
