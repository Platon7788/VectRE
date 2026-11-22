//! A dead assignment whose value divides ([`Effect::Traps`]) goes only when
//! an equal division stays.
//!
//! x86 `div` traps on a zero divisor; one instruction yields quotient and
//! remainder, and the code usually reads only one of them. The other is a
//! dead assignment whose division traps exactly when the read one does
//! ([`same_trap`]). It may go when a kept instruction of the same block
//! evaluates that division at the same point of the effects: earlier, with
//! no call and no write of an operand's class between (the operands hold
//! the same values), or later, with only assignments and copies between
//! and no read that may fault — outside the frame — there or in the kept
//! instruction, which may be a store or a call evaluating the division in
//! its operands (the trap is not moved past a store, a call or a fault). A removed instruction never
//! covers another: two dead twins keep the first of them ([`Cx::dce`]).
use super::*;
use crate::high::division::{SAME_DEPTH, divisions, reads_memory, same_trap};

/// Rounds of [`Cx::dce`] that pin one uncovered division per block; past
/// them every uncovered one is pinned at once.
pub(super) const TRAP_ROUNDS: usize = 16;

/// Upper bound on the variables an operand tree may name.
const MAX_OPERAND_VARS: usize = 64;

impl<'a> Cx<'a> {
    /// Removed instructions (`keep` false) whose division no kept one
    /// covers: the first per block, or all with `all`.
    pub(super) fn uncovered_traps(&self, keeps: &[Vec<bool>], all: bool) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        for (b, keep) in keeps.iter().enumerate() {
            for (k, &kept) in keep.iter().enumerate() {
                if !kept && !self.trap_covered(b, k, keep) {
                    out.push((b, k));
                    if !all {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Every division instruction `k` of block `b` may trap on is evaluated
    /// by a kept instruction ([`Self::division_covered`]); `true` for one
    /// without such divisions.
    fn trap_covered(&self, b: usize, k: usize, keep: &[bool]) -> bool {
        let Ins::Stmt(si) = self.code[b][k] else { return true };
        let Stmt::Assign { src, .. } = &self.high.blocks[b].stmts[si as usize] else {
            return true;
        };
        if expr_effect(self.high, *src) != Effect::Traps {
            return true;
        }
        let mut traps = Vec::new();
        divisions(self.high, *src, true, &mut traps).is_some()
            && traps.iter().all(|&d| self.division_covered(b, k, d, keep))
    }

    /// A kept instruction of block `b` evaluates a division that traps with
    /// `d` (of instruction `k`) at the same point (module docs).
    fn division_covered(&self, b: usize, k: usize, d: ExprId, keep: &[bool]) -> bool {
        let ExprKind::Op { args, .. } = self.high.expr(d) else { return false };
        if args.iter().any(|&a| reads_memory(self.high, a, SAME_DEPTH)) {
            return false;
        }
        let Some(classes) = self.operand_classes(args) else { return false };
        let writes = |ins: Ins| {
            self.ins_def(b, ins).is_some_and(|v| classes.contains(&self.find_ro(v).index()))
        };
        let code = &self.code[b];
        for j in (0..k).rev() {
            if !keep[j] {
                continue;
            }
            let ins = code[j];
            // `v = v / y` divides the old `v`; an instruction after it, the new.
            if writes(ins) || self.is_call(b, ins) {
                break;
            }
            if self.evaluates(b, ins, d) {
                return true;
            }
        }
        for (j, &ins) in code.iter().enumerate().skip(k + 1) {
            if !keep[j] {
                continue;
            }
            let Ins::Stmt(sj) = ins else {
                if writes(ins) {
                    break;
                }
                continue;
            };
            let s = &self.high.blocks[b].stmts[sj as usize];
            if stmt_exprs(s).iter().any(|&e| may_fault(self.high, e)) {
                break;
            }
            // A call evaluates its arguments before it runs: it covers by
            // them, and nothing after it does.
            if self.evaluates(b, ins, d) {
                return true;
            }
            if !matches!(s, Stmt::Assign { .. }) || writes(ins) {
                break;
            }
        }
        false
    }

    /// Classes of the variables `args` read; `None` past the bound.
    fn operand_classes(&self, args: &[ExprId]) -> Option<FxHashSet<usize>> {
        let mut stack: Vec<ExprId> = args.to_vec();
        let mut seen: FxHashSet<ExprId> = FxHashSet::default();
        let mut out = FxHashSet::default();
        while let Some(e) = stack.pop() {
            if !seen.insert(e) {
                continue;
            }
            match self.high.expr(e) {
                ExprKind::Var(v) => {
                    out.insert(self.find_ro(*v).index());
                    if out.len() > MAX_OPERAND_VARS {
                        return None;
                    }
                }
                ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                ExprKind::Load { addr, .. } => stack.push(*addr),
                ExprKind::Const { .. } => {}
            }
        }
        Some(out)
    }

    fn is_call(&self, b: usize, ins: Ins) -> bool {
        matches!(ins, Ins::Stmt(si) if matches!(self.high.blocks[b].stmts[si as usize], Stmt::Call { .. }))
    }

    /// Instruction `ins` evaluates, unconditionally and in what C prints, a
    /// division that traps with `d`.
    fn evaluates(&self, b: usize, ins: Ins, d: ExprId) -> bool {
        let Ins::Stmt(si) = ins else { return false };
        let s = &self.high.blocks[b].stmts[si as usize];
        if let Stmt::Assign { dst, .. } = s
            && self.is_sp_fp(&self.vars[dst.index()])
        {
            return false;
        }
        stmt_exprs(s).into_iter().any(|e| {
            let mut found = Vec::new();
            divisions(self.high, e, false, &mut found).is_some()
                && found.iter().any(|&f| same_trap(self.high, f, d))
        })
    }
}

/// `e` may fault otherwise than by a division: an intrinsic, or a load
/// outside the frame (a frame slot is the function's own stack, always
/// mapped); `true` past the bound.
fn may_fault(high: &HighFunc, e: ExprId) -> bool {
    let mut stack = vec![e];
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if seen.len() > 4096 {
            return true;
        }
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Load { class: crate::high::AliasClass::Frame { .. }, addr, .. } => {
                stack.push(*addr);
            }
            ExprKind::Load { .. } | ExprKind::Op { code: OpCode::Intrinsic(_), .. } => {
                return true;
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
        }
    }
    false
}

/// The expressions statement `s` evaluates in printed C (a `return` prints
/// the return variable, not its value expression).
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
        Stmt::JumpInd { target, .. } => vec![*target],
        Stmt::Return { .. } => Vec::new(),
    }
}
