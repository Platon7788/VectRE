//! Reaching zero values within one straight-line High block only.
use super::*;

/// Fresh for every emitted leaf: no predecessor, loop or print-order facts.
#[derive(Default)]
pub(super) struct Zero16 {
    locals: HashSet<VarId>,
    registers: HashSet<VarId>,
}

impl Zero16 {
    pub(super) fn knows(&self, high: &HighFunc, value: ExprId) -> bool {
        match high.expr(value) {
            ExprKind::Const { value: 0, size: 16 } => true,
            ExprKind::Var(v) => self.locals.contains(v) || self.registers.contains(v),
            // In particular, do not truncate a wide expression to host u64.
            _ => false,
        }
    }

    pub(super) fn observe(&mut self, high: &HighFunc, stmt: &Stmt) {
        match stmt {
            Stmt::Assign { dst, src, .. } => {
                // Evaluate before killing dst: x = x keeps a proven value.
                // Frame aliases and unproven parameters are excluded. A live
                // register value needs an explicit definition, never its input.
                let zero = matches!(
                    high.vars[dst.index()].origin,
                    VarOrigin::Scratch | VarOrigin::LiveOut { .. }
                ) && matches!(
                    high.vars[dst.index()].hint,
                    TypeHint::Unknown { size: 16 }
                        | TypeHint::Unsigned { size: 16 }
                        | TypeHint::Signed { size: 16 }
                ) && self.knows(high, *src);
                if zero {
                    match high.vars[dst.index()].origin {
                        VarOrigin::Scratch => {
                            self.locals.insert(*dst);
                        }
                        VarOrigin::LiveOut { .. } => {
                            self.registers.insert(*dst);
                        }
                        _ => unreachable!(),
                    }
                } else {
                    self.forget(dst);
                }
            }
            Stmt::Call { ret, .. } => {
                // Do not infer a callee's register preservation from High's
                // chosen return destination. Scratch copies remain snapshots.
                // Separate sets avoid scanning every retained scratch value at
                // every call in a large block.
                self.registers.clear();
                if let Some(dst) = ret {
                    self.forget(dst);
                }
            }
            // A terminator must not leak facts into a malformed block suffix.
            s if s.is_terminator() => {
                self.locals.clear();
                self.registers.clear();
            }
            _ => {}
        }
    }

    fn forget(&mut self, dst: &VarId) {
        self.locals.remove(dst);
        self.registers.remove(dst);
    }
}
