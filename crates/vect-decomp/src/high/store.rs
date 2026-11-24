//! High stores, with a proven local-overwrite fallback.
use super::*;

impl Builder<'_> {
    pub(super) fn emit_store(&mut self, bi: usize, oi: usize, op: &SsaOp) {
        if crate::frame_dead::store_dead(
            self.ssa,
            self.frame,
            &self.ssa.blocks[bi].ops,
            oi,
            self.escape_floor,
        ) {
            return;
        }
        let dead = match crate::frame_dead::overwritten(
            self.ssa,
            self.frame,
            self.abi,
            bi,
            oi,
            self.escape_floor,
            &mut self.meter,
        ) {
            Ok(dead) => dead,
            // The proof ran out of budget: the store stays (conservative).
            // The meter is sticky, so `spend` meets the same exhaustion and
            // writes the one `BudgetExhausted` (DEC-21: only it does).
            Err(_) => {
                self.spend();
                false
            }
        };
        if dead {
            return;
        }
        let addr = op
            .inputs
            .first()
            .map(|o| self.intern_operand(o))
            .unwrap_or_else(|| self.intern(ExprKind::Const { value: 0, size: 0 }));
        let val = op
            .inputs
            .get(1)
            .map(|o| self.intern_operand(o))
            .unwrap_or_else(|| self.intern(ExprKind::Const { value: 0, size: 0 }));
        let size = match op.inputs.get(1) {
            Some(Operand::Value(v)) => self.ssa.values[v.index()].size,
            Some(Operand::Const { size, .. }) => *size,
            None => 0,
        };
        let class = alias_of(self.frame, op.inputs.first());
        if let Some(o) = self.indexed_object(op.inputs.first()) {
            self.indexed_stores.push((op.addr, o));
        }
        self.blocks[bi].stmts.push(Stmt::Store { addr, val, size, class, addr_insn: op.addr });
    }
}
