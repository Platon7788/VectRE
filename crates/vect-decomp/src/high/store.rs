//! High stores, with a proven local-overwrite fallback.
use super::*;

impl Builder<'_> {
    pub(super) fn emit_store(&mut self, bi: usize, oi: usize, op: &SsaOp) {
        match crate::frame_dead::overwritten(self.ssa, self.frame, bi, oi, &mut self.meter) {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                self.budget_noted = true;
                self.diagnostics.push(Diagnostic {
                    kind: DiagnosticKind::BudgetExhausted,
                    addr: self.ssa.entry_addr,
                    message: e.to_string(),
                });
                return;
            }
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
        self.blocks[bi].stmts.push(Stmt::Store { addr, val, size, class, addr_insn: op.addr });
    }
}
