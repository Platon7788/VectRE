//! High control transfers.
use super::*;

impl Builder<'_> {
    pub(super) fn emit_branch(&mut self, bi: usize, op: &SsaOp) {
        // BranchInd — свой оператор, не `Return` (RV-G, ревью 8): выход из
        // SSA иначе считал блок таблицы `switch` возвратом (копии
        // `ret = rax`). eval_high идёт по цели, если это начало преемника в
        // succs; иначе Left. Branch { taken: self } при пустых succs
        // зацикливался.
        if op.code == OpCode::BranchInd {
            let target = match op.inputs.first() {
                Some(o) => self.intern_operand(o),
                None => self.intern(ExprKind::Const { value: 0, size: self.abi.ptr }),
            };
            self.blocks[bi].stmts.push(Stmt::JumpInd { target, addr: op.addr });
            return;
        }
        let target = match op.inputs.first() {
            Some(Operand::Const { value, .. }) => *value,
            _ => self.ssa.blocks[bi].end,
        };
        let taken_id = self.ssa.blocks.iter().find(|b| b.start == target).map(|b| b.id);
        let fall = self.ssa.blocks[bi].succs.iter().copied().find(|&s| Some(s) != taken_id);
        let cond = if op.code == OpCode::CBranch {
            op.inputs.get(1).map(|o| self.intern_operand(o))
        } else {
            None
        };
        match taken_id {
            Some(id) => self.blocks[bi].stmts.push(Stmt::Branch {
                cond,
                taken: id,
                fall,
                leave: None,
                addr: op.addr,
            }),
            // Прямой `jmp` на адрес вне блоков — уход `leave`, как у условного
            // перехода, не `Return` (RV-G): выход из SSA ставил в такой блок
            // значение возврата, печать — `return <адрес>;`, а на адрес конца
            // функции исполнитель уходил `Left`, где SSA даёт `Exit`. Константа
            // адреса — в арене: дерево строит по ней `JumpInd`.
            None if cond.is_none() => {
                if let Some(o) = op.inputs.first() {
                    self.intern_operand(o);
                }
                self.blocks[bi].stmts.push(Stmt::Branch {
                    cond: None,
                    taken: self.ssa.blocks[bi].id,
                    fall: None,
                    leave: Some(target),
                    addr: op.addr,
                });
            }
            None => self.blocks[bi].stmts.push(Stmt::Branch {
                cond,
                taken: self.ssa.blocks[bi].id,
                fall,
                leave: Some(target),
                addr: op.addr,
            }),
        }
    }
}
