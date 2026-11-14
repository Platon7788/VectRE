//! High control transfers.
use super::*;

impl Builder<'_> {
    pub(super) fn emit_branch(&mut self, bi: usize, oi: usize, op: &SsaOp) {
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
                if let Some(call) = self.tail_call(bi, oi, op, target) {
                    self.blocks[bi].stmts.push(call);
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

    /// `jmp f` at a frame tail, `f` with a known signature: the call the jump
    /// makes, to print as `return f(args);` ([`CallTarget::Tail`]). Only when
    /// every parameter is a register that holds a value at the jump (a stack
    /// parameter would be read at the jump's incoming-argument offsets) and
    /// the results agree (the function returns nothing, or both return an
    /// integer); otherwise the jump stays a transfer.
    fn tail_call(&mut self, bi: usize, oi: usize, op: &SsaOp, target: u64) -> Option<Stmt> {
        if !self.frame.tails.iter().any(|&(at, _)| at == op.addr) {
            return None;
        }
        let sig = self.sites.callee(self.callees, target)?.clone();
        if sig.confidence == Confidence::Unknown {
            return None;
        }
        match (self.self_sig.ret, sig.ret) {
            (None, _) => {}
            (Some(a), Some(b)) if a.kind == ValueKind::Int && b.kind == ValueKind::Int => {}
            _ => return None,
        }
        let mut places: Vec<ArgPlace> = sig
            .params
            .iter()
            .map(|p| match p.loc {
                ParamLoc::Reg(r) => Some(ArgPlace::Reg(r)),
                ParamLoc::Stack { .. } => None,
            })
            .collect::<Option<_>>()?;
        // A trailing hypothesis nothing puts in its register — or only a call's
        // leftover, as at a call ([`args::leftover_register`]) — is no argument.
        while let Some(&last) = places.last() {
            let leftover = args::leftover_register(self.ssa, self.abi, &self.sites, bi, oi, last);
            if sig.params[places.len() - 1].confidence != Confidence::Hypothesis
                || (self.resolves(bi, oi, last) && !leftover)
            {
                break;
            }
            places.pop();
        }
        if !places.iter().all(|&p| self.resolves(bi, oi, p)) {
            return None;
        }
        let args = places
            .iter()
            .map(|&place| {
                let (arg, _) = self.intern_place(bi, oi, place);
                self.register_word(place, arg)
            })
            .collect();
        Some(Stmt::Call { target: CallTarget::Tail(target), args, ret: None, addr: op.addr })
    }

    /// Whether the value at `place` before op `oi` is known: a reaching
    /// definition, or the function's own parameter passed on untouched.
    fn resolves(&mut self, bi: usize, oi: usize, place: ArgPlace) -> bool {
        args::operand_at_place(
            self.ssa,
            self.frame,
            self.abi,
            bi,
            oi,
            place,
            &self.sites,
            &mut self.meter,
        )
        .is_some()
            || self.passed_on_param(bi, oi, place).is_some()
    }
}
