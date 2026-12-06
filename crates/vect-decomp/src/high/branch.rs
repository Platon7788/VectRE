//! High control transfers.
use super::*;

fn tail_sp(frame: &Frame, addr: u64) -> Option<crate::frame::Rel> {
    frame.tails.iter().find(|&&(at, _)| at == addr).map(|&(_, sp)| sp)
}

fn tail_places(sig: &Signature, sp: crate::frame::Rel) -> Option<Vec<ArgPlace>> {
    sig.params
        .iter()
        .map(|p| match (p.loc, sp) {
            (ParamLoc::Reg(r), _) => Some(ArgPlace::Reg(r)),
            (ParamLoc::Stack { offset }, crate::frame::Rel::Known(sp)) => {
                Some(ArgPlace::Frame { offset: sp.checked_add(offset)?, size: p.size })
            }
            (ParamLoc::Stack { .. }, _) => None,
        })
        .collect()
}

/// Declared argument candidates for the use pass. A hypothesis may be
/// trimmed by the builder, but any candidate it can emit must be a read
/// before expressions are folded. Undeclared import inference cannot
/// reconstruct an outgoing stack store.
pub(super) fn declared_tail_places(
    ssa: &SsaFunc,
    frame: &Frame,
    callees: CalleeDeclarations<'_>,
    sites: &SiteCtx,
    block: &vect_ir::SsaBlock,
    op: &SsaOp,
) -> Option<Vec<ArgPlace>> {
    if !block.succs.is_empty() || (callees.direct.is_empty() && callees.imports.is_empty()) {
        return None;
    }
    let key = match (op.code, op.inputs.first()) {
        (OpCode::Branch, Some(Operand::Const { value, .. })) => CalleeKey::Direct(*value),
        (OpCode::BranchInd, _) => sites.callee_key(ssa, op)?,
        _ => return None,
    };
    let sp = tail_sp(frame, op.addr)?;
    let sig = callees.declaration(sites, key).flatten()?;
    if sig.confidence == Confidence::Unknown {
        return None;
    }
    tail_places(sig, sp)
}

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
            // `jmp [slot]` out of the function: an import tail call.
            if self.ssa.blocks[bi].succs.is_empty()
                && let Some(slot) = self.sites.callee_key(self.ssa, op)
                && let Some(call) = self.tail_call(bi, oi, op, slot, CallTarget::TailInd(target))
            {
                self.blocks[bi].stmts.push(call);
            }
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
                if let Some(call) =
                    self.tail_call(bi, oi, op, CalleeKey::Direct(target), CallTarget::Tail(target))
                {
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

    /// `jmp f` (or `jmp [slot]` of an import, keyed by its slot) at a frame
    /// tail, with a known signature: the call the jump
    /// makes, to print as `return f(args);` ([`CallTarget::Tail`]). Only when
    /// every parameter has a value at the jump (stack parameters use the
    /// jump's incoming-argument offsets) and
    /// the results agree (the function returns nothing, or both return an
    /// integer); otherwise the jump stays a transfer.
    fn tail_call(
        &mut self,
        bi: usize,
        oi: usize,
        op: &SsaOp,
        key: CalleeKey,
        call: CallTarget,
    ) -> Option<Stmt> {
        let tail_sp = tail_sp(self.frame, op.addr)?;
        let sig = match self.callees.declaration(&self.sites, key) {
            Some(Some(s)) if s.confidence != Confidence::Unknown => s.clone(),
            // A verified named import lacking a prototype can use the
            // tail ABI proof. An ordinary cell is not such an import.
            Some(None) => self.placed_at_jump(bi, oi)?,
            _ => return None,
        };
        match (self.self_sig.ret, sig.ret) {
            (None, _) => {}
            (Some(a), Some(b)) if a.kind == b.kind => {}
            _ => return None,
        }
        // A stack parameter is read at the target's incoming offsets — with
        // the SP at the jump known, those are this frame's slots.
        let mut places = tail_places(&sig, tail_sp)?;
        // A trailing hypothesis nothing puts in its register — or only a call's
        // leftover, as at a call ([`args::leftover_register`]) — is no argument.
        while let Some(&last) = places.last() {
            let own = matches!(last, ArgPlace::Reg(r) if self.sig_param_reg(r).is_some());
            let leftover =
                args::leftover_register(self.ssa, self.abi, &self.sites, bi, oi, last, own);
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
        // A store into the function's own argument slot that only feeds the
        // call (`lstop`: `mov [esp+8], "interrupted!"; jmp luaL_error`) prints
        // as its argument, not as a local of its own; High keeps it — the
        // slot is the caller's memory.
        let frame_places: Vec<(i64, u16)> = places
            .iter()
            .filter_map(|&p| match p {
                ArgPlace::Frame { offset, size } => Some((offset, size)),
                _ => None,
            })
            .collect();
        let folded = crate::frame_dead::tail_arg_stores(
            self.ssa,
            self.frame,
            &self.ssa.blocks[bi].ops,
            oi,
            &frame_places,
            self.escape_floor,
        );
        self.silent_stores.extend(folded);
        self.type_call(op.addr, Some(&sig), &places);
        Some(Stmt::Call { target: call, args, ret: None, addr: op.addr })
    }

    /// Whether the value at `place` before op `oi` is known: a reaching
    /// definition, or the function's own parameter passed on untouched.
    fn resolves(&mut self, bi: usize, oi: usize, place: ArgPlace) -> bool {
        self.placed(bi, oi, place) || self.passed_on_param(bi, oi, place).is_some()
    }

    /// The integer argument registers the function writes before the jump
    /// at `(bi, oi)` — the arguments of an undeclared import it tail-calls
    /// (`mov rcx, rdx; mov rdx, r9; jmp [realloc]`), as a caller site's
    /// placed registers are for a call. Contiguous from the first register
    /// (a gap would shift C's positional arguments); a register holding only
    /// another call's leftover is not written; no vector register written
    /// (its kind would be a guess). The function's own result passes through.
    ///
    /// Win64: with a register left over — with all four registers written a
    /// fifth argument could be on the stack too.
    ///
    /// x86: imports take their arguments on the stack, and at the jump those
    /// are the function's own incoming ones (a thunk `jmp [strstr]`): the
    /// import takes this function's own stack parameters, each as its slot
    /// holds it at the jump. Not when the function writes `ecx`/`edx` before
    /// the jump — the import might take them, which nothing shows.
    fn placed_at_jump(&mut self, bi: usize, oi: usize) -> Option<Signature> {
        if self.abi.bits != 64 {
            return self.x86_passed_through(bi, oi);
        }
        let block = self.ssa.blocks[bi].id;
        let written = |r: Varnode| {
            let roots = reaching_in(&self.sites, self.ssa, block, oi, r);
            let e = self.sites.register_evidence(self.ssa, self.abi, r, roots, None);
            // No direct-call return heuristic here. Neither incomplete
            // evidence nor conditional forwarding of this function's own
            // parameter certifies that this is a hole in the tail's ABI.
            let conditional = e.entry && e.leftover && self.sig_param_reg(r).is_some();
            if e.placed {
                Some(true)
            } else if e.incomplete || conditional {
                None
            } else {
                Some(false)
            }
        };
        let int = self.abi.reg_args(self.self_sig.convention);
        for &r in self.abi.float_args {
            if written(r)? {
                return None;
            }
        }
        let flags: Vec<bool> = int.iter().map(|&r| written(r)).collect::<Option<_>>()?;
        let count = flags.iter().rposition(|&w| w).map_or(0, |i| i + 1);
        if count == int.len() || flags[..count].iter().any(|&w| !w) {
            return None;
        }
        let mut sig = Signature::bottom(self.abi);
        for (index, &r) in int[..count].iter().enumerate() {
            sig.params.push(crate::signature::Param {
                index,
                loc: ParamLoc::Reg(r),
                kind: ValueKind::Int,
                size: r.size,
                confidence: Confidence::Hypothesis,
            });
        }
        sig.ret = self.self_sig.ret;
        sig.confidence = Confidence::Hypothesis;
        Some(sig)
    }

    /// x86: the signature of an undeclared import an x86 tail jump enters —
    /// this function's own stack parameters, when no register argument
    /// (`ecx`, `edx`) is written before the jump ([`Self::placed_at_jump`]).
    fn x86_passed_through(&mut self, bi: usize, oi: usize) -> Option<Signature> {
        if self.self_sig.confidence == Confidence::Unknown
            || self.self_sig.params.iter().any(|p| !matches!(p.loc, ParamLoc::Stack { .. }))
        {
            return None;
        }
        let block = self.ssa.blocks[bi].id;
        let written = self.abi.fastcall_args.iter().any(|&r| {
            reaching_in(&self.sites, self.ssa, block, oi, r)
                .iter()
                .any(|&v| matches!(self.ssa.values[v.index()].origin, Origin::Op | Origin::Phi))
        });
        if written {
            return None;
        }
        let mut sig = self.self_sig.clone();
        sig.out_params.clear();
        Some(sig)
    }
}
