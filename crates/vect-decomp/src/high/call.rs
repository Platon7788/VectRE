//! High calls: arguments from the callee's signature or the call site, the
//! live argument registers, the result.
use super::*;

impl Builder<'_> {
    /// В блоке `bi` после определения `arg` (или во всём блоке, если `arg`
    /// определён не операцией этого блока) есть вызов, а `slot` —
    /// волатильный регистр: машина его портит.
    pub(super) fn call_clobbers_after(&self, bi: usize, arg: ValueId, slot: Varnode) -> bool {
        let abi = self.abi;
        if slot.offset == abi.sp.offset || abi.nonvolatile.iter().any(|n| n.offset == slot.offset) {
            return false;
        }
        let ops = &self.ssa.blocks[bi].ops;
        let from = ops.iter().position(|o| o.output == Some(arg)).map_or(0, |i| i + 1);
        ops[from..].iter().any(|o| {
            matches!(o.code, OpCode::Call | OpCode::CallInd)
                && !self.ssa.call_keeps.at(o.addr).iter().any(|k| k.offset == slot.offset)
        })
    }

    pub(super) fn emit_call(&mut self, bi: usize, oi: usize, op: &SsaOp) {
        let target = if op.code == OpCode::Call {
            match op.inputs.first() {
                Some(Operand::Const { value, .. }) => CallTarget::Direct(*value),
                Some(other) => CallTarget::Indirect(self.intern_operand(other)),
                None => CallTarget::Direct(0),
            }
        } else {
            match op.inputs.first() {
                Some(t) => CallTarget::Indirect(self.intern_operand(t)),
                None => CallTarget::Direct(0),
            }
        };
        let places = self.call_places(bi, oi, op);
        if let Some(sig) =
            self.sites.callee_key(self.ssa, op).and_then(|k| self.sites.callee(self.callees, k))
        {
            let writes = sig.out_params.iter().filter(|o| o.index < places.len());
            self.callee_writes.extend(writes.map(|o| (op.addr, o.index, o.size)));
        }
        let sig = self.sites.callee_key(self.ssa, op);
        let sig = sig.and_then(|k| self.sites.callee(self.callees, k)).cloned();
        self.type_call(op.addr, sig.as_ref(), &places);
        let marked: Vec<_> = places.iter().map(|p| self.intern_place(bi, oi, *p)).collect();
        let args: Vec<ExprId> = places
            .iter()
            .zip(&marked)
            .map(|(&place, &(arg, _))| self.register_word(place, arg))
            .collect();
        // Регистр аргумента жив на вызове: SSA пишет слот, даже если дерево
        // подставили в Call.args. Без Assign rdx = n-1 в ackermann не пишется.
        for ((place, &(src, resolved)), &arg) in places.iter().zip(marked.iter()).zip(&args) {
            if !resolved {
                continue;
            }
            let ArgPlace::Reg(slot) = *place else { continue };
            if slot.space != Space::Register || !is_gp_or_xmm(slot.offset) {
                continue;
            }
            // A vector register carries the scalar argument in its low lane
            // ([`Builder::register_word`]): the live value is that lane.
            let (src, slot) =
                if is_xmm(slot) { (arg, Varnode { size: 8, ..slot }) } else { (src, slot) };
            let dst = {
                let id = VarId(self.vars.len() as u32);
                self.vars.push(Var {
                    id,
                    name: format!("arg_{}", slot.offset),
                    hint: TypeHint::Unknown { size: slot.size },
                    origin: VarOrigin::LiveOut { slot: slot.offset },
                });
                self.phi.push(false);
                id
            };
            self.blocks[bi].stmts.push(Stmt::Assign { dst, src, addr: op.addr });
        }
        let ret = self.call_ret(op, &target);
        if let Some(hi) = self.wide_ret_hi(op) {
            self.emit_wide_call(bi, op.addr, target, args, ret, hi);
            return;
        }
        self.blocks[bi].stmts.push(Stmt::Call { target, args, ret, addr: op.addr });
        if let Some(dst) = ret {
            let src = self.intern(ExprKind::Var(dst));
            self.blocks[bi].stmts.push(Stmt::Assign { dst, src, addr: op.addr });
        }
    }

    /// Record what C must declare about a call ([`CallType`]).
    pub(super) fn type_call(&mut self, addr: u64, sig: Option<&Signature>, places: &[ArgPlace]) {
        let ret = match sig.map(|s| s.ret) {
            None => CallResult::Unknown,
            Some(None) => CallResult::Void,
            Some(Some(r)) => CallResult::Value(r.kind, r.size),
        };
        // x86: a stack argument the callee takes as a floating value.
        let declared = |i: usize| {
            sig.and_then(|s| s.params.get(i)).is_some_and(|q| q.kind == ValueKind::Float)
        };
        let double = |(i, place): (usize, &ArgPlace)| {
            matches!(place, ArgPlace::Reg(r) if r.space == Space::Register && is_xmm(*r))
                || (self.abi.bits == 32 && declared(i))
        };
        let doubles = places.iter().enumerate().take(64);
        let doubles = doubles.map(|(i, q)| u64::from(double((i, q))) << i).sum();
        let site = self.sites.frame_call(self.frame, addr);
        let freed = |end| passing::freed_by_caller(self.ssa, self.frame, &self.sites, addr, end);
        let passing = Passing::at_call(self.abi, sig, site, places, freed);
        if ret != CallResult::Unknown || doubles != 0 || passing != Passing::default() {
            self.call_types.push(CallType { addr, ret, doubles, passing });
        }
    }

    /// x86: регистровый аргумент — слово. Лифтер держит регистр в
    /// восьмибайтном слоте, но старших байт у `ecx`/`edx` нет; аргумент из
    /// слота целиком печатался 64-битной сборкой `Piece` из неопределённой
    /// старшей половины.
    ///
    /// A vector register argument is a scalar `double`/`float` in its low
    /// lane (a register parameter is never wider than eight bytes — Win64,
    /// x86 `__vectorcall`): the argument is the low eight bytes, not the
    /// sixteen-byte register (`movsd xmm0, m64` zero-extends into it).
    pub(super) fn register_word(&mut self, place: ArgPlace, arg: ExprId) -> ExprId {
        let ArgPlace::Reg(slot) = place else { return arg };
        if slot.space == Space::Register && is_xmm(slot) {
            let zero = self.intern(ExprKind::Const { value: 0, size: 1 });
            return self.intern(ExprKind::Op {
                code: OpCode::SubPiece,
                args: [arg, zero].into_iter().collect(),
                size: 8,
            });
        }
        if self.abi.bits != 32
            || slot.space != Space::Register
            || !is_gp_or_xmm(slot.offset)
            || slot.offset >= 128
            || slot.size <= self.abi.ptr
        {
            return arg;
        }
        let zero = self.intern(ExprKind::Const { value: 0, size: 1 });
        self.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [arg, zero].into_iter().collect(),
            size: self.abi.ptr,
        })
    }

    pub(super) fn call_ret(&mut self, op: &SsaOp, _target: &CallTarget) -> Option<VarId> {
        // `call f` by its address, `call [slot]` of an import by its slot.
        let known = self
            .sites
            .callee_key(self.ssa, op)
            .and_then(|key| self.sites.callee(self.callees, key));
        let slot = match known {
            Some(sig) => match sig.ret?.kind {
                ValueKind::Int => self.abi.ret_int,
                ValueKind::Float => self.abi.ret_float_of(sig.convention)?,
            },
            // No signature (an undecorated import, an unresolved indirect
            // call): the integer return register is volatile, so a value of
            // it the caller reads after the call is the call's result.
            None => self.abi.ret_int,
        };
        let v = self.sites.calls.get(&op.addr).into_iter().flatten().copied().find(
            |&id| matches!(self.ssa.values[id.index()].location, Location::Slot(s) if s == slot),
        )?;
        // Or, x86, its value reaches this function's own integer return:
        // `return import(x)` returns what the import returned.
        let returned = || {
            self.abi.bits == 32
                && self.self_sig.ret.is_some_and(|r| r.kind == ValueKind::Int)
                && crate::signature::reaches_exit(&self.sites, self.ssa, self.abi.ret_int, v)
        };
        if known.is_none()
            && !crate::signature::value_read(&self.sites, self.ssa, self.abi.ret_int, v)
            && !returned()
        {
            return None;
        }
        Some(self.intern_var(v.index()))
    }

    /// x86, a callee returning an eight-byte integer (`long long`) in
    /// EDX:EAX: the `edx` value this call defines, when something reads it.
    /// Without it `edx` after the call was a register nobody defined in C.
    fn wide_ret_hi(&self, op: &SsaOp) -> Option<ValueId> {
        let abi = self.abi;
        let hi = abi.ret_hi.filter(|_| abi.bits == 32)?;
        let sig =
            self.sites.callee_key(self.ssa, op).and_then(|k| self.sites.callee(self.callees, k))?;
        let ret = sig.ret?;
        if ret.kind != ValueKind::Int || ret.size != 2 * abi.ptr {
            return None;
        }
        let v = self.sites.calls.get(&op.addr).into_iter().flatten().copied().find(
            |&id| matches!(self.ssa.values[id.index()].location, Location::Slot(s) if s == hi),
        )?;
        let read = self.ssa.blocks.iter().any(|b| {
            b.phis.iter().any(|p| p.args.iter().any(|&(_, a)| a == v))
                || b.ops.iter().any(|o| o.inputs.contains(&Operand::Value(v)))
                || b.live_out_candidates.iter().any(|&(_, x)| x == v)
        });
        read.then_some(v)
    }

    /// `r = f(...); eax = (uint32_t)r; edx = (uint32_t)(r >> 32);` — the
    /// call's result is one eight-byte variable, each register its half.
    fn emit_wide_call(
        &mut self,
        bi: usize,
        addr: u64,
        target: CallTarget,
        args: Vec<ExprId>,
        lo: Option<VarId>,
        hi: ValueId,
    ) {
        let ptr = self.abi.ptr;
        let wide = VarId(self.vars.len() as u32);
        self.vars.push(Var {
            id: wide,
            name: format!("ret64_{addr:x}"),
            hint: TypeHint::Unknown { size: 2 * ptr },
            origin: VarOrigin::Scratch,
        });
        self.phi.push(false);
        self.blocks[bi].stmts.push(Stmt::Call { target, args, ret: Some(wide), addr });
        let hi = self.intern_var(hi.index());
        let halves = lo.map(|v| (v, 0)).into_iter().chain([(hi, u64::from(ptr))]);
        for (dst, offset) in halves.collect::<Vec<_>>() {
            let whole = self.intern(ExprKind::Var(wide));
            let at = self.intern(ExprKind::Const { value: offset, size: 1 });
            let src = self.intern(ExprKind::Op {
                code: OpCode::SubPiece,
                args: [whole, at].into_iter().collect(),
                size: ptr,
            });
            self.blocks[bi].stmts.push(Stmt::Assign { dst, src, addr });
        }
    }
}

/// A whole vector register slot (`xmm0..xmm15`, sixteen bytes from 256).
fn is_xmm(slot: Varnode) -> bool {
    slot.size == 16 && slot.offset >= 256
}
