//! The High builder's core: values to expressions and variables, block
//! by block, under the budget.
use super::*;
use vect_ir::ImageHashMap;

impl<'a> Builder<'a> {
    pub(super) fn new(
        ssa: &'a SsaFunc,
        frame: &'a Frame,
        abi: &'a Abi,
        self_sig: &'a Signature,
        callees: CalleeDeclarations<'a>,
        x86_variadic: &[(u64, usize)],
        budget: Budget,
    ) -> Self {
        let n = ssa.values.len();
        let mut sites = SiteCtx::new(ssa);
        sites.takes = passing::stack_bytes(ssa, abi, callees.direct);
        if abi.bits == 32 && !x86_variadic.is_empty() {
            let fixed: ImageHashMap<_, _> = x86_variadic.iter().copied().collect();
            for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
                if op.code == OpCode::Call
                    && let Some(Operand::Const { value, .. }) = op.inputs.first()
                    && let Some(&words) = fixed.get(value)
                {
                    sites.variadic_words.insert(op.addr, words);
                }
            }
        }
        Builder {
            ssa,
            frame,
            abi,
            self_sig,
            callees,
            meter: Meter::new(budget),
            exprs: Vec::new(),
            vars: Vec::new(),
            phi: Vec::new(),
            blocks: Vec::new(),
            var_of: vec![None; n],
            value_expr: vec![None; n],
            can_fold: vec![false; n],
            phi_reg: phi_reg_slots(ssa),
            live_out_reg: live_out_reg_slots(ssa),
            diagnostics: Vec::new(),
            budget_noted: false,
            sites,
            defs: first_defs(ssa),
            escape_floor: crate::frame_dead::escape_floor(ssa, frame, abi),
            merge_writes: Vec::new(),
            callee_writes: Vec::new(),
            call_types: Vec::new(),
            silent_stores: Vec::new(),
            indexed_loads: Vec::new(),
            indexed_stores: Vec::new(),
            load_insns: Vec::new(),
            param_slots: ParamSlots::new(ssa, frame, abi, self_sig),
        }
    }

    /// The frame's object of an access through `addr` when it is
    /// `Rel::Indexed(k)` ([`HighFunc::indexed_loads`]).
    pub(super) fn indexed_object(&self, addr: Option<&Operand>) -> Option<IndexedObject> {
        let Some(Operand::Value(v)) = addr else { return None };
        let Some(Rel::Indexed(k)) = self.frame.rel.get(v.index()) else { return None };
        let objects = &self.frame.indexed;
        objects.binary_search_by_key(k, |o| o.base).ok().map(|i| objects[i])
    }

    fn def_op(&self, index: usize) -> Option<&'a SsaOp> {
        let (bi, oi) = (*self.defs.get(index)?)?;
        self.ssa.blocks.get(bi as usize)?.ops.get(oi as usize)
    }

    pub(super) fn intern(&mut self, kind: ExprKind) -> ExprId {
        let id = ExprId(self.exprs.len() as u32);
        self.exprs.push(kind);
        id
    }

    pub(super) fn intern_var(&mut self, index: usize) -> VarId {
        if let Some(id) = self.var_of[index] {
            return id;
        }
        let (name, origin, hint) = self.classify_var(index);
        let id = VarId(self.vars.len() as u32);
        self.vars.push(Var { id, name, hint, origin });
        self.phi.push(self.ssa.values[index].origin == Origin::Phi);
        self.var_of[index] = Some(id);
        id
    }

    fn classify_var(&self, index: usize) -> (String, VarOrigin, TypeHint) {
        let def = self.ssa.values[index];
        let hint = TypeHint::Unknown { size: def.size };
        if def.origin == Origin::Entry
            && let Location::Slot(slot) = def.location
            && let Some(i) = self.sig_param_reg(slot).map(|(i, _)| i)
        {
            // Ширина слота машины, не `Param.size`: xmm — 16 байт, иначе
            // eval читает rdx вместо xmm1 (`lua_pushnumber`).
            return (
                format!("a{i}"),
                VarOrigin::Param { index: i },
                TypeHint::Unknown { size: slot.size },
            );
        }
        if let Some(offset) = self.load_frame_offset(index) {
            // Only a load of the whole parameter is the parameter: a byte of
            // a stack `int` (`mov cl, [ebp+0Ch]`) named `a1` would be read
            // by eval at the parameter's width. And only one no write can
            // reach first: a reload of a spill into the dead argument slot
            // is not the parameter ([`ParamSlots`]).
            let unchanged = self.defs[index]
                .is_some_and(|(b, o)| self.param_slots.pristine(offset, b as usize, o as usize));
            match self.sig_param_stack(offset) {
                Some((i, size)) if size == def.size && unchanged => {
                    return (
                        format!("a{i}"),
                        VarOrigin::Param { index: i },
                        TypeHint::Unknown { size },
                    );
                }
                // A part of a parameter, or a load a write may reach first, is
                // neither the parameter nor a frame variable.
                Some(_) => {}
                None if self.is_named_frame_slot(offset) => {
                    return (frame_var_name(offset), VarOrigin::Frame { offset }, hint);
                }
                None => {}
            }
        }
        if let Location::Slot(vn) = def.location
            && vn.space == Space::Register
        {
            return (format!("v{index}"), VarOrigin::LiveOut { slot: vn.offset }, hint);
        }
        // φ читает слот с машины; SSA пишет аргумент сквозь в этот слот, даже
        // когда он временная. Без LiveOut eval не запишет регистр — счётчик
        // цикла и SP-temp зависают, φ видит старое значение.
        if let Some(slot) = self.phi_reg[index] {
            return (format!("v{index}"), VarOrigin::LiveOut { slot }, hint);
        }
        if let Some(slot) = self.live_out_reg[index] {
            return (format!("v{index}"), VarOrigin::LiveOut { slot }, hint);
        }
        (format!("v{index}"), VarOrigin::Scratch, hint)
    }

    pub(super) fn sig_param_reg(&self, slot: Varnode) -> Option<(usize, u16)> {
        self.self_sig.params.iter().find_map(|p| {
            if !param_named(p.confidence) {
                return None;
            }
            match p.loc {
                ParamLoc::Reg(r) if r == slot => Some((p.index, p.size)),
                _ => None,
            }
        })
    }

    fn sig_param_stack(&self, offset: i64) -> Option<(usize, u16)> {
        self.self_sig.params.iter().find_map(|p| {
            if !param_named(p.confidence) {
                return None;
            }
            match p.loc {
                ParamLoc::Stack { offset: o } if o == offset => Some((p.index, p.size)),
                _ => None,
            }
        })
    }

    fn load_frame_offset(&self, index: usize) -> Option<i64> {
        // Первая операция, чей выход — это значение, и она `Load`. Выход
        // SSA-значения определяет одна операция, поэтому первое определение
        // — то же, что искал прежний перебор.
        let op = self.def_op(index)?;
        if op.code != OpCode::Load {
            return None;
        }
        match op.inputs.first() {
            Some(Operand::Value(v)) => match self.frame.rel.get(v.index()) {
                Some(Rel::Known(k)) => Some(*k),
                _ => None,
            },
            _ => None,
        }
    }

    fn is_named_frame_slot(&self, offset: i64) -> bool {
        self.frame.slots.iter().any(|s| {
            s.offset == offset
                && s.kind != SlotKind::ReturnAddress
                && s.reads.saturating_add(s.writes) > 0
        })
    }

    pub(super) fn intern_operand(&mut self, op: &Operand) -> ExprId {
        match *op {
            Operand::Const { value, size } => self.intern(ExprKind::Const { value, size }),
            Operand::Value(v) => {
                if let Some(e) = self.value_expr[v.index()] {
                    e
                } else {
                    let var = self.intern_var(v.index());
                    let e = self.intern(ExprKind::Var(var));
                    self.value_expr[v.index()] = Some(e);
                    e
                }
            }
        }
    }

    pub(super) fn spend(&mut self) -> bool {
        // Флаг вместо поиска по диагностикам (DEC-21): `BudgetExhausted`
        // пишет только эта функция.
        if self.budget_noted {
            return false;
        }
        match self.meter.spend_ops(1) {
            Ok(()) => true,
            Err(e) => {
                self.budget_noted = true;
                self.diagnostics.push(Diagnostic {
                    kind: DiagnosticKind::BudgetExhausted,
                    addr: self.ssa.entry_addr,
                    message: e.to_string(),
                });
                false
            }
        }
    }

    pub(super) fn build(&mut self) {
        let spills = crate::frame_dead::unread_spills(
            self.ssa,
            self.frame,
            self.abi,
            self.escape_floor,
            &mut self.meter,
        );
        self.silent_stores = spills.unwrap_or_default();
        let uses = collect_uses(
            self.ssa,
            self.frame,
            self.abi,
            self.callees,
            &self.sites,
            &self.silent_stores,
            &mut self.meter,
        );
        if self.meter.exhausted().is_some() {
            self.spend();
            return;
        }
        let live_out = live_out_values(self.ssa);
        self.can_fold = decide_fold(self.ssa, self.frame, &uses);

        for (i, def) in self.ssa.values.iter().enumerate() {
            let need = match def.origin {
                Origin::Phi => true,
                Origin::Entry => !matches!(uses[i], UseSite::None),
                Origin::Call { .. } => !matches!(uses[i], UseSite::None) || live_out[i],
                Origin::Op => {
                    !self.can_fold[i]
                        || live_out[i]
                        || self.phi_reg[i].is_some()
                        || self.def_op(i).is_some_and(|op| keep_folded_assign(self.ssa, op, i))
                }
            };
            if !need {
                continue;
            }
            let var = self.intern_var(i);
            if !self.can_fold[i]
                || matches!(def.origin, Origin::Phi | Origin::Entry | Origin::Call { .. })
            {
                self.value_expr[i] = Some(self.intern(ExprKind::Var(var)));
            }
        }

        self.blocks = self
            .ssa
            .blocks
            .iter()
            .map(|b| HighBlock {
                id: b.id,
                start: b.start,
                end: b.end,
                succs: b.succs.clone(),
                preds: b.preds.clone(),
                stmts: Vec::new(),
            })
            .collect();

        for bi in 0..self.ssa.blocks.len() {
            self.emit_block(bi, &live_out);
        }
        self.place_merge_writes();
    }

    fn emit_block(&mut self, bi: usize, live_out: &[bool]) {
        let ops_len = self.ssa.blocks[bi].ops.len();
        let mut edge = false;
        for oi in 0..ops_len {
            if !self.spend() {
                return;
            }
            let op = self.ssa.blocks[bi].ops[oi].clone();
            match op.code {
                OpCode::Store => self.emit_store(bi, oi, &op),
                OpCode::Call | OpCode::CallInd => self.emit_call(bi, oi, &op),
                OpCode::Branch | OpCode::CBranch | OpCode::BranchInd => {
                    if !edge {
                        self.emit_phi_edge_writes(bi);
                        edge = true;
                    }
                    self.emit_branch(bi, oi, &op);
                }
                OpCode::Return => {
                    if !edge {
                        self.emit_phi_edge_writes(bi);
                        edge = true;
                    }
                    self.emit_return(bi, &op);
                }
                _ => self.emit_value(bi, &op, live_out),
            }
        }
        if !edge {
            self.emit_phi_edge_writes(bi);
        }
    }

    /// Запись слота φ на исходящем ребре, если аргумент сам этот слот не пишет
    /// (другой регистр после протяжки копий). До перехода: eval его исполнит.
    fn emit_phi_edge_writes(&mut self, bi: usize) {
        let pred = self.ssa.blocks[bi].id;
        let succs = self.ssa.blocks[bi].succs.clone();
        let addr =
            self.ssa.blocks[bi].ops.last().map(|o| o.addr).unwrap_or(self.ssa.blocks[bi].start);
        for succ in succs {
            let phis = self.ssa.block(succ).phis.clone();
            for phi in phis {
                let Location::Slot(vn) = self.ssa.values[phi.output.index()].location else {
                    continue;
                };
                // Флаг — тоже: `cmp …; jmp L` и `cmp …; L: sete bl` (общий
                // хвост MSVC, `luaV_equalobj`) сливают ZF φ, чьи входы —
                // свёрнутые сравнения без слота; без записи ребра `sete`
                // читал бы флаг машины, который High не писал.
                if vn.space != Space::Register {
                    continue;
                }
                let Some((_, arg)) = phi.args.iter().find(|(p, _)| *p == pred) else {
                    continue;
                };
                // Только собственный слот аргумента пишет его; `phi_reg` может
                // быть Param/другой регистр (rcx→φ r8 в strcpy) — тогда запись
                // ребра обязана скопировать значение в слот φ. И свой слот —
                // только если до конца предшественника его никто не переписал:
                // результат первого вызова в `rax`, который после двух вызовов
                // возвращает `mov rax, rbx` (`luaL_newstate`), — копия на ребре.
                // Вызов после определения портит волатильный слот машины, даже
                // когда по сигнатуре вызываемого SSA его не трогает
                // (`lua_pushfstring`: `luaC_step` без результата в `rax`).
                if writes_register_slot(self.ssa, arg.index(), vn.offset)
                    && reaching_in(&self.sites, self.ssa, pred, self.ssa.blocks[bi].ops.len(), vn)
                        .as_slice()
                        == [*arg]
                    && !self.call_clobbers_after(bi, *arg, vn)
                {
                    continue;
                }
                let src = self.intern_operand(&Operand::Value(*arg));
                let dst = {
                    let id = VarId(self.vars.len() as u32);
                    self.vars.push(Var {
                        id,
                        name: format!("live_{}_{}", vn.offset, arg.index()),
                        hint: TypeHint::Unknown { size: self.ssa.values[phi.output.index()].size },
                        origin: VarOrigin::LiveOut { slot: vn.offset },
                    });
                    self.phi.push(false);
                    id
                };
                self.blocks[bi].stmts.push(Stmt::Assign { dst, src, addr });
            }
        }
    }

    fn emit_return(&mut self, bi: usize, op: &SsaOp) {
        let val = op.inputs.first().map(|o| self.intern_operand(o));
        self.blocks[bi].stmts.push(Stmt::Return { val, addr: op.addr });
    }

    fn emit_value(&mut self, bi: usize, op: &SsaOp, live_out: &[bool]) {
        let expr = self.build_value_expr(op);
        let Some(out) = op.output else {
            // Интринсик без выхода — побочный эффект, прячем в Assign.
            let dst = {
                let id = VarId(self.vars.len() as u32);
                self.vars.push(Var {
                    id,
                    name: format!("fx_{:x}", op.addr),
                    hint: TypeHint::Unknown { size: 1 },
                    origin: VarOrigin::Scratch,
                });
                self.phi.push(false);
                id
            };
            self.blocks[bi].stmts.push(Stmt::Assign { dst, src: expr, addr: op.addr });
            return;
        };
        if self.can_fold[out.index()] {
            self.value_expr[out.index()] = Some(expr);
            if live_out[out.index()]
                || self.phi_reg[out.index()].is_some()
                || keep_folded_assign(self.ssa, op, out.index())
            {
                let dst = self.intern_var(out.index());
                self.blocks[bi].stmts.push(Stmt::Assign { dst, src: expr, addr: op.addr });
            }
        } else {
            let dst = self.intern_var(out.index());
            self.blocks[bi].stmts.push(Stmt::Assign { dst, src: expr, addr: op.addr });
            if self.value_expr[out.index()].is_none() {
                self.value_expr[out.index()] = Some(self.intern(ExprKind::Var(dst)));
            }
        }
    }

    fn build_value_expr(&mut self, op: &SsaOp) -> ExprId {
        match op.code {
            OpCode::Copy => match op.inputs.first() {
                Some(o) => self.intern_operand(o),
                None => self.intern(ExprKind::Const { value: 0, size: 0 }),
            },
            OpCode::Load => {
                let addr = match op.inputs.first() {
                    Some(o) => self.intern_operand(o),
                    None => self.intern(ExprKind::Const { value: 0, size: 0 }),
                };
                let size = op.output.map(|o| self.ssa.values[o.index()].size).unwrap_or(0);
                let class = alias_of(self.frame, op.inputs.first());
                let load = self.intern(ExprKind::Load { addr, size, class });
                self.load_insns.push((load, op.addr));
                if let Some(o) = self.indexed_object(op.inputs.first()) {
                    self.indexed_loads.push((load, o));
                }
                load
            }
            code => {
                let args: SmallVec<[ExprId; 2]> =
                    op.inputs.iter().map(|i| self.intern_operand(i)).collect();
                let size = op.output.map(|o| self.ssa.values[o.index()].size).unwrap_or(0);
                self.intern(ExprKind::Op { code, args, size })
            }
        }
    }
}
