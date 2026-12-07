//! Места аргументов прямого вызова при построении VIR-High: по сигнатуре
//! цели или по точке вызова, и операнд, который лежит в месте.

use super::*;

mod stored;
pub(super) use stored::{ReachingArg, reaching_at, reaching_words};

#[derive(Clone, Copy)]
pub(super) enum ArgPlace {
    Reg(Varnode),
    Frame { offset: i64, size: u16 },
    Unknown(Option<Varnode>),
}

pub(super) fn arg_places(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: CalleeDeclarations<'_>,
    op: &SsaOp,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> Vec<ArgPlace> {
    if let Some(&fixed) = sites.variadic_words.get(&op.addr) {
        return variadic_places(ssa, frame, abi, sites, op.addr, fixed, meter);
    }
    if let Some(sig) = callees.for_op(sites, ssa, op) {
        return sig
            .params
            .iter()
            .map(|p| place_from_loc(frame, abi, sites, op.addr, p.loc, p.size))
            .collect();
    }
    let Some((site, gaps)) = caller_site_with_register_gaps(sites, ssa, frame, abi, op.addr) else {
        return Vec::new();
    };
    if abi.bits == 64 {
        // Win64 positions are fixed: the value in `rdx` is the second
        // argument whatever `rcx` holds. Every earlier position the caller
        // did not observably write stays in place: the register untouched
        // on every path is read as itself (the caller's own parameter
        // passed on, else an undefined read), anything else — an entry
        // value joined with a call's leftover, a proved discarded merge —
        // is a hole. An undeclared callee has no promised arity, so nothing
        // is added after the last placed position.
        let reg_untouched = |i: usize| {
            abi.int_args.get(i).copied().filter(|&r| {
                sites.call_op(op.addr).is_some_and(|(bi, oi)| {
                    gaps & (1u8 << i) == 0
                        && reaching_in(sites, ssa, ssa.blocks[bi].id, oi, r)
                            .iter()
                            .all(|v| ssa.values[v.index()].origin == Origin::Entry)
                })
            })
        };
        let mut places = Vec::new();
        for &(i, kind) in &site.placed {
            while places.len() < i {
                let hole = places.len();
                places.push(reg_untouched(hole).map_or(ArgPlace::Unknown(None), ArgPlace::Reg));
            }
            places.push(place_from_placed(frame, abi, sites, op.addr, i, kind));
        }
        return places;
    }
    // x86: register arguments come before a separate sequence of stack slots.
    let call = sites.call_op(op.addr);
    let left = |r| {
        call.is_some_and(|call| {
            passing::caller_frees(ssa, frame, sites, call)
                && passing::own_value(ssa, abi, sites, call, r)
        })
    };
    let mut places = Vec::new();
    for &(i, _) in &site.placed_regs {
        let Some(&reg) = abi.fastcall_args.get(i).filter(|&&r| !left(r)) else { continue };
        // EDX is the second position, even when ECX's value is unproved.
        if gaps & ((1u8 << i) - 1) != 0 {
            for &earlier in &abi.fastcall_args[places.len()..i] {
                places.push(ArgPlace::Unknown(Some(earlier)));
            }
        }
        places.push(ArgPlace::Reg(reg));
    }
    places.extend(
        site.placed.iter().map(|&(i, kind)| place_from_placed(frame, abi, sites, op.addr, i, kind)),
    );
    places
}

/// The declared fixed prefix cannot shrink. A contiguous optional word
/// must be owned by this call and still have its local full-width store.
fn variadic_places(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    sites: &SiteCtx,
    at: u64,
    fixed: usize,
    meter: &mut Meter,
) -> Vec<ArgPlace> {
    let place = |i| match place_from_placed(frame, abi, sites, at, i, ValueKind::Int) {
        ArgPlace::Frame { offset, .. } => ArgPlace::Frame { offset, size: 4 },
        other => other,
    };
    let mut places = Vec::new();
    for i in 0..fixed {
        if meter.spend_ops(1).is_err() {
            return places;
        }
        places.push(place(i));
    }
    let Some(call) = sites.frame_call(frame, at) else { return places };
    // The bound of `placed_by_call`: the bytes removed right after the call
    // (`ret N`, else the caller's cleanup) are its words; one at or beyond is
    // the next call's early push (`foo(printf("%d", a), b)`: `push b` first).
    let removed = u64::from(if call.purge > 0 { call.purge } else { call.cleanup });
    for arg in call.stack_args.iter().filter(|a| a.index >= fixed) {
        if abi.bits == 32 && removed > 0 && arg.index as u64 * u64::from(abi.ptr) >= removed {
            break;
        }
        let word = place(arg.index);
        if arg.index != places.len()
            || arg.size != 4
            || !stored::locally_written_word(ssa, frame, abi, at, word, sites, meter)
        {
            // There are observed writes but no complete argument layout:
            // keep the existing UndefinedRead path rather than guessing.
            places.push(ArgPlace::Unknown(None));
            break;
        }
        places.push(word);
    }
    places
}

/// Параметр-регистр, заведённый [`Builder::passed_on_param`] без значения
/// SSA на входе, — тоже значение слота на входе ([`HighFunc::entry_values`]):
/// выход из SSA берёт его как вход φ по нетронутому слоту.
pub(super) fn param_entries(vars: &[Var], sig: &Signature, out: &mut Vec<(VarId, u64)>) {
    for v in vars {
        let VarOrigin::Param { index } = v.origin else { continue };
        if out.iter().any(|&(id, _)| id == v.id) {
            continue;
        }
        let reg = sig.params.iter().find_map(|p| match p.loc {
            ParamLoc::Reg(r) if p.index == index => Some(r),
            _ => None,
        });
        if let Some(r) = reg {
            out.push((v.id, r.offset));
        }
    }
}

/// Сколько первых мест [`arg_places`] вызов обязан заполнить: у цели с
/// сигнатурой — доказанная арность ([`Signature::confirmed_count`]),
/// позиции за ней — гипотезы, выведенные по другим вызывающим; у вызова без
/// сигнатуры — все места (это и так только то, что вызывающий определил).
pub(super) fn required_args(
    ssa: &SsaFunc,
    callees: CalleeDeclarations<'_>,
    op: &SsaOp,
    sites: &SiteCtx,
) -> usize {
    callees.for_op(sites, ssa, op).map_or(usize::MAX, |sig| {
        match sig.purge {
            0 => sig.confirmed_count(),
            // `ret N` takes away every one of them.
            _ => sig.params.len(),
        }
    })
}

/// Стековое место — исходящий аргумент этой точки вызова по кадру
/// ([`crate::frame::CallSite::stack_args`]). Регистр и место без SP точки
/// кадр не опровергает.
fn placed_by_call(frame: &Frame, abi: &Abi, sites: &SiteCtx, at: u64, place: ArgPlace) -> bool {
    let ArgPlace::Frame { offset, .. } = place else { return true };
    let Some(c) = sites.frame_call(frame, at) else { return true };
    let Some(sp) = c.sp else { return true };
    let ptr = i64::from(abi.ptr);
    let base = if abi.bits == 64 { 4 } else { 0 };
    let Some(rel) = offset.checked_sub(sp).and_then(|d| d.checked_sub(abi.shadow)) else {
        return true;
    };
    if rel < 0 || rel % ptr != 0 {
        return false;
    }
    // x86: the bytes the call's arguments occupy are the bytes removed right
    // after it — the callee's `ret N`, or else the caller's cleanup (`add
    // esp, N`, `pop ecx; pop ecx`: `CallSite::cleanup`; one after a callee
    // that cleans up is the caller's own). A slot at or beyond that holds
    // what the caller pushed for a later call (MSVC pushes the next call's
    // argument before this cleanup).
    let removed = i64::from(if c.purge > 0 { c.purge } else { c.cleanup });
    if abi.bits == 32 && removed > 0 && rel >= removed {
        return false;
    }
    let index = (rel / ptr) as usize + base;
    c.stack_args.iter().any(|a| a.index == index)
}

/// A register place whose value at the call is only another call's leftover
/// (a volatile register the earlier call clobbered): the caller put nothing
/// there, so a hypothesis position on it is no argument of this call (R17 —
/// the one exception is a result passed on as is, [`crate::signature::passed_on`]).
///
/// A path on which the register still holds its entry value counts as
/// nothing placed too, when the register is not the caller's own parameter
/// (`own_param`) and some other path holds a leftover: x86 `ecx` untouched on
/// one branch and clobbered by a call on the other is no `thiscall` object.
pub(super) fn leftover_register(
    ssa: &SsaFunc,
    abi: &Abi,
    sites: &SiteCtx,
    bi: usize,
    oi: usize,
    place: ArgPlace,
    own_param: bool,
) -> bool {
    let ArgPlace::Reg(slot) = place else { return false };
    let versions = reaching_in(sites, ssa, ssa.blocks[bi].id, oi, slot);
    let prev = ssa.blocks[bi].ops[..oi]
        .iter()
        .rev()
        .find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr);
    let evidence = sites.register_evidence(ssa, abi, slot, versions, prev);
    evidence.leftover && !evidence.placed && !evidence.incomplete && !(own_param && evidence.entry)
}

/// MEM-1b: место вызова в кадре — по индексу `sites` (у входа h3 150 000
/// вызовов: поиск по `Frame::calls` на каждый был квадратом).
fn place_from_loc(
    frame: &Frame,
    abi: &Abi,
    sites: &SiteCtx,
    at: u64,
    loc: ParamLoc,
    size: u16,
) -> ArgPlace {
    match loc {
        ParamLoc::Reg(r) => ArgPlace::Reg(r),
        ParamLoc::Stack { offset } => match sites.frame_call(frame, at).and_then(|c| c.sp) {
            Some(sp) => sp
                .checked_sub(i64::from(abi.ptr))
                .and_then(|x| x.checked_add(offset))
                .map_or(ArgPlace::Unknown(None), |offset| ArgPlace::Frame { offset, size }),
            None => ArgPlace::Unknown(None),
        },
    }
}

fn place_from_placed(
    frame: &Frame,
    abi: &Abi,
    sites: &SiteCtx,
    at: u64,
    index: usize,
    kind: ValueKind,
) -> ArgPlace {
    // x86: `placed` — только стековые позиции, регистров здесь нет.
    let reg = match kind {
        _ if abi.bits != 64 => None,
        ValueKind::Int => abi.int_args.get(index),
        ValueKind::Float => abi.float_args.get(index),
    };
    if let Some(&r) = reg {
        return ArgPlace::Reg(r);
    }
    let Some(c) = sites.frame_call(frame, at) else {
        return ArgPlace::Unknown(None);
    };
    let Some(sp) = c.sp else {
        return ArgPlace::Unknown(None);
    };
    let ptr = i64::from(abi.ptr);
    let base = if abi.bits == 64 { 4 } else { 0 };
    // Смещение SP — вход: без переполнения, иначе место неизвестно (DEC-18).
    let Some(offset) = i64::try_from(index)
        .ok()
        .and_then(|i| i.checked_sub(base))
        .and_then(|i| i.checked_mul(ptr))
        .and_then(|d| sp.checked_add(abi.shadow)?.checked_add(d))
    else {
        return ArgPlace::Unknown(None);
    };
    let size = c.stack_args.iter().find(|a| a.index == index).map_or(abi.ptr, |a| a.size);
    ArgPlace::Frame { offset, size }
}

/// The version of `slot` leaving each predecessor of block `bi`, when
/// several versions reach op `oi` there: paths joining before a call with
/// the argument register set differently (`xor edx,edx` / `mov edx,1`). SSA
/// builds a φ only for a slot something reads, and a Low call reads no
/// register, so the join has none. `None` with fewer than two versions, or
/// when a predecessor's own value is not one version (then no merge is
/// sound and the argument stays unresolved).
pub(super) fn merged_versions(
    ssa: &SsaFunc,
    sites: &SiteCtx,
    bi: usize,
    oi: usize,
    slot: Varnode,
) -> Option<Vec<(usize, ValueId)>> {
    let block = &ssa.blocks[bi];
    if reaching_in(sites, ssa, block.id, oi, slot).len() < 2 {
        return None;
    }
    let mut out: Vec<(usize, ValueId)> = Vec::new();
    for &pred in &block.preds {
        let p = pred.index();
        if out.iter().any(|&(q, _)| q == p) {
            continue;
        }
        let mut leaving = ssa.block(pred).live_out_candidates.iter().filter(|(s, _)| *s == slot);
        let (Some(&(_, v)), None) = (leaving.next(), leaving.next()) else { return None };
        out.push((p, v));
    }
    Some(out)
}

impl Builder<'_> {
    /// Места аргументов вызова `op` ([`arg_places`]) без хвоста гипотез:
    /// гипотеза за доказанной арностью ([`required_args`]), которой этот
    /// вызывающий не задал, — не аргумент этого вызова, а не «аргумент без
    /// определения» (`UndefinedRead`). Не задал — значит в месте нет
    /// значения, или кадр доказал, что стековая позиция не исходящий
    /// аргумент этой точки (`push edi` сохранения прямо над аргументами:
    /// в слоте есть запись, но это сохранённый регистр, а не аргумент).
    pub(super) fn call_places(&mut self, bi: usize, oi: usize, op: &SsaOp) -> Vec<ArgPlace> {
        let mut places = arg_places(
            self.ssa,
            self.frame,
            self.abi,
            self.callees,
            op,
            &self.sites,
            &mut self.meter,
        );
        if self.sites.variadic_words.contains_key(&op.addr) {
            return places;
        }
        let required = required_args(self.ssa, self.callees, op, &self.sites);
        let own_regs: Vec<Varnode> = self
            .self_sig
            .params
            .iter()
            .filter_map(|q| match q.loc {
                ParamLoc::Reg(r) => Some(r),
                ParamLoc::Stack { .. } => None,
            })
            .collect();
        let own = |p: ArgPlace| matches!(p, ArgPlace::Reg(r) if own_regs.contains(&r));
        // A callee without a signature takes every place its caller wrote —
        // except a return register the previous call left that the previous
        // callee's signature does not return (`call f; call [_errno]` on Win64:
        // `xmm0` after an integer `f` is its leftover, not `f`'s result passed
        // on).
        if required == usize::MAX {
            while places.last().is_some_and(|&p| self.unreturned_leftover(bi, oi, p)) {
                places.pop();
            }
        }
        while places.len() > required
            && places.last().is_some_and(|&p| {
                let (ssa, frame, abi) = (self.ssa, self.frame, self.abi);
                !placed_by_call(frame, abi, &self.sites, op.addr, p)
                    || leftover_register(ssa, abi, &self.sites, bi, oi, p, own(p))
                    || !self.placed(bi, oi, p)
            })
        {
            places.pop();
        }
        places
    }

    /// Whether something puts a value into `place` before op `oi`.
    pub(super) fn placed(&mut self, bi: usize, oi: usize, place: ArgPlace) -> bool {
        let (ssa, frame, abi, sites) = (self.ssa, self.frame, self.abi, &self.sites);
        reaching_at(ssa, frame, abi, bi, oi, place, sites, &mut self.meter).is_some()
            || reaching_words(ssa, frame, abi, bi, oi, place, sites, &mut self.meter).is_some()
    }

    /// Register place `p` at op `oi` holds only the previous call's leftover
    /// in a return register its callee's known signature does not return
    /// (the [`crate::signature::passed_on`] exception does not apply).
    fn unreturned_leftover(&self, bi: usize, oi: usize, p: ArgPlace) -> bool {
        let ArgPlace::Reg(slot) = p else { return false };
        let [v] = reaching_in(&self.sites, self.ssa, self.ssa.blocks[bi].id, oi, slot)[..] else {
            return false;
        };
        let Origin::Call { at } = self.ssa.values[v.index()].origin else { return false };
        let Some(prev) = self.ssa.blocks[bi].ops[..oi]
            .iter()
            .rev()
            .find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        else {
            return false;
        };
        if prev.addr != at || !crate::signature::passed_on(self.abi, slot, at, Some(prev.addr)) {
            return false;
        }
        let Some(sig) = self.callees.for_op(&self.sites, self.ssa, prev) else {
            // Nobody knows the previous callee; the caller reads its `rax`,
            // so that is what it returns.
            let of_prev = self.sites.calls.get(&at).into_iter().flatten();
            return slot != self.abi.ret_int
                && of_prev.copied().any(|v| {
                    self.ssa.values[v.index()].location == Location::Slot(self.abi.ret_int)
                        && crate::signature::value_read(&self.sites, self.ssa, self.abi.ret_int, v)
                });
        };
        let returned = sig.ret.map(|r| match r.kind {
            ValueKind::Int => Some(self.abi.ret_int),
            ValueKind::Float => self.abi.ret_float_of(sig.convention),
        });
        returned != Some(Some(slot))
    }

    /// Регистр аргумента, которого до вызова не писали ни на одном пути, и
    /// это параметр самой функции (`a{i}` её сигнатуры): вызывающий передаёт
    /// свой вход дальше (`mov ebx, r9d; call f` с `rcx`/`rdx` как пришли).
    /// Значения на входе в SSA нет — его заводит только чтение, — и без
    /// этого правила аргумент выходил «без определения» (`UndefinedRead`),
    /// а до того печатался нулём.
    pub(super) fn passed_on_param(
        &mut self,
        bi: usize,
        oi: usize,
        place: ArgPlace,
    ) -> Option<VarId> {
        let (index, size) = match place {
            ArgPlace::Reg(slot) => {
                let (index, _) = self.sig_param_reg(slot)?;
                let block = self.ssa.blocks[bi].id;
                if !reaching_in(&self.sites, self.ssa, block, oi, slot).is_empty() {
                    return None;
                }
                (index, slot.size)
            }
            // The function's own stack parameter, its slot never written: an
            // x86 tail jump hands it on as is (`jmp [strstr]` in a thunk).
            ArgPlace::Frame { offset, size } => {
                let param = self.self_sig.params.iter().find(|p| {
                    matches!(p.loc, ParamLoc::Stack { offset: o } if o == offset) && p.size == size
                })?;
                let written = self.frame.slots.iter().any(|s| {
                    s.offset < offset + i64::from(size)
                        && offset < s.offset + i64::from(s.size)
                        && s.writes > 0
                });
                if written {
                    return None;
                }
                (param.index, size)
            }
            ArgPlace::Unknown(_) => return None,
        };
        let known = self.vars.iter().find(|v| v.origin == VarOrigin::Param { index });
        if let Some(v) = known {
            return Some(v.id);
        }
        let id = VarId(self.vars.len() as u32);
        self.vars.push(Var {
            id,
            name: format!("a{index}"),
            hint: TypeHint::Unknown { size },
            origin: VarOrigin::Param { index },
        });
        self.phi.push(false);
        Some(id)
    }

    pub(super) fn intern_place(&mut self, bi: usize, oi: usize, place: ArgPlace) -> (ExprId, bool) {
        let (ssa, frame, abi) = (self.ssa, self.frame, self.abi);
        if let Some(value) =
            reaching_at(ssa, frame, abi, bi, oi, place, &self.sites, &mut self.meter)
            && let Some(expr) = self.intern_reaching(place, value)
        {
            return (expr, true);
        }
        if self.meter.exhausted().is_some() {
            self.spend();
        }
        if let Some(var) = self.passed_on_param(bi, oi, place) {
            return (self.intern(ExprKind::Var(var)), true);
        }
        if let Some(words) =
            reaching_words(ssa, frame, abi, bi, oi, place, &self.sites, &mut self.meter)
        {
            let code = if words.len() == 2 { OpCode::Piece } else { OpCode::IntZExt };
            if let Some(args) = words.into_iter().map(|(p, v)| self.intern_reaching(p, v)).collect()
            {
                return (self.intern(ExprKind::Op { code, args, size: 8 }), true);
            }
        }
        let addr = self.ssa.blocks[bi].ops[oi].addr;
        let id = VarId(self.vars.len() as u32);
        let size = match place {
            // x86: a GPR argument is a word, not its eight-byte lifter slot.
            ArgPlace::Reg(r) if self.abi.bits == 32 && r.offset < 128 => r.size.min(self.abi.ptr),
            ArgPlace::Reg(r) => r.size,
            ArgPlace::Frame { size, .. } => size,
            ArgPlace::Unknown(_) => self.abi.ptr,
        };
        self.vars.push(Var {
            id,
            name: format!("unresolved_arg_{}_{}", addr, id.0),
            hint: TypeHint::Unknown { size },
            origin: VarOrigin::Scratch,
        });
        self.phi.push(false);
        self.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::UndefinedRead,
            addr,
            message: "call argument has no unique reaching definition on every CFG path".into(),
        });
        (self.intern(ExprKind::Var(id)), false)
    }

    /// Merged values use a variable written with the value leaving each
    /// predecessor, as a φ's edge writes are — not the value of one path.
    fn intern_reaching(&mut self, place: ArgPlace, value: ReachingArg) -> Option<ExprId> {
        let leaving = match value {
            ReachingArg::One(op) => return Some(self.intern_operand(&op)),
            ReachingArg::Merged(leaving) => leaving,
        };
        let abi = self.abi;
        let id = VarId(self.vars.len() as u32);
        let (name, size, origin) = match place {
            ArgPlace::Reg(slot) => {
                let size = if abi.bits == 32 && slot.offset < 128 {
                    slot.size.min(abi.ptr)
                } else {
                    slot.size
                };
                let name = format!("merged_{}_{}", slot.offset, id.0);
                (name, size, VarOrigin::LiveOut { slot: slot.offset })
            }
            ArgPlace::Frame { offset, size } => {
                let name = format!("merged_arg_{}_{}", offset.unsigned_abs(), id.0);
                (name, size, VarOrigin::Scratch)
            }
            ArgPlace::Unknown(_) => return None,
        };
        self.vars.push(Var { id, name, hint: TypeHint::Unknown { size }, origin });
        self.phi.push(false);
        self.merge_writes.extend(leaving.into_iter().map(|(p, v)| (p, id, v)));
        Some(self.intern(ExprKind::Var(id)))
    }

    /// Places [`Self::merge_writes`] once every block is built (a
    /// predecessor may come after the call): before the block's transfer,
    /// after its φ edge writes.
    pub(super) fn place_merge_writes(&mut self) {
        for (p, dst, v) in std::mem::take(&mut self.merge_writes) {
            let src = self.intern_operand(&v);
            let stmts = &self.blocks[p].stmts;
            let at = stmts
                .iter()
                .position(|s| {
                    matches!(s, Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. })
                })
                .unwrap_or(stmts.len());
            let addr = self.ssa.blocks[p].ops.last().map_or(self.ssa.blocks[p].start, |o| o.addr);
            self.blocks[p].stmts.insert(at, Stmt::Assign { dst, src, addr });
        }
    }
}
