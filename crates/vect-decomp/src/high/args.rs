//! Места аргументов прямого вызова при построении VIR-High: по сигнатуре
//! цели или по точке вызова, и операнд, который лежит в месте.

use super::*;

#[derive(Clone, Copy)]
pub(super) enum ArgPlace {
    Reg(Varnode),
    Frame { offset: i64, size: u16 },
    Unknown,
}

pub(super) fn arg_places(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, Signature)],
    op: &SsaOp,
    sites: &SiteCtx,
) -> Vec<ArgPlace> {
    if let Some(addr) = sites.callee_key(ssa, op)
        && let Some(sig) = sites.callee(callees, addr)
    {
        return sig
            .params
            .iter()
            .map(|p| place_from_loc(frame, abi, sites, op.addr, p.loc, p.size))
            .collect();
    }
    let Some(site) = caller_site_in(sites, ssa, frame, abi, op.addr) else {
        return Vec::new();
    };
    // x86: регистры (fastcall/thiscall: `this` в `ecx`), затем стек.
    let call = sites.call_op(op.addr);
    let left = |r| {
        call.is_some_and(|call| {
            passing::caller_frees(ssa, frame, sites, call)
                && passing::own_value(ssa, abi, sites, call, r)
        })
    };
    let regs = site.placed_regs.iter().filter_map(|&(i, kind)| match kind {
        ValueKind::Int => {
            abi.fastcall_args.get(i).filter(|&&r| !left(r)).map(|&r| ArgPlace::Reg(r))
        }
        ValueKind::Float => abi.float_args.get(i).map(|&r| ArgPlace::Reg(r)),
    });
    let stack =
        site.placed.iter().map(|&(i, kind)| place_from_placed(frame, abi, sites, op.addr, i, kind));
    regs.chain(stack).collect()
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
    callees: &[(u64, Signature)],
    op: &SsaOp,
    sites: &SiteCtx,
) -> usize {
    sites.callee_key(ssa, op).and_then(|k| sites.callee(callees, k)).map_or(usize::MAX, |sig| {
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
    if versions.is_empty() {
        return false;
    }
    // Through φs too: two branches calling different functions and joining
    // before this call leave `φ(leftover, leftover)` in the register — still
    // nothing the caller put there. Every leaf must be a call's leftover (a
    // leaf of another block is never the result passed on: that is only the
    // call right before this one).
    let mut stack: Vec<(ValueId, bool)> = versions.iter().map(|&v| (v, true)).collect();
    let mut seen: HashSet<ValueId> = HashSet::new();
    let mut leftovers = false;
    while let Some((v, here)) = stack.pop() {
        if !seen.insert(v) || seen.len() > 64 {
            if seen.len() > 64 {
                return false;
            }
            continue;
        }
        match ssa.values[v.index()].origin {
            Origin::Call { at } => {
                let prev = if here { prev } else { None };
                if crate::signature::passed_on(abi, slot, at, prev) {
                    return false;
                }
                leftovers = true;
            }
            Origin::Entry if !own_param => {}
            Origin::Phi => {
                let Some(phi) = ssa.blocks.iter().flat_map(|b| &b.phis).find(|p| p.output == v)
                else {
                    return false;
                };
                stack.extend(phi.args.iter().map(|&(_, a)| (a, false)));
            }
            _ => return false,
        }
    }
    leftovers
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
                .map_or(ArgPlace::Unknown, |offset| ArgPlace::Frame { offset, size }),
            None => ArgPlace::Unknown,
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
        return ArgPlace::Unknown;
    };
    let Some(sp) = c.sp else {
        return ArgPlace::Unknown;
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
        return ArgPlace::Unknown;
    };
    let size = c.stack_args.iter().find(|a| a.index == index).map_or(abi.ptr, |a| a.size);
    ArgPlace::Frame { offset, size }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn operand_at_place(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    bi: usize,
    oi: usize,
    place: ArgPlace,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> Option<Operand> {
    match place {
        // Several versions (paths joining with no φ: the call reads no
        // register in SSA) are no one operand — [`merged_versions`].
        ArgPlace::Reg(slot) => match reaching_in(sites, ssa, ssa.blocks[bi].id, oi, slot)[..] {
            [v] => Some(Operand::Value(v)),
            _ => None,
        },
        ArgPlace::Frame { offset, size } => {
            let (slot, private) = frame_slot(ssa, frame, abi, sites, offset, size);
            let crossable =
                |at: u64| private && passing::above_arguments(frame, abi, sites, at, offset);
            stored_at(ssa, frame, bi, oi, slot, private, &crossable, meter)
        }
        ArgPlace::Unknown => None,
    }
}

/// The outgoing stack slot at `offset` and whether it is private: wholly
/// below every escaped frame address, so no store through a foreign pointer
/// touches it.
fn frame_slot(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    sites: &SiteCtx,
    offset: i64,
    size: u16,
) -> (Slot, bool) {
    let floor = *sites.escape_floor.get_or_init(|| escape_floor(ssa, frame, abi));
    let private = offset.checked_add(i64::from(size)).is_some_and(|end| end <= floor);
    (Slot { offset, size, word: abi.ptr }, private)
}

/// The value of `place` leaving each predecessor of block `bi`, when paths
/// joining before the call at `oi` set it differently and no one operand
/// reaches it ([`operand_at_place`]): a register ([`merged_versions`]) or an
/// outgoing stack slot ([`stack_merge`]). High writes a variable at the end
/// of each predecessor, as a φ's edge writes are (`Builder::merged_arg`).
#[allow(clippy::too_many_arguments)]
pub(super) fn merged_at_place(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    bi: usize,
    oi: usize,
    place: ArgPlace,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> Option<Vec<(usize, Operand)>> {
    match place {
        ArgPlace::Reg(r) => Some(
            merged_versions(ssa, sites, bi, oi, r)?
                .into_iter()
                .map(|(p, v)| (p, Operand::Value(v)))
                .collect(),
        ),
        ArgPlace::Frame { offset, size } => {
            stack_merge(ssa, frame, abi, bi, oi, offset, size, sites, meter)
        }
        ArgPlace::Unknown => None,
    }
}

/// The store of an outgoing stack argument leaving each predecessor of
/// block `bi`, when they differ: x86 `f(c ? 1 : 2)` compiled as a `push` on
/// each branch before one `call`. The ops of `bi` before `oi` leave the slot
/// alone, and every predecessor has its own unique store ([`stored_at`],
/// with the same rules for aliases and crossed calls); at least two of them
/// differ (one store on every path is [`operand_at_place`]'s answer).
#[allow(clippy::too_many_arguments)]
fn stack_merge(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    bi: usize,
    oi: usize,
    offset: i64,
    size: u16,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> Option<Vec<(usize, Operand)>> {
    let block = ssa.blocks.get(bi)?;
    if size == 0 || block.id == ssa.entry || block.preds.len() < 2 {
        return None;
    }
    let (slot, private) = frame_slot(ssa, frame, abi, sites, offset, size);
    let crossable = |at: u64| private && passing::above_arguments(frame, abi, sites, at, offset);
    if !matches!(scan_block(ssa, frame, block, oi, slot, private, &crossable, meter), Scan::Clear) {
        return None;
    }
    let mut out: Vec<(usize, Operand)> = Vec::new();
    for &pred in &block.preds {
        let p = pred.index();
        if p == bi || out.iter().any(|&(q, _)| q == p) {
            continue;
        }
        let end = ssa.blocks.get(p)?.ops.len();
        let value = stored_at(ssa, frame, p, end, slot, private, &crossable, meter)?;
        out.push((p, value));
    }
    let first = out.first()?.1;
    out.iter().any(|&(_, v)| v != first).then_some(out)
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

/// Ниже какого смещения кадра запись по адресу, не связанному с SP
/// (`Rel::Top`, константа), ничего не задевает: наименьший утёкший адрес
/// ([`crate::frame::frame_escapes`]) — объект от него тянется вверх, а
/// ниже указатель на кадр взять неоткуда (арифметика ниже начала объекта в
/// C не определена). Утечки нет — `i64::MAX`; смещение потеряно (`Lost`) —
/// `i64::MIN`, граница не известна.
fn escape_floor(ssa: &SsaFunc, frame: &Frame, abi: &Abi) -> i64 {
    crate::frame::frame_escapes(ssa, abi, &frame.rel, &frame.choices).iter().fold(
        i64::MAX,
        |m, e| match *e {
            Rel::Known(k) | Rel::Indexed(k) => m.min(k),
            _ => i64::MIN,
        },
    )
}

/// An outgoing stack argument: its offset, the bytes the callee reads, and
/// the stack word it sits in.
#[derive(Clone, Copy)]
struct Slot {
    offset: i64,
    size: u16,
    word: u16,
}

/// Every predecessor must provide the same store of the argument: of its
/// own width, or of the whole stack word starting at it — a narrow parameter
/// passed in a word (`push 0` for a `char`), whose low bytes the callee reads
/// on a little-endian stack; the argument is that word, as a register
/// argument is ([`super::Builder::register_word`]). Unknown aliases
/// and loops remain unresolved; the bounded walk never assumes a zero. A call
/// is crossed only when `crossable` proves it cannot reach the slot: no
/// escaped frame address covers it and it lies above the call's arguments
/// (x86: the early push of the next call's argument before a cleanup).
#[allow(clippy::too_many_arguments)]
fn stored_at(
    ssa: &SsaFunc,
    frame: &Frame,
    bi: usize,
    oi: usize,
    slot: Slot,
    private: bool,
    crossable: &dyn Fn(u64) -> bool,
    meter: &mut Meter,
) -> Option<Operand> {
    if slot.size == 0 {
        return None;
    }
    let mut pending = vec![(bi, oi, false)];
    let mut active = HashSet::new();
    let mut proven = HashSet::new();
    let mut result = None;
    while let Some((bi, oi, finish)) = pending.pop() {
        meter.spend_ops(1).ok()?;
        if finish {
            active.remove(&(bi, oi));
            proven.insert((bi, oi));
            continue;
        }
        if proven.contains(&(bi, oi)) {
            continue;
        }
        if !active.insert((bi, oi)) {
            return None;
        }
        let block = ssa.blocks.get(bi)?;
        let found = match scan_block(ssa, frame, block, oi, slot, private, crossable, meter) {
            Scan::Found(value) => Some(value),
            Scan::Clear => None,
            Scan::Blocked => return None,
        };
        if let Some(value) = found {
            if result.is_some_and(|old| old != value) {
                return None;
            }
            result = Some(value);
            active.remove(&(bi, oi));
            proven.insert((bi, oi));
        } else {
            if block.id == ssa.entry || block.preds.is_empty() {
                return None;
            }
            pending.push((bi, oi, true));
            for pred in &block.preds {
                let mut index = None;
                for (candidate, block) in ssa.blocks.iter().enumerate() {
                    meter.spend_ops(1).ok()?;
                    if block.id == *pred {
                        index = Some(candidate);
                        break;
                    }
                }
                let index = index?;
                pending.push((index, ssa.blocks[index].ops.len(), false));
            }
        }
    }
    result
}

/// What the ops of `block` before `oi` say about `slot`, read backwards.
enum Scan {
    /// The last store covering the slot, of an accepted width ([`stored_at`]).
    Found(Operand),
    /// Nothing touches the slot: the answer is in the predecessors.
    Clear,
    /// An alias, a barrier or a partial store: no answer.
    Blocked,
}

#[allow(clippy::too_many_arguments)]
fn scan_block(
    ssa: &SsaFunc,
    frame: &Frame,
    block: &vect_ir::SsaBlock,
    oi: usize,
    slot: Slot,
    private: bool,
    crossable: &dyn Fn(u64) -> bool,
    meter: &mut Meter,
) -> Scan {
    let Slot { offset, size, word } = slot;
    let Some(end) = offset.checked_add(i64::from(size)) else { return Scan::Blocked };
    let Some(ops) = block.ops.get(..oi) else { return Scan::Blocked };
    for op in ops.iter().rev() {
        if meter.spend_ops(1).is_err() {
            return Scan::Blocked;
        }
        if matches!(op.code, OpCode::Call | OpCode::CallInd) && crossable(op.addr) {
            continue;
        }
        if matches!(op.code, OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_))
            && !crate::precision::computes_float(op.code)
        {
            return Scan::Blocked;
        }
        if op.code != OpCode::Store {
            continue;
        }
        let address = match op.inputs.first() {
            Some(Operand::Value(v)) => match frame.rel.get(v.index()) {
                Some(Rel::Known(k)) => *k,
                // Не от SP, и адрес кадра не утекал — не наш слот.
                Some(Rel::Top) if private => continue,
                _ => return Scan::Blocked,
            },
            // Absolute stores cannot be proven disjoint from the stack —
            // unless no frame address ever escaped.
            Some(Operand::Const { .. }) if private => continue,
            _ => return Scan::Blocked,
        };
        let Some(&value) = op.inputs.get(1) else { return Scan::Blocked };
        let width = match value {
            Operand::Value(v) => match ssa.values.get(v.index()) {
                Some(v) => v.size,
                None => return Scan::Blocked,
            },
            Operand::Const { size, .. } => size,
        };
        let Some(stored_end) = address.checked_add(i64::from(width)) else {
            return Scan::Blocked;
        };
        if address < end && offset < stored_end {
            if address != offset || (width != size && (width < size || width > word)) {
                return Scan::Blocked;
            }
            return Scan::Found(value);
        }
    }
    Scan::Clear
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
        let mut places = arg_places(self.ssa, self.frame, self.abi, self.callees, op, &self.sites);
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
        operand_at_place(ssa, frame, abi, bi, oi, place, sites, &mut self.meter).is_some()
            || merged_at_place(ssa, frame, abi, bi, oi, place, sites, &mut self.meter).is_some()
            || self.all_placed(bi, oi, &self.words(place))
    }

    /// The stack words of an eight-byte argument, the high one first. x64 has
    /// only the low one: of a four-byte argument the caller stores that much.
    fn words(&self, place: ArgPlace) -> Vec<ArgPlace> {
        let ArgPlace::Frame { offset, size: 8 } = place else { return Vec::new() };
        let from = if self.abi.bits == 32 { &[4, 0][..] } else { &[0] };
        from.iter()
            .map(|at| ArgPlace::Frame { offset: offset.saturating_add(*at), size: 4 })
            .collect()
    }

    /// Whether every one of `words` has its value; an argument without them
    /// has none.
    fn all_placed(&mut self, bi: usize, oi: usize, words: &[ArgPlace]) -> bool {
        !words.is_empty() && words.iter().all(|&w| self.placed(bi, oi, w))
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
        let Some(sig) =
            self.sites.callee_key(self.ssa, prev).and_then(|k| self.sites.callee(self.callees, k))
        else {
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
            ArgPlace::Unknown => return None,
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
        if let Some(op) = operand_at_place(
            self.ssa,
            self.frame,
            self.abi,
            bi,
            oi,
            place,
            &self.sites,
            &mut self.meter,
        ) {
            return (self.intern_operand(&op), true);
        }
        if self.meter.exhausted().is_some() {
            self.spend();
        }
        if let Some(e) = self.merged_arg(bi, oi, place) {
            return (e, true);
        }
        if let Some(var) = self.passed_on_param(bi, oi, place) {
            return (self.intern(ExprKind::Var(var)), true);
        }
        let words = self.words(place);
        if self.all_placed(bi, oi, &words) {
            let code = if words.len() == 2 { OpCode::Piece } else { OpCode::IntZExt };
            let args = words.iter().map(|&w| self.intern_place(bi, oi, w).0).collect();
            return (self.intern(ExprKind::Op { code, args, size: 8 }), true);
        }
        let addr = self.ssa.blocks[bi].ops[oi].addr;
        let id = VarId(self.vars.len() as u32);
        let size = match place {
            // x86: a GPR argument is a word, not its eight-byte lifter slot.
            ArgPlace::Reg(r) if self.abi.bits == 32 && r.offset < 128 => r.size.min(self.abi.ptr),
            ArgPlace::Reg(r) => r.size,
            ArgPlace::Frame { size, .. } => size,
            ArgPlace::Unknown => self.abi.ptr,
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

    /// An argument merged from several paths ([`merged_at_place`]): a
    /// variable written at the end of each predecessor with the value
    /// leaving it, as a φ's edge writes are — not the value of one path.
    fn merged_arg(&mut self, bi: usize, oi: usize, place: ArgPlace) -> Option<ExprId> {
        let (ssa, frame, abi) = (self.ssa, self.frame, self.abi);
        let leaving =
            merged_at_place(ssa, frame, abi, bi, oi, place, &self.sites, &mut self.meter)?;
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
            ArgPlace::Unknown => return None,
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
