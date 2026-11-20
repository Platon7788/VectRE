//! Выходы функции, тип возврата, сохранённые регистры и noreturn — для вывода сигнатуры.

use super::*;

// ── Выходы, возврат, сохранённые регистры, noreturn ──────────────────────

pub(super) fn exits(ssa: &SsaFunc, frame: &Frame, meter: &mut Meter) -> Result<Exits, Exhausted> {
    let tails: ImageHashSet<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    let mut returns = Vec::new();
    let mut tail_points = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            match op.code {
                OpCode::Return => returns.push((bi, oi)),
                OpCode::Branch | OpCode::CBranch if tails.contains(&op.addr) => {
                    tail_points.push((bi, oi));
                }
                _ => {}
            }
        }
    }
    // «Выход предположен» — только там, где выход правда есть, но не
    // `Return`: у функции без единого выхода (`noreturn`) предполагать
    // нечего, и ограничивать её уверенность не за что.
    let mut balanced_tails: Vec<u64> =
        frame.tails.iter().filter(|&&(_, sp)| sp == Rel::Known(0)).map(|&(at, _)| at).collect();
    balanced_tails.sort_unstable();
    Ok(match (returns.is_empty(), tail_points.is_empty()) {
        (true, false) => Exits { points: tail_points, assumed: true, balanced_tails },
        (true, true) => Exits { points: Vec::new(), assumed: false, balanced_tails },
        _ => Exits { points: returns, assumed: false, balanced_tails },
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn infer_return(
    ssa: &SsaFunc,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    exits: &Exits,
    callers: &[CallerSite],
    callees: &[(u64, &Signature)],
    hints: &ReturnHints,
) -> Option<Return> {
    let points = exits.points.as_slice();
    let demand = hints.demand;
    // `edx` после вызова — это порча волатильного регистра, а не старшая
    // половина возврата, если только вызываемая сама не возвращает больше
    // слова (`return __alldiv(..)`). Неизвестная цель — не свидетель.
    let wide_call = |at: u64| {
        callees.iter().any(|&(a, sig)| {
            a == at && sig.ret.is_some_and(|r| r.kind == ValueKind::Int && r.size > abi.ptr)
        })
    };
    // Своя запись `edx` — старшая половина возврата, только если её
    // вычислили ради выхода: значение, которое функция сама читает
    // операцией (адрес, операнд, сравнение), — остаток вычисления, который
    // просто дожил до `ret` (`mov edx, [ecx+8]; mov [eax], edx; ret`).
    let read = if abi.ret_hi.is_some() { low_bytes_read(ssa, abi.ptr) } else { Vec::new() };
    let phi_args = super::neighbours::phi_args(ssa);
    // Every leaf behind the phis must be a high half: compiled code sets EDX
    // on every path of a wide return, so a path where it is the entry value
    // or a call's leftover means the EDX at the exit is a leftover too.
    let wrote_hi = |h: ValueId, hi: Varnode| {
        let mut stack = vec![h];
        let mut seen = ImageHashSet::default();
        while let Some(v) = stack.pop() {
            if !seen.insert(v) {
                continue;
            }
            let def = ssa.values[v.index()];
            let for_exit = match def.origin {
                Origin::Call { at } => wide_call(at),
                Origin::Entry => false,
                Origin::Phi => {
                    stack.extend(
                        phi_args.get(&v).into_iter().flat_map(|a| a.iter().map(|&(_, x)| x)),
                    );
                    false
                }
                Origin::Op => {
                    def.location == Location::Slot(hi)
                        && !read.get(v.index()).copied().unwrap_or(false)
                        && high_half_value(ssa, defs, v, abi.ptr)
                }
            };
            if !for_exit && !matches!(def.origin, Origin::Phi) {
                return false;
            }
        }
        true
    };
    // x86: an `eax` leaf at an exit is the function's own integer when an
    // operation computed it, or a call whose callee returns an integer or
    // is not known; a call to a callee without an integer return leaves
    // only its clobber there (`void_leaf`), which is no result.
    let x86 = abi.bits == 32;
    let callee_ret = |at: u64| callees.iter().find(|&&(a, _)| a == at).map(|&(_, sig)| sig.ret);
    let call_at = if x86 && !hints.kept.is_empty() { call_ops(ssa) } else { Default::default() };
    let (mut op_leaf, mut void_leaf) = (false, false);
    let mut own_int = |v: ValueId| -> bool {
        if !x86 {
            return true;
        }
        let (mut counts, mut stack, mut seen) = (false, vec![v], ImageHashSet::default());
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            match ssa.values[x.index()].origin {
                Origin::Phi => stack
                    .extend(phi_args.get(&x).into_iter().flat_map(|a| a.iter().map(|&(_, y)| y))),
                Origin::Op => {
                    op_leaf = true;
                    counts = true;
                }
                Origin::Call { at } => match callee_ret(at) {
                    Some(Some(r)) if r.kind == ValueKind::Int => counts = true,
                    // A callee keeping `eax` (the /GS cookie check after
                    // `mov eax, 1`): the leaf is the value before the call.
                    _ if hints.kept.binary_search(&at).is_ok() => {
                        if let Some(&(bi, oi)) = call_at.get(&at) {
                            stack.extend(reaching(ssa, calls, entries, bi, oi, abi.ret_int));
                        }
                    }
                    Some(_) => void_leaf = true,
                    None => counts = true,
                },
                Origin::Entry => {}
            }
        }
        counts
    };
    // Own evidence for EDX:EAX holds only when it holds at every exit.
    let mut wide_everywhere = abi.ret_hi.is_some();
    let mut int: Option<u16> = None;
    let mut float: Option<u16> = None;
    for &(block, index) in points {
        // Хвостовой переход в функцию с известной сигнатурой: результат
        // выхода — её результат (`return g(..)`), а не то, что лежит в
        // `eax` у перехода (остаток прежнего вызова, который `g` затрёт).
        match tail_callee_ret(ssa, callees, &exits.balanced_tails, block, index) {
            Some(TailRet::Never) => continue,
            Some(TailRet::Returns(r)) => {
                match r {
                    Some(r) if r.kind == ValueKind::Int => {
                        int = Some(int.map_or(r.size, |w| w.max(r.size)));
                        wide_everywhere &= r.size > abi.ptr;
                    }
                    Some(r) => float = Some(float.map_or(r.size, |w| w.max(r.size))),
                    None => wide_everywhere = false,
                }
                continue;
            }
            None => {}
        }
        // Целое: версия `rax`/`eax`, доходящая до выхода.
        for v in reaching(ssa, calls, entries, block, index, abi.ret_int) {
            if is_entry_of(ssa, v, abi.ret_int) || !own_int(v) {
                continue;
            }
            let width = width_of(ssa, defs, v, abi.ptr);
            if let Some(hi) = abi.ret_hi {
                let his = reaching(ssa, calls, entries, block, index, hi);
                wide_everywhere &= !his.is_empty() && his.iter().all(|&h| wrote_hi(h, hi));
            }
            int = Some(int.map_or(width, |w| w.max(width)));
        }
        // Вещественное: `xmm0`, если он есть у этой разрядности.
        let Some(ret_float) = abi.ret_float else { continue };
        for v in reaching(ssa, calls, entries, block, index, ret_float) {
            if is_entry_of(ssa, v, ret_float) {
                continue;
            }
            // x86 `ST0`: a stack value an x87 pop moved there, or a callee's
            // result passed through, is no result of this function.
            if abi.bits == 32 && super::x87::moved_only(ssa, defs, v) {
                continue;
            }
            let width = width_of(ssa, defs, v, 8);
            float = Some(float.map_or(width, |w| w.max(width)));
        }
    }

    // `edx:eax`: старшая половина написана у каждого выхода — восемь байт.
    if wide_everywhere && int.is_some() {
        int = Some(8);
    }

    // x86 `edx:eax`: вызывающие сильнее своих признаков и тут. Компилятор
    // не читает после вызова испорченный регистр — читающий `edx` видел
    // старшую половину возврата. Вызывающие есть, и ни один `edx` не читает
    // и не отдаёт дальше в свой выход — возврат слово, а `edx` у выхода —
    // остаток вычисления (`mov edx, [ecx+8]` по дороге).
    let hi_read = callers.iter().any(|c| c.ret_hi == HighHalf::Read);
    if abi.ret_hi.is_some() {
        if hi_read {
            int = Some(int.map_or(8, |w| w.max(8)));
        } else if !callers.is_empty() && callers.iter().all(|c| c.ret_hi == HighHalf::Unused) {
            int = int.map(|w| w.min(abi.ptr));
        }
    }

    // Вызывающий, который читает результат, сильнее собственных признаков:
    // он видел, что значение кому-то нужно.
    // x86: a caller's `Float` is strict — it stores the callee's `ST0` and
    // never reads `eax` for its value ([`super::sites`]); another caller's
    // `Int` may be only a rebuilt `eax` slot, so `Float` wins.
    let x87_float = abi.bits == 32 && callers.iter().any(|c| c.ret_used == Some(ValueKind::Float));
    // x86: the integer demand is resolved over the callers' graph
    // ([`Demand`]): a caller passing the result to its own exit counts as
    // much as its own result is needed.
    let int_read = if x86 {
        demand == Demand::Read
    } else {
        callers.iter().any(|c| c.ret_used == Some(ValueKind::Int))
    };
    let from_callers = if x87_float {
        Some(ValueKind::Float)
    } else if hi_read || int_read {
        Some(ValueKind::Int)
    } else if callers.iter().any(|c| c.ret_used == Some(ValueKind::Float)) {
        Some(ValueKind::Float)
    } else {
        None
    };
    // x86 without a reading caller: nobody needs an integer (`Unused`), or
    // nobody is known to and every integer the exits carry is a void
    // callee's clobber — no own operation computed one.
    if x86
        && from_callers.is_none()
        && (demand == Demand::Unused || (demand == Demand::Unknown && void_leaf && !op_leaf))
    {
        int = None;
    }
    let width = |kind: ValueKind| match kind {
        ValueKind::Int => int.unwrap_or(abi.ptr),
        ValueKind::Float => float.unwrap_or(8),
    };
    match (from_callers, int, float) {
        (Some(kind), _, _) => {
            let size = width(kind);
            // A wide x86 return is confirmed only by a caller that reads EDX;
            // a changed EDX alone is own-code evidence, and consuming EAX
            // cannot promote that guessed width to confirmed.
            let confidence =
                if abi.bits == 32 && kind == ValueKind::Int && size > abi.ptr && !hi_read {
                    Confidence::Hypothesis
                } else {
                    Confidence::Confirmed
                };
            Some(Return { kind, size, confidence })
        }
        (None, Some(size), _) => {
            Some(Return { kind: ValueKind::Int, size, confidence: Confidence::Hypothesis })
        }
        (None, None, Some(size)) => {
            Some(Return { kind: ValueKind::Float, size, confidence: Confidence::Hypothesis })
        }
        (None, None, None) => None,
    }
}

/// Своя запись `edx` — старшая половина по форме: старшее слово значения
/// шире слова (`mul`/`imul`/`cdq` — `SubPiece(x, ≥ptr)`) или константа
/// (`xor edx, edx`, `mov edx, -1`). x86 пишет `edx` в восьмибайтный слот
/// `Piece(SubPiece(старый, 4), новое)` — смотрим на новое слово. Прочее
/// (`sub edx, 2` индекса `switch`, адрес, загрузка) без вызывающего,
/// читающего `edx`, — остаток вычисления: `lua_topointer` выходил
/// `uint64_t` с индексом таблицы переходов в старшей половине.
fn high_half_value(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId, ptr: u16) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    let word = match op.code {
        OpCode::Piece if op.inputs.len() == 2 => &op.inputs[1],
        OpCode::Copy | OpCode::IntZExt if op.inputs.len() == 1 => &op.inputs[0],
        _ => return false,
    };
    let src = match word {
        Operand::Const { .. } => return true,
        Operand::Value(w) => *w,
    };
    let Some(src_op) = def_op(ssa, defs, src) else { return false };
    match src_op.code {
        OpCode::SubPiece => {
            let wide = operand_width(ssa, src_op.inputs.first()).is_some_and(|w| w > ptr);
            let upper = matches!(src_op.inputs.get(1), Some(Operand::Const { value, .. }) if *value >= u64::from(ptr));
            wide && upper
        }
        OpCode::Copy => matches!(src_op.inputs.first(), Some(Operand::Const { .. })),
        _ => false,
    }
}

/// Входное ли это значение того же слота — то есть «регистр не тронут».
pub(super) fn is_entry_of(ssa: &SsaFunc, v: ValueId, slot: Varnode) -> bool {
    let def = ssa.values[v.index()];
    def.origin == Origin::Entry && def.location == Location::Slot(slot)
}

/// Ширина значения, попавшего в слот возврата: лифтер пишет узкий регистр
/// либо расширением (`IntZExt` на x64), либо сборкой слота из половин
/// (`Piece` — на x86 и для `al`/`ax`). Всё остальное — `default`.
fn width_of(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId, default: u16) -> u16 {
    let Some(op) = def_op(ssa, defs, v) else { return default };
    match op.code {
        OpCode::IntZExt => match operand_width(ssa, op.inputs.first()) {
            Some(w) if w < default => w,
            _ => default,
        },
        OpCode::Piece => {
            // Старая половина слота приходит `SubPiece` прежней версии —
            // ширину даёт другая, новая.
            let old_first = op.inputs.first().and_then(as_value).is_some_and(|x| {
                is_sub_piece_of_slot(ssa, defs, x, ssa.values[v.index()].location)
            });
            let new = if old_first { op.inputs.get(1) } else { op.inputs.first() };
            match operand_width(ssa, new) {
                Some(w) if w < default => w,
                _ => default,
            }
        }
        _ => default,
    }
}

/// Кусок прежней версии того же слота: так лифтер сохраняет нетронутую
/// половину при записи узкого регистра.
fn is_sub_piece_of_slot(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    slot: Location,
) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    op.code == OpCode::SubPiece
        && op
            .inputs
            .first()
            .and_then(as_value)
            .is_some_and(|x| ssa.values[x.index()].location == slot)
}

fn as_value(operand: &Operand) -> Option<ValueId> {
    match *operand {
        Operand::Value(v) => Some(v),
        Operand::Const { .. } => None,
    }
}

fn operand_width(ssa: &SsaFunc, operand: Option<&Operand>) -> Option<u16> {
    match operand? {
        Operand::Value(v) => Some(ssa.values[v.index()].size),
        Operand::Const { size, .. } => Some(*size),
    }
}

/// Неволатильные регистры, доходящие до каждого `Return` входным значением
/// — прямо или восстановленные из своего слота `Saved`.
#[allow(clippy::too_many_arguments)]
pub(super) fn preserved(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    points: &[(usize, usize)],
    meter: &mut Meter,
) -> Result<Vec<Varnode>, Exhausted> {
    if points.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for &r in abi.nonvolatile {
        meter.spend_ops(1)?;
        let kept = points.iter().all(|&(block, index)| {
            reaching(ssa, calls, entries, block, index, r)
                .iter()
                .all(|&v| is_entry_of(ssa, v, r) || restores(ssa, frame, defs, v, r))
        });
        if kept {
            out.push(r);
        }
    }
    Ok(out)
}

/// Восстановлено ли значение `v` из слота `Saved { reg }`: `Load` по адресу
/// `Known(k)` — возможно, через `Copy`, который оставляет после себя
/// протяжка копий на `pop reg`.
pub(super) fn restores(
    ssa: &SsaFunc,
    frame: &Frame,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    reg: Varnode,
) -> bool {
    let mut cur = v;
    for _ in 0..ssa.values.len() {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        match op.code {
            OpCode::Copy => match op.inputs.first().and_then(as_value) {
                Some(next) => cur = next,
                None => return false,
            },
            OpCode::Load => {
                let Some(addr) = op.inputs.first().and_then(as_value) else { return false };
                let Some(Rel::Known(k)) = frame.rel.get(addr.index()).copied() else {
                    return false;
                };
                return slot_at(frame, k).is_some_and(|s| s.kind == SlotKind::Saved { reg });
            }
            _ => return false,
        }
    }
    false
}

/// Что хвостовой выход говорит о возврате ([`tail_callee_ret`]).
enum TailRet {
    /// Цель не возвращается: выход не возврат и о нём не говорит.
    Never,
    /// Возврат цели (`None` — цель ничего не возвращает).
    Returns(Option<Return>),
}

/// Выход `(block, index)` — хвостовой переход с SP входа (`balanced` —
/// адреса таких, по возрастанию) в функцию с **подтверждённой** сигнатурой:
/// её возврат. Со смещённым SP цель возвращается не в вызывающего этой
/// функции так, как вернулась бы эта; сигнатура-гипотеза (выходы цели сами
/// предположены — переходник, — соглашение или возврат догадка, локальная
/// сигнатура без соседей) не вправе ни назначить возврат, ни стереть его в
/// `void`: `lua-x64-O2` `f_call` → `luaD_callnoyield` (переходник с
/// возвратом от вызывающего, который результат лишь отдаёт дальше) выходил
/// `Int:8` вместо `void`. `None` — не такой выход: решает прежний вывод по
/// `eax` у перехода.
fn tail_callee_ret(
    ssa: &SsaFunc,
    callees: &[(u64, &Signature)],
    balanced: &[u64],
    block: usize,
    index: usize,
) -> Option<TailRet> {
    let op = ssa.blocks.get(block)?.ops.get(index)?;
    if !matches!(op.code, OpCode::Branch | OpCode::CBranch)
        || balanced.binary_search(&op.addr).is_err()
    {
        return None;
    }
    let &(_, sig) = callees.iter().find(|&&(at, _)| at == op.addr)?;
    if sig.noreturn {
        return Some(TailRet::Never);
    }
    (sig.confidence == Confidence::Confirmed).then_some(TailRet::Returns(sig.ret))
}

/// Не возвращает ли функция управление — по форме её выходов.
pub(super) fn noreturn(ssa: &SsaFunc, frame: &Frame, meter: &mut Meter) -> Result<bool, Exhausted> {
    if !frame.tails.is_empty() {
        return Ok(false);
    }
    for b in &ssa.blocks {
        for op in &b.ops {
            meter.spend_ops(1)?;
            if matches!(op.code, OpCode::Return | OpCode::BranchInd) {
                return Ok(false);
            }
        }
    }
    for b in &ssa.blocks {
        if !b.succs.is_empty() {
            continue;
        }
        // Последняя инструкция блока, а не последняя операция: за `Call`
        // построитель кладёт ещё сдвиг SP с тем же адресом.
        let Some(last) = b.ops.last().map(|op| op.addr) else { return Ok(false) };
        let ends_in_call = b
            .ops
            .iter()
            .rev()
            .take_while(|op| op.addr == last)
            .any(|op| matches!(op.code, OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_)));
        if !ends_in_call {
            return Ok(false);
        }
    }
    Ok(true)
}
