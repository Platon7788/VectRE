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
    Ok(match (returns.is_empty(), tail_points.is_empty()) {
        (true, false) => Exits { points: tail_points, assumed: true },
        (true, true) => Exits { points: Vec::new(), assumed: false },
        _ => Exits { points: returns, assumed: false },
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn infer_return(
    ssa: &SsaFunc,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    points: &[(usize, usize)],
    callers: &[CallerSite],
    callees: &[(u64, &Signature)],
) -> Option<Return> {
    // `edx` после вызова — это порча волатильного регистра, а не старшая
    // половина возврата, если только вызываемая сама не возвращает больше
    // слова (`return __alldiv(..)`). Неизвестная цель — не свидетель.
    let wide_call = |at: u64| {
        callees.iter().any(|&(a, sig)| {
            a == at && sig.ret.is_some_and(|r| r.kind == ValueKind::Int && r.size > abi.ptr)
        })
    };
    let wrote_hi = |h: ValueId, hi: Varnode| match ssa.values[h.index()].origin {
        Origin::Call { at } => wide_call(at),
        _ => !is_entry_of(ssa, h, hi),
    };
    let mut int: Option<u16> = None;
    let mut float: Option<u16> = None;
    for &(block, index) in points {
        // Целое: версия `rax`/`eax`, доходящая до выхода.
        for v in reaching(ssa, calls, entries, block, index, abi.ret_int) {
            if is_entry_of(ssa, v, abi.ret_int) {
                continue;
            }
            let mut width = width_of(ssa, defs, v, abi.ptr);
            // `edx:eax`: старшая половина тоже написана — возврат восьми байт.
            if let Some(hi) = abi.ret_hi
                && reaching(ssa, calls, entries, block, index, hi)
                    .iter()
                    .any(|&h| wrote_hi(h, hi))
            {
                width = 8;
            }
            int = Some(int.map_or(width, |w| w.max(width)));
        }
        // Вещественное: `xmm0`, если он есть у этой разрядности.
        let Some(ret_float) = abi.ret_float else { continue };
        for v in reaching(ssa, calls, entries, block, index, ret_float) {
            if is_entry_of(ssa, v, ret_float) {
                continue;
            }
            let width = width_of(ssa, defs, v, 8);
            float = Some(float.map_or(width, |w| w.max(width)));
        }
    }

    // Вызывающий, который читает результат, сильнее собственных признаков:
    // он видел, что значение кому-то нужно.
    let from_callers = if callers.iter().any(|c| c.ret_used == Some(ValueKind::Int)) {
        Some(ValueKind::Int)
    } else if callers.iter().any(|c| c.ret_used == Some(ValueKind::Float)) {
        Some(ValueKind::Float)
    } else {
        None
    };
    let width = |kind: ValueKind| match kind {
        ValueKind::Int => int.unwrap_or(abi.ptr),
        ValueKind::Float => float.unwrap_or(8),
    };
    match (from_callers, int, float) {
        (Some(kind), _, _) => {
            let size = width(kind);
            // CallerSite records kind, not which half of EDX:EAX was read.
            // A changed EDX is only own-code evidence for a wide return;
            // consuming EAX cannot promote that guessed width to confirmed.
            let confidence = if abi.bits == 32 && kind == ValueKind::Int && size > abi.ptr {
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
