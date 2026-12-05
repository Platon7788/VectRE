//! Шаг 4 кадра: выходы — `Return`, хвостовые переходы, их SP и `purge`.

use super::*;

pub(super) fn exits(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    noreturn_calls: &[u64],
    diagnostics: &mut Vec<Diagnostic>,
) -> Exits {
    let ptr = i64::from(abi.ptr);
    let mut returns = Vec::new();
    let mut tails = Vec::new();
    let mut purge: Option<u32> = None;
    let mut diag = |addr: u64, message: String| {
        diagnostics.push(Diagnostic { kind: DiagnosticKind::FrameUnbalanced, addr, message });
    };
    let starts: ImageHashSet<u64> = ssa.blocks.iter().map(|b| b.start).collect();
    for b in &ssa.blocks {
        for (i, op) in b.ops.iter().enumerate() {
            match op.code {
                OpCode::Return => {}
                OpCode::Branch | OpCode::CBranch | OpCode::BranchInd => {
                    // Косвенный переход из блока без преемников (не таблица
                    // `switch`) — тоже выход: переходник `jmp [__imp_x]`,
                    // хвостовой вызов через указатель. Без него у переходника
                    // «нет выхода», и неполнота переходила на каждого, кто
                    // его зовёт.
                    let indirect = op.code == OpCode::BranchInd;
                    if !(if indirect { b.succs.is_empty() } else { leaves(&starts, op) }) {
                        continue;
                    }
                    let sp = sp_before(ssa, abi, rel, b, i);
                    // Косвенный — выход, только если кадр уже снят (SP входа):
                    // со смещённым SP это переход внутри функции, чья таблица
                    // не прочиталась (`switch`), а не хвост.
                    if indirect && sp != Rel::Known(0) {
                        continue;
                    }
                    tails.push((op.addr, sp));
                    match sp {
                        Rel::Known(0) => {}
                        Rel::Known(k) => diag(
                            op.addr,
                            format!("SP у хвостового перехода смещён на {k} относительно входа"),
                        ),
                        _ => diag(op.addr, "SP у хвостового перехода неизвестен".into()),
                    }
                    continue;
                }
                _ => continue,
            }
            // До `ret`: адрес того `Load`, что достал адрес возврата.
            let before = value_in(op, 0)
                .and_then(|t| def_op(ssa, defs, t))
                .filter(|d| d.code == OpCode::Load)
                .and_then(|d| value_in(d, 0))
                .map_or(Rel::Bottom, |a| rel_of(rel, a));
            // После: последняя запись SP этой же инструкции.
            let after = b.ops[..i]
                .iter()
                .rev()
                .find(|o| o.addr == op.addr && writes_sp(ssa, abi, o))
                .and_then(|o| o.output)
                .map_or(Rel::Bottom, |v| rel_of(rel, v));
            returns.push((op.addr, after));
            match (before, after) {
                // Смещения SP — входные данные (`add rsp, K` с любым K): разность
                // без переполнения, иначе шаг не известен (DEC-18).
                (Rel::Known(bef), Rel::Known(aft)) => match aft
                    .checked_sub(bef)
                    .and_then(|d| d.checked_sub(ptr))
                    .ok_or(())
                    .and_then(|d| u32::try_from(d).map_err(|_| ()))
                {
                    Ok(p) => {
                        // `sub rsp, 8; ret` / `push rbx; ret`: шаг известен,
                        // но выход не сойдётся — причина нужна здесь, иначе
                        // `balanced == false` останется без диагностики.
                        if bef != 0 {
                            diag(
                                op.addr,
                                format!("SP перед ret смещён на {bef} относительно входа"),
                            );
                        }
                        match purge {
                            None => purge = Some(p),
                            Some(q) if q != p => {
                                diag(op.addr, format!("разные ret imm: {q} и {p}"));
                            }
                            Some(_) => {}
                        }
                    }
                    Err(_) => diag(
                        op.addr,
                        format!("шаг SP у ret ({}) меньше ширины адреса возврата", aft - bef),
                    ),
                },
                (_, Rel::Known(_)) => diag(op.addr, "SP перед ret неизвестен".into()),
                _ => diag(op.addr, "SP на выходе неизвестен".into()),
            }
        }
    }
    let exitless = returns.is_empty() && tails.is_empty();
    let never_returns = exitless && never_leaves(ssa, noreturn_calls);
    if exitless && !never_returns {
        diag(ssa.entry_addr, "в функции нет выхода: ни Return, ни хвостового перехода".into());
    }
    // `purge == None` при непустых `returns` — ни у одного шаг не известен,
    // и выход не сбалансирован; при пустых — балансируют одни хвосты.
    let returns_ok = match purge {
        Some(p) => returns.iter().all(|&(_, a)| a == Rel::Known(ptr + i64::from(p))),
        None => returns.is_empty(),
    };
    let tails_ok = tails.iter().all(|&(_, sp)| sp == Rel::Known(0));
    let balanced = never_returns || (!exitless && returns_ok && tails_ok);
    Exits { returns, tails, purge, balanced }
}

/// Управление из функции не уходит: нет `BranchInd` (его цель не видна —
/// может быть и выходом), и каждый блок без преемников кончается вызовом из
/// `noreturn_calls` или ловушкой (`int 29h`, `ud2` — `Intrinsic`) (последняя
/// **инструкция** блока: за `Call` построитель
/// кладёт ещё сдвиг SP того же адреса).
fn never_leaves(ssa: &SsaFunc, noreturn_calls: &[u64]) -> bool {
    ssa.blocks.iter().all(|b| {
        !b.ops.iter().any(|op| op.code == OpCode::BranchInd)
            && (!b.succs.is_empty()
                // Ловушка (`int 29h` — `__fastfail`, `ud2`): дизассемблер
                // кончает на ней блок без преемников, подъём — `Intrinsic`.
                || b.ops.last().is_some_and(|last| matches!(last.code, OpCode::Intrinsic(id) if vect_lift::x86::is_trap(id)))
                || b.ops.last().is_some_and(|last| {
                    noreturn_calls.binary_search(&last.addr).is_ok()
                        && b.ops
                            .iter()
                            .rev()
                            .take_while(|op| op.addr == last.addr)
                            .any(|op| matches!(op.code, OpCode::Call | OpCode::CallInd))
                }))
    })
}

/// Уводит ли `Branch`/`CBranch` из функции: цель — константа не из начал
/// блоков. Константа на начало блока — обычное ребро CFG; вычисленная цель
/// — не хвост (это `BranchInd`, у него цели нет).
fn leaves(starts: &ImageHashSet<u64>, op: &SsaOp) -> bool {
    match op.inputs.first() {
        Some(Operand::Const { value, .. }) => !starts.contains(value),
        _ => false,
    }
}

/// SP, доходящий до операции `b.ops[before]`: последняя запись слота SP в
/// блоке до неё; иначе φ блока по SP; иначе объединение версий SP на выходах
/// предшественников (`live_out_candidates` — DCE укореняет по ним ровно ту
/// версию, что доходит до точки выхода) — и `Known(0)` у входного блока,
/// чей `Entry` предшественником не назван (у синтетического входа список
/// пуст). Блок без предшественников и без записей — `Bottom`.
fn sp_before(ssa: &SsaFunc, abi: &Abi, rel: &[Rel], b: &SsaBlock, before: usize) -> Rel {
    if let Some(v) =
        b.ops[..before].iter().rev().find(|o| writes_sp(ssa, abi, o)).and_then(|o| o.output)
    {
        return rel_of(rel, v);
    }
    let is_sp = |v: ValueId| {
        ssa.values.get(v.index()).is_some_and(|d| d.location == Location::Slot(abi.sp))
    };
    if let Some(phi) = b.phis.iter().find(|p| is_sp(p.output)) {
        return rel_of(rel, phi.output);
    }
    let real_entry = if ssa.synthetic_entry {
        ssa.block(ssa.entry).succs.first().copied()
    } else {
        Some(ssa.entry)
    };
    let mut sp = if Some(b.id) == real_entry { Rel::Known(0) } else { Rel::Bottom };
    for &pred in &b.preds {
        for &(slot, v) in &ssa.block(pred).live_out_candidates {
            if slot == abi.sp {
                sp = sp.join(rel_of(rel, v));
            }
        }
    }
    sp
}
