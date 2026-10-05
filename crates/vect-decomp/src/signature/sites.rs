//! Точка вызова глазами вызывающего и достигающие версии слотов.

use super::*;

// ── Точка вызова глазами вызывающего ─────────────────────────────────────

/// Что кладёт и что читает вызывающий в точке `at`; `None`, если по этому
/// адресу вызова нет.
pub fn caller_site(ssa: &SsaFunc, frame: &Frame, abi: &Abi, at: u64) -> Option<CallerSite> {
    caller_site_in(&SiteCtx::new(ssa), ssa, frame, abi, at)
}

/// [`caller_site`] для многих точек вызова одной функции — по одному ответу
/// на каждый адрес из `ats`, в том же порядке. Карты функции ([`SiteCtx`])
/// считаются один раз на все точки, а не на каждую.
pub fn caller_sites(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    ats: &[u64],
) -> Vec<Option<CallerSite>> {
    let ctx = SiteCtx::new(ssa);
    ats.iter().map(|&at| caller_site_in(&ctx, ssa, frame, abi, at)).collect()
}

/// [`caller_site`] на заранее посчитанных картах функции.
pub(crate) fn caller_site_in(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    at: u64,
) -> Option<CallerSite> {
    let (block, index) = ctx.call_ops.get(&at).copied()?;
    let calls = &ctx.calls;
    let entries = &ctx.entries;

    let mut placed: Vec<(usize, ValueKind)> = Vec::new();
    // Ближайший предшествующий вызов **того же блока** — половина условия
    // R18; вторая половина (в слот между ним и `at` никто не писал) выходит
    // из `reaching` даром: она отдаёт последнее определение слота, и будь
    // между ними запись, версия была бы `Origin::Op`.
    let prev_call = ssa.blocks[block].ops[..index]
        .iter()
        .rev()
        .find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr);
    let positions = abi.int_args.len().max(abi.fastcall_args.len()).max(abi.float_args.len());
    for i in 0..positions {
        let int_reg = if abi.bits == 64 { abi.int_args.get(i) } else { abi.fastcall_args.get(i) };
        // Положил — значит **написал операцией**. Ни входное значение
        // (регистр не тронут), ни синтезированный результат предыдущего
        // вызова (`Origin::Call`) аргументом не являются: волатильный
        // регистр после чужого `call` перекрыт остатком этого вызова, и
        // спрашивать «не `Origin::Entry`» значило бы считать мусор
        // аргументом (R17, задача 5b). Единственная оговорка — [`passed_on`]
        // (R18).
        let defined = |r: Option<&Varnode>| {
            r.is_some_and(|&r| {
                reaching(ssa, calls, entries, block, index, r).iter().any(|&v| {
                    match ssa.values[v.index()].origin {
                        Origin::Op | Origin::Phi => true,
                        Origin::Call { at } => passed_on(abi, r, at, prev_call),
                        Origin::Entry => false,
                    }
                })
            })
        };
        if defined(int_reg) {
            placed.push((i, ValueKind::Int));
        } else if defined(abi.float_args.get(i)) {
            placed.push((i, ValueKind::Float));
        }
    }
    let site = frame.calls.iter().find(|c| c.at == at);
    for arg in site.iter().flat_map(|c| &c.stack_args) {
        placed.push((arg.index, ValueKind::Int));
    }
    placed.sort_by_key(|&(i, _)| i);
    placed.dedup_by_key(|&mut (i, _)| i);

    let used = |slot: Option<Varnode>| {
        slot.is_some_and(|slot| {
            calls.get(&at).into_iter().flatten().any(|&v| {
                ssa.values[v.index()].location == Location::Slot(slot) && ssa.uses_of(v) > 0
            })
        })
    };
    let ret_used = if used(Some(abi.ret_int)) {
        Some(ValueKind::Int)
    } else if used(abi.ret_float) {
        Some(ValueKind::Float)
    } else {
        None
    };

    Some(CallerSite {
        caller: ssa.entry_addr,
        at,
        placed,
        cleanup: site.map_or(0, |c| c.cleanup),
        ret_used,
    })
}

/// Единственная оговорка к «положил — значит написал операцией» (R18,
/// задача 5b): результат вызова, переданный дальше **как есть**.
///
/// На Win64 `float_args[0]` и `ret_float` — один и тот же варнод (`xmm0`),
/// поэтому `f(g())` с `double` компилируется без единой инструкции между
/// вызовами: `g` кладёт результат в `xmm0`, `f` его оттуда и берёт. Версия,
/// достигающая вызова `f`, — синтезированный `Origin::Call` вызова `g`, и
/// одно правило R17 потеряло бы здесь **настоящий** аргумент.
///
/// Оговорка узкая — конъюнкция трёх условий, а не «любой `Origin::Call` на
/// аргументном регистре»:
///
/// 1. `at` — ближайший предшествующий вызов **того же блока** (`prev`);
/// 2. между ним и точкой вызова в слот никто не писал — иначе `reaching`
///    отдала бы `Origin::Op`, и оговорка не понадобилась бы;
/// 3. слот — регистр возврата своего рода: `abi.ret_float` или `abi.ret_int`
///    там, где тот же регистр является ещё и аргументным (на Win64 и x86 не
///    является, поэтому целочисленный путь оговорки не касается вовсе:
///    `RAX` не аргумент, а `ECX`/`EDX` не возврат).
///
/// Всё прочее остаётся остатком чужого вызова.
fn passed_on(abi: &Abi, slot: Varnode, at: u64, prev: Option<u64>) -> bool {
    prev == Some(at) && (abi.ret_float == Some(slot) || abi.ret_int == slot)
}

// ── Достигающие версии ───────────────────────────────────────────────────

/// Версии слота `slot`, достигающие операции `op_index` блока `block` (сама
/// операция не в счёт).
///
/// Тот же обход, что `reaching_roots` в DCE, но по одному слоту и до одной
/// операции: объединение `live_out_candidates` предшественников, поверх —
/// φ блока, поверх — записи блока до операции, и `Call`-значения вызова,
/// если вызов был раньше. Пусто на входе функции (у входного блока нет
/// предшественников, у синтетического их и подавно) — тогда ответ —
/// `Entry`-значение слота. Пусто и тогда, когда входного значения у слота
/// нет вовсе: построитель заводит их только по чтению, и слот, который
/// функция не трогает, а после вызова перекрывает `CALL_RESULT`, остаётся
/// без версии.
///
/// **Предусловие для чтения пустого ответа как «регистр не тронут».**
/// Так его можно понимать только в точках, где DCE укореняет живые версии,
/// — перед `Call`/`CallInd`/`Return`/`BranchInd` и перед
/// `Branch`/`CBranch` наружу функции (`dce.rs`, `reaching_roots`); ядро
/// спрашивает только их. В произвольной точке блока пустой ответ значит
/// лишь «версия сюда не дошла или её удалил DCE»: после прохода
/// `live_out_candidates` неполон (`ssa.rs`, `SsaFunc::compact`), и
/// отсутствие версии там — не утверждение о регистре.
///
/// # Panics
///
/// Паникует, если `block` получен от другой функции — как
/// [`SsaFunc::block`].
pub fn reaching_versions(
    ssa: &SsaFunc,
    block: BlockId,
    op_index: usize,
    slot: Varnode,
) -> SmallVec<[ValueId; 2]> {
    reaching(ssa, &ssa.call_results(), &entry_values(ssa), block.index(), op_index, slot)
}

/// [`reaching_versions`] на заранее посчитанных картах функции.
pub(crate) fn reaching_in(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    block: BlockId,
    op_index: usize,
    slot: Varnode,
) -> SmallVec<[ValueId; 2]> {
    reaching(ssa, &ctx.calls, &ctx.entries, block.index(), op_index, slot)
}

/// Рабочая форма [`reaching_versions`]: карты вызовов и входных значений
/// считаются один раз на всю сигнатуру, а не на каждый слот.
pub(super) fn reaching(
    ssa: &SsaFunc,
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    block: usize,
    op_index: usize,
    slot: Varnode,
) -> SmallVec<[ValueId; 2]> {
    let b = &ssa.blocks[block];
    let mut cur: SmallVec<[ValueId; 2]> = SmallVec::new();
    for &pred in &b.preds {
        for &(s, v) in &ssa.block(pred).live_out_candidates {
            if s == slot && !cur.contains(&v) {
                cur.push(v);
            }
        }
    }
    let here = |v: ValueId| ssa.values[v.index()].location == Location::Slot(slot);
    if let Some(phi) = b.phis.iter().find(|p| here(p.output)) {
        cur = SmallVec::from_slice(&[phi.output]);
    }
    for op in b.ops.iter().take(op_index) {
        if let Some(o) = op.output
            && here(o)
        {
            cur = SmallVec::from_slice(&[o]);
        }
        if matches!(op.code, OpCode::Call | OpCode::CallInd)
            && let Some(&v) = calls.get(&op.addr).into_iter().flatten().find(|&&v| here(v))
        {
            cur = SmallVec::from_slice(&[v]);
        }
    }
    if cur.is_empty()
        && let Some(&v) = entries.get(&slot)
    {
        cur.push(v);
    }
    cur
}

/// `Entry`-значение каждого слота — по одному на слот.
///
/// Собирается обходом, а не индексом по `values`: `ValueId` снаружи
/// `vect-ir` не сконструировать, и единственный способ получить его —
/// встретить. Встречается каждое существующее входное значение: построитель
/// заводит их только по чтению, а всякое чтение — либо вход операции, либо
/// аргумент φ, либо снимок `live_out_candidates`, который он делает по всем
/// слотам всех настоящих блоков.
pub(super) fn entry_values(ssa: &SsaFunc) -> ImageHashMap<Varnode, ValueId> {
    let mut out: ImageHashMap<Varnode, ValueId> = ImageHashMap::default();
    let note = |v: ValueId, out: &mut ImageHashMap<Varnode, ValueId>| {
        let def = ssa.values[v.index()];
        if let (Origin::Entry, Location::Slot(slot)) = (def.origin, def.location) {
            out.entry(slot).or_insert(v);
        }
    };
    for b in &ssa.blocks {
        for &(_, v) in &b.live_out_candidates {
            note(v, &mut out);
        }
        for phi in &b.phis {
            for &(_, v) in &phi.args {
                note(v, &mut out);
            }
        }
        for op in &b.ops {
            for input in &op.inputs {
                if let Operand::Value(v) = *input {
                    note(v, &mut out);
                }
            }
        }
    }
    out
}

/// Адрес вызова → (индекс блока, индекс операции) первого `Call`/`CallInd`
/// по этому адресу.
pub(super) fn call_ops(ssa: &SsaFunc) -> ImageHashMap<u64, (usize, usize)> {
    let mut out = ImageHashMap::default();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                out.entry(op.addr).or_insert((bi, oi));
            }
        }
    }
    out
}
