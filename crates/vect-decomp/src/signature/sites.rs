//! Точка вызова глазами вызывающего и достигающие версии слотов.

use super::*;

// ── Точка вызова глазами вызывающего ─────────────────────────────────────

/// Что кладёт и что читает вызывающий в точке `at`; `None`, если по этому
/// адресу вызова нет.
pub fn caller_site(ssa: &SsaFunc, frame: &Frame, abi: &Abi, at: u64) -> Option<CallerSite> {
    caller_site_in(&SiteCtx::new(ssa), ssa, frame, abi, at)
}

/// [`caller_site`] для многих точек вызова одной функции — по одному ответу
/// на каждый адрес из `ats`, в том же порядке. Карты функции (`SiteCtx`)
/// считаются один раз на все точки, а не на каждую.
pub fn caller_sites(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    ats: &[u64],
) -> Vec<Option<CallerSite>> {
    caller_sites_kept(ssa, frame, abi, ats, &[])
}

/// [`caller_sites`], где вызовы `kept` (по возрастанию) доказанно сохраняют
/// `eax` ([`ReturnHints::kept`]): результат вызова, который доходит до
/// выхода через такой вызов, отдан дальше (`return f(x)` перед проверкой
/// куки /GS).
pub fn caller_sites_kept(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    ats: &[u64],
    kept: &[u64],
) -> Vec<Option<CallerSite>> {
    let mut ctx = SiteCtx::new(ssa);
    ctx.kept_ret = kept.to_vec();
    ats.iter().map(|&at| caller_site_in(&ctx, ssa, frame, abi, at)).collect()
}

impl SiteCtx {
    /// Место вызова `at` в `frame.calls` — первое с этим адресом; индекс —
    /// один раз на `SiteCtx` (кадр у всех вопросов один).
    pub(crate) fn frame_call<'f>(
        &self,
        frame: &'f Frame,
        at: u64,
    ) -> Option<&'f crate::frame::CallSite> {
        self.frame_sites
            .get_or_init(|| {
                let mut index: ImageHashMap<u64, usize> = ImageHashMap::default();
                for (i, c) in frame.calls.iter().enumerate() {
                    index.entry(c.at).or_insert(i);
                }
                index
            })
            .get(&at)
            .map(|&i| &frame.calls[i])
    }

    /// Сигнатура цели `addr` в списке вызываемых `callees` — первая с этим
    /// адресом; индекс — один раз на `SiteCtx` (MEM-1b: у входа h3 150 000
    /// вызовов, и поиск по списку на каждый был квадратом — 37 с `high`).
    pub(crate) fn callee<'c, S>(&self, callees: &'c [(u64, S)], addr: u64) -> Option<&'c S> {
        self.callee_at
            .get_or_init(|| {
                let mut index: ImageHashMap<u64, usize> = ImageHashMap::default();
                for (i, (a, _)) in callees.iter().enumerate() {
                    index.entry(*a).or_insert(i);
                }
                index
            })
            .get(&addr)
            .map(|&i| &callees[i].1)
    }

    /// Ключ сигнатуры цели вызова `op` в списке вызываемых: константная цель
    /// `call f` — её адрес; `call [slot]` — адрес ячейки (сигнатура импорта
    /// лежит в списке под адресом своего слота IAT).
    pub(crate) fn callee_key(&self, ssa: &SsaFunc, op: &SsaOp) -> Option<u64> {
        match (op.code, op.inputs.first()?) {
            (OpCode::Call, Operand::Const { value, .. }) => Some(*value),
            // `jmp [slot]` (an import tail call) the same way.
            (OpCode::CallInd | OpCode::BranchInd, Operand::Value(v)) => {
                self.slot_loads.get_or_init(|| crate::high::slot_loads(ssa)).get(v).copied()
            }
            _ => None,
        }
    }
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
    // x86: регистры — свой счёт ([`CallerSite::placed_regs`]).
    let mut placed_regs: Vec<(usize, ValueKind)> = Vec::new();
    let regs = if abi.bits == 64 { &mut placed } else { &mut placed_regs };
    // Ближайший предшествующий вызов **того же блока** — половина условия
    // R18; вторая половина (в слот между ним и `at` никто не писал) выходит
    // из `reaching` даром: она отдаёт последнее определение слота, и будь
    // между ними запись, версия была бы `Origin::Op`.
    let prev_call = ssa.blocks[block].ops[..index]
        .iter()
        .rev()
        .find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr);
    let target_regs = target_registers(ssa, block, index);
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
                    if target_regs.contains(&v) {
                        return false;
                    }
                    match ssa.values[v.index()].origin {
                        Origin::Op | Origin::Phi => true,
                        Origin::Call { at } => passed_on(abi, r, at, prev_call),
                        Origin::Entry => false,
                    }
                })
            })
        };
        if defined(int_reg) {
            regs.push((i, ValueKind::Int));
        } else if defined(abi.float_args.get(i)) {
            regs.push((i, ValueKind::Float));
        }
    }
    let site = ctx.frame_call(frame, at);
    // x86: the bytes removed right after the call (`add esp, N` or `ret N`)
    // bound its arguments; a slot beyond is the next call's early push
    // (`high::args::placed_by_call`).
    let removed = site.map_or(0, |c| u64::from(c.cleanup.max(c.purge)));
    for arg in site.iter().flat_map(|c| &c.stack_args) {
        let beyond =
            abi.bits == 32 && removed > 0 && (arg.index as u64) * u64::from(abi.ptr) >= removed;
        if !beyond {
            placed.push((arg.index, ValueKind::Int));
        }
    }
    placed.sort_by_key(|&(i, _)| i);
    placed.dedup_by_key(|&mut (i, _)| i);

    let used = |slot: Option<Varnode>| {
        slot.is_some_and(|slot| {
            calls.get(&at).into_iter().flatten().any(|&v| {
                ssa.values[v.index()].location == Location::Slot(slot)
                    && read_by_op(ctx, ssa, abi.ret_int)[v.index()]
            })
        })
    };
    // x86 `double` in `ST0`: a real operation takes the call's `ST0` through
    // the x87 stack moves ([`super::x87::demanded`]), and `eax` is not read
    // for its value — a later write of `eax` rebuilds the slot as
    // `Piece(SubPiece(old, 4), new)`, which keeps bytes and reads nothing
    // ([`low_bytes_read`], as for `edx`). Otherwise the integer rules stand.
    let x87_double = abi.bits == 32 && {
        let demanded = ctx.demanded.get_or_init(|| super::x87::demanded(ssa));
        let low = ctx.hi_read.get_or_init(|| low_bytes_read(ssa, abi.ptr));
        let results = || calls.get(&at).into_iter().flatten();
        results().any(|&v| {
            abi.ret_float.is_some_and(|f| ssa.values[v.index()].location == Location::Slot(f))
                && demanded[v.index()]
        }) && !results().any(|&v| {
            ssa.values[v.index()].location == Location::Slot(abi.ret_int) && low[v.index()]
        })
    };
    // x86: the integer result is used only when an operation reads its low
    // bytes, or the caller's own integer return takes it ([`low_half`]); a
    // later write of `eax` rebuilds the slot and reads nothing.
    let ret_lo = if abi.bits == 32 { low_half(ctx, ssa, abi, at) } else { HighHalf::Unused };
    let int_used = if abi.bits == 32 { ret_lo == HighHalf::Read } else { used(Some(abi.ret_int)) };
    let ret_used = if x87_double {
        Some(ValueKind::Float)
    } else if int_used {
        Some(ValueKind::Int)
    } else if abi.bits == 64 && used(abi.ret_float) {
        Some(ValueKind::Float)
    } else {
        None
    };

    let ret_hi = abi.ret_hi.map_or(HighHalf::Unused, |hi| high_half(ctx, ssa, abi, at, hi));

    Some(CallerSite {
        caller: ssa.entry_addr,
        at,
        placed,
        placed_regs,
        cleanup: site.map_or(0, |c| c.cleanup),
        ret_used,
        ret_hi,
        ret_lo,
    })
}

/// Values that name the target of an indirect call at `(block, index)`: the
/// target itself (`call edx`) and the base of the load that reads it
/// (`mov edx, [ecx]; call [edx + 8]` — `edx` is the vtable). Such a register
/// was written for the call instruction, not for the callee, so it is no
/// argument. The object one load further (`ecx`, `this`) stays a candidate.
fn target_registers(ssa: &SsaFunc, block: usize, index: usize) -> Vec<ValueId> {
    let ops = &ssa.blocks[block].ops;
    let call = &ops[index];
    let mut out = Vec::new();
    if call.code != OpCode::CallInd {
        return out;
    }
    let Some(Operand::Value(target)) = call.inputs.first().copied() else { return out };
    out.push(target);
    let def = |v: ValueId| ops[..index].iter().rev().find(|o| o.output == Some(v));
    let Some(load) = def(target).filter(|o| o.code == OpCode::Load) else { return out };
    let Some(Operand::Value(mut addr)) = load.inputs.first().copied() else { return out };
    // `base + offset` (and copies of it) down to the base value.
    for _ in 0..4 {
        out.push(addr);
        let Some(op) = def(addr) else { break };
        let next = match op.code {
            OpCode::Copy | OpCode::IntZExt | OpCode::SubPiece | OpCode::IntAdd | OpCode::IntSub => {
                op.inputs.iter().find_map(|i| match i {
                    Operand::Value(v) => Some(*v),
                    Operand::Const { .. } => None,
                })
            }
            _ => None,
        };
        let Some(next) = next else { break };
        if !matches!(op.code, OpCode::Copy | OpCode::IntZExt | OpCode::SubPiece)
            && op.inputs.iter().filter(|i| matches!(i, Operand::Value(_))).count() != 1
        {
            break;
        }
        addr = next;
    }
    // x86: the register's slot version assembles the 32-bit value
    // (`Piece(hi, lo)`); after the slice fold (`vect_analysis::fold_slices`)
    // the address reads `lo` directly, and the version is that assembly.
    let assembled: Vec<ValueId> = ops[..index]
        .iter()
        .filter(|o| o.code == OpCode::Piece)
        .filter(|o| matches!(o.inputs.get(1), Some(Operand::Value(lo)) if out.contains(lo)))
        .filter_map(|o| o.output)
        .collect();
    out.extend(assembled);
    out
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
pub(crate) fn passed_on(abi: &Abi, slot: Varnode, at: u64, prev: Option<u64>) -> bool {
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

/// Записи слотов функции: по (блок, слот) — (номер операции, версия) по
/// возрастанию номера; у операции-вызова результат вызова идёт после её
/// выхода (он его перекрывает, как в [`reaching`]).
pub(crate) type Writes = ImageHashMap<(u32, Varnode), Vec<(u32, ValueId)>>;

fn writes_of(ssa: &SsaFunc, calls: &ImageHashMap<u64, Vec<ValueId>>) -> Writes {
    let mut out: Writes = ImageHashMap::default();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (i, op) in b.ops.iter().enumerate() {
            let mut note = |v: ValueId| {
                if let Location::Slot(s) = ssa.values[v.index()].location {
                    out.entry((bi as u32, s)).or_default().push((i as u32, v));
                }
            };
            if let Some(o) = op.output {
                note(o);
            }
            if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                for &v in calls.get(&op.addr).into_iter().flatten() {
                    note(v);
                }
            }
        }
    }
    out
}

/// [`reaching_versions`] на заранее посчитанных картах функции. Последняя
/// запись слота до операции — по индексу записей, а не обходом блока назад:
/// за вызовом, который слот сохраняет (CS-3), обход шёл бы до начала блока
/// на каждый вопрос — у блока-веера `hostile_gate` в десятки тысяч вызовов
/// это квадрат.
pub(crate) fn reaching_in(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    block: BlockId,
    op_index: usize,
    slot: Varnode,
) -> SmallVec<[ValueId; 2]> {
    let bi = block.index();
    let writes = ctx.writes.get_or_init(|| writes_of(ssa, &ctx.calls));
    let last = writes.get(&(bi as u32, slot)).and_then(|w| {
        let n = w.partition_point(|&(j, _)| (j as usize) < op_index);
        n.checked_sub(1).map(|k| w[k].1)
    });
    reaching_from(ssa, &ctx.entries, bi, slot, last)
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
    let here = |v: ValueId| ssa.values[v.index()].location == Location::Slot(slot);
    // Последняя запись слота до операции — с конца блока назад (у одной
    // операции результат вызова перекрывает её выход): блок-веер в 100 000
    // вызовов (MEM-1a `hostile_gate`) иначе просматривался от начала на
    // каждый вызов. Нет записи — φ блока, нет φ — версии предшественников.
    let last = b.ops[..op_index.min(b.ops.len())].iter().rev().find_map(|op| {
        let call = matches!(op.code, OpCode::Call | OpCode::CallInd)
            .then(|| calls.get(&op.addr).into_iter().flatten().copied().find(|&v| here(v)))
            .flatten();
        call.or(op.output.filter(|&o| here(o)))
    });
    reaching_from(ssa, entries, block, slot, last)
}

/// Остаток [`reaching`] по готовой последней записи слота в блоке.
fn reaching_from(
    ssa: &SsaFunc,
    entries: &ImageHashMap<Varnode, ValueId>,
    block: usize,
    slot: Varnode,
    last: Option<ValueId>,
) -> SmallVec<[ValueId; 2]> {
    let b = &ssa.blocks[block];
    let here = |v: ValueId| ssa.values[v.index()].location == Location::Slot(slot);
    let mut cur: SmallVec<[ValueId; 2]> = SmallVec::new();
    if let Some(v) = last {
        cur.push(v);
    } else if let Some(phi) = b.phis.iter().find(|p| here(p.output)) {
        cur.push(phi.output);
    } else {
        for &pred in &b.preds {
            for &(s, v) in &ssa.block(pred).live_out_candidates {
                if s == slot && !cur.contains(&v) {
                    cur.push(v);
                }
            }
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

/// Whether a register's entry value can still be in it at a point, when SSA
/// has no version of it there (nobody read it, so no value was made).
///
/// No version does not mean "untouched": a call clobbers a volatile register
/// whether or not anyone reads the leftover, and SSA makes the call's result
/// only for slots that are read. The entry value reaches the point only along
/// paths from the entry with no clobbering call (a call whose summary keeps
/// the slot does not clobber it). Per slot, a forward pass over the blocks:
/// `(some path is clean, every path is clean)` at each block's start.
pub(super) struct EntryReach {
    index: ImageHashMap<BlockId, usize>,
    by_slot: std::cell::RefCell<ImageHashMap<Varnode, Clean>>,
}

/// Per block start: (some path from the entry is clean, every path is).
type Clean = (Vec<bool>, Vec<bool>);

impl EntryReach {
    pub(super) fn new(ssa: &SsaFunc) -> Self {
        let index = ssa.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        EntryReach { index, by_slot: Default::default() }
    }

    /// `Confirmed`: the entry value reaches `(block, op)` on every path;
    /// `Hypothesis`: on some; `None`: on none.
    pub(super) fn at(
        &self,
        ssa: &SsaFunc,
        block: usize,
        op: usize,
        slot: Varnode,
    ) -> Option<Confidence> {
        let clobbers = |o: &SsaOp| {
            matches!(o.code, OpCode::Call | OpCode::CallInd) && !ssa.call_keeps.keeps(o.addr, slot)
        };
        if ssa.blocks[block].ops[..op].iter().any(clobbers) {
            return None;
        }
        let mut cache = self.by_slot.borrow_mut();
        let (any, all) = cache.entry(slot).or_insert_with(|| {
            let n = ssa.blocks.len();
            let clean: Vec<bool> = ssa.blocks.iter().map(|b| !b.ops.iter().any(clobbers)).collect();
            let entry = self.index.get(&ssa.entry).copied();
            let preds: Vec<Vec<usize>> = ssa
                .blocks
                .iter()
                .map(|b| b.preds.iter().filter_map(|p| self.index.get(p).copied()).collect())
                .collect();
            // Least fixpoint for "some path", greatest for "every path".
            let mut any = vec![false; n];
            let mut all = vec![true; n];
            loop {
                let mut changed = false;
                for b in 0..n {
                    let (a, l) = if Some(b) == entry {
                        (true, true)
                    } else {
                        (
                            preds[b].iter().any(|&p| any[p] && clean[p]),
                            !preds[b].is_empty() && preds[b].iter().all(|&p| all[p] && clean[p]),
                        )
                    };
                    if a != any[b] || l != all[b] {
                        (any[b], all[b]) = (a, l);
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
            (any, all)
        });
        if all[block] {
            Some(Confidence::Confirmed)
        } else if any[block] {
            Some(Confidence::Hypothesis)
        } else {
            None
        }
    }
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

/// Что вызывающий делает с `edx` вызова `at` ([`HighHalf`]): читает
/// операцией (сама или через φ, который читают), или отдаёт как есть в
/// свой `Return`, или ни то ни другое.
fn high_half(ctx: &SiteCtx, ssa: &SsaFunc, abi: &Abi, at: u64, hi: Varnode) -> HighHalf {
    let results: Vec<ValueId> = ctx
        .calls
        .get(&at)
        .into_iter()
        .flatten()
        .copied()
        .filter(|&v| ssa.values[v.index()].location == Location::Slot(hi))
        .collect();
    let read = ctx.hi_read.get_or_init(|| low_bytes_read(ssa, abi.ptr));
    if results.iter().any(|&v| read.get(v.index()).copied().unwrap_or(false)) {
        return HighHalf::Read;
    }
    let exits = ctx.exit_hi.get_or_init(|| {
        let mut out = ImageHashSet::default();
        for (bi, b) in ssa.blocks.iter().enumerate() {
            for (oi, op) in b.ops.iter().enumerate() {
                if op.code == OpCode::Return {
                    out.extend(reaching(ssa, &ctx.calls, &ctx.entries, bi, oi, hi));
                }
            }
        }
        out
    });
    if results.iter().any(|v| exits.contains(v)) {
        return HighHalf::Forwarded;
    }
    HighHalf::Unused
}

/// x86: the `eax` versions reaching the function's `Return`s and their
/// leaves behind φs ([`low_half`]).
pub(crate) struct ExitLo {
    versions: ImageHashSet<ValueId>,
    /// Some leaf is the function's own operation: it returns an integer it
    /// computed on some path.
    own_op: bool,
}

fn exit_lo<'a>(ctx: &'a SiteCtx, ssa: &SsaFunc, lo: Varnode) -> &'a ExitLo {
    ctx.exit_lo.get_or_init(|| {
        let phi_args = super::neighbours::phi_args(ssa);
        let mut work: Vec<ValueId> = Vec::new();
        for (bi, b) in ssa.blocks.iter().enumerate() {
            for (oi, op) in b.ops.iter().enumerate() {
                if op.code == OpCode::Return {
                    work.extend(reaching(ssa, &ctx.calls, &ctx.entries, bi, oi, lo));
                }
            }
        }
        let mut versions = ImageHashSet::default();
        let mut own_op = false;
        while let Some(v) = work.pop() {
            if !versions.insert(v) {
                continue;
            }
            match ssa.values[v.index()].origin {
                Origin::Phi => work
                    .extend(phi_args.get(&v).into_iter().flat_map(|a| a.iter().map(|&(_, x)| x))),
                Origin::Op => own_op = true,
                // A call keeping `eax` passes the value before it.
                Origin::Call { at } if ctx.kept_ret.binary_search(&at).is_ok() => {
                    if let Some(&(bi, oi)) = ctx.call_ops.get(&at) {
                        work.extend(reaching(ssa, &ctx.calls, &ctx.entries, bi, oi, lo));
                    }
                }
                Origin::Call { .. } | Origin::Entry => {}
            }
        }
        ExitLo { versions, own_op }
    })
}

/// x86: the calls whose `eax` result is a leaf at one of the function's
/// `Return`s (behind φs) while `eax` before them is not the entry value —
/// the only calls whose keeping `eax` ([`ReturnHints::kept`]) can change
/// what reaches an exit: `mov eax, 1` or `return f(x)` before the /GS
/// cookie check. By address, ascending. The base asks the callees'
/// summaries about these alone (a chain `call next; ret` asks none).
pub fn kept_candidates(ssa: &SsaFunc, abi: &Abi) -> Vec<u64> {
    if abi.bits != 32 {
        return Vec::new();
    }
    let ctx = SiteCtx::new(ssa);
    let lo = abi.ret_int;
    let mut out: Vec<u64> = exit_lo(&ctx, ssa, lo)
        .versions
        .iter()
        .filter_map(|&v| match ssa.values[v.index()].origin {
            Origin::Call { at } => Some(at),
            _ => None,
        })
        .filter(|at| {
            ctx.call_ops.get(at).is_some_and(|&(bi, oi)| {
                reaching(ssa, &ctx.calls, &ctx.entries, bi, oi, lo)
                    .iter()
                    .any(|&v| !matches!(ssa.values[v.index()].origin, Origin::Entry))
            })
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether `v` (an `eax` version) reaches one of the function's `Return`s,
/// directly or through φs.
pub(crate) fn reaches_exit(ctx: &SiteCtx, ssa: &SsaFunc, lo: Varnode, v: ValueId) -> bool {
    exit_lo(ctx, ssa, lo).versions.contains(&v)
}

/// x86: what the caller does with the `eax` of the call at `at`
/// ([`CallerSite::ret_lo`]).
///
/// Passed to its own exit where it computes an integer on some path too
/// (`return c ? f(x) : y`, or `return y` at another `Return`) is a read: the
/// caller returns an integer, and on this path it is the call's — the
/// callee must return one (`luaL_addlstring` with `memcpy` in the tail).
fn low_half(ctx: &SiteCtx, ssa: &SsaFunc, abi: &Abi, at: u64) -> HighHalf {
    let lo = abi.ret_int;
    let results: SmallVec<[ValueId; 2]> = ctx
        .calls
        .get(&at)
        .into_iter()
        .flatten()
        .copied()
        .filter(|&v| ssa.values[v.index()].location == Location::Slot(lo))
        .collect();
    let read = ctx.hi_read.get_or_init(|| low_bytes_read(ssa, abi.ptr));
    if results.iter().any(|&v| read.get(v.index()).copied().unwrap_or(false)) {
        return HighHalf::Read;
    }
    let exits = exit_lo(ctx, ssa, lo);
    if results.iter().any(|v| exits.versions.contains(v)) {
        return if exits.own_op { HighHalf::Read } else { HighHalf::Forwarded };
    }
    HighHalf::Unused
}

/// Потребители значения: (операция, слот её выхода); φ — `None`.
type Consumers = SmallVec<[Option<(OpCode, Location)>; 2]>;

/// Читает ли операция **значение** (сама или через φ, чей результат
/// читают), а не пересобирает слот того же регистра. x86-регистр живёт в
/// восьмибайтном слоте: новая запись `edx` — `Piece(SubPiece(старый, 4),
/// новое)`, запись `dl` — `Piece(SubPiece(старый, 1), новое)`. Это
/// сохранение прежних байт, а не чтение: компилятор пишет `dl`, не глядя на
/// остальное. Чтением не считаются `SubPiece` старших байт (`≥ ptr`, их у
/// регистра нет) и `SubPiece`, чей результат идёт только в `Piece` того же
/// слота.
pub(super) fn low_bytes_read(ssa: &SsaFunc, ptr: u16) -> Vec<bool> {
    let n = ssa.values.len();
    let mut consumers: Vec<Consumers> = vec![SmallVec::new(); n];
    for block in &ssa.blocks {
        for phi in &block.phis {
            for &(_, arg) in &phi.args {
                if let Some(c) = consumers.get_mut(arg.index()) {
                    c.push(None);
                }
            }
        }
        for op in &block.ops {
            let out = op.output.map(|o| ssa.values[o.index()].location);
            for input in &op.inputs {
                if let Operand::Value(id) = *input
                    && let Some(c) = consumers.get_mut(id.index())
                {
                    c.push(Some((op.code, out.unwrap_or(Location::Scratch))));
                }
            }
        }
    }
    // Outputs of scratch `Piece`s: value -> the `Piece`s consuming it, with
    // their outputs, so a rebuilt slot can be followed through a narrower
    // assembly (`lahf` writes `ah`: `Piece(ah, SubPiece(eax, 0):1)` makes
    // `ax`, and that goes into the slot's `Piece`).
    let mut piece_outs: Vec<SmallVec<[ValueId; 1]>> = vec![SmallVec::new(); n];
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        if op.code == OpCode::Piece
            && let Some(out) = op.output
        {
            for input in &op.inputs {
                if let Operand::Value(id) = *input {
                    piece_outs[id.index()].push(out);
                }
            }
        }
    }
    // Whether every use of `v` is a `Piece` assembling the slot `slot`,
    // directly or through scratch `Piece`s (at most a few levels deep).
    let into_slot = |v: ValueId, slot: Location| -> bool {
        let mut work = vec![(v, 0u8)];
        while let Some((x, depth)) = work.pop() {
            let uses = &consumers[x.index()];
            if uses.is_empty() || depth > 3 {
                return false;
            }
            for u in uses {
                match u {
                    Some((OpCode::Piece, loc)) if *loc == slot => {}
                    Some((OpCode::Piece, Location::Scratch)) => {}
                    _ => return false,
                }
            }
            for &out in &piece_outs[x.index()] {
                if ssa.values[out.index()].location == Location::Scratch {
                    work.push((out, depth + 1));
                }
            }
        }
        true
    };
    let preserves = |op: &SsaOp| -> bool {
        if op.code != OpCode::SubPiece {
            return false;
        }
        let Some(Operand::Value(src)) = op.inputs.first() else { return false };
        let Some(Operand::Const { value, .. }) = op.inputs.get(1) else { return false };
        if *value >= u64::from(ptr) {
            return true;
        }
        let slot = ssa.values[src.index()].location;
        let Some(out) = op.output else { return false };
        into_slot(out, slot)
    };
    let mut read = vec![false; n];
    let mut work: Vec<ValueId> = Vec::new();
    for block in &ssa.blocks {
        for op in &block.ops {
            if preserves(op) {
                continue;
            }
            for input in &op.inputs {
                if let Operand::Value(id) = *input
                    && let Some(r) = read.get_mut(id.index())
                    && !*r
                {
                    *r = true;
                    work.push(id);
                }
            }
        }
    }
    let phis: ImageHashMap<ValueId, &[(BlockId, ValueId)]> = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.phis)
        .map(|phi| (phi.output, phi.args.as_slice()))
        .collect();
    while let Some(v) = work.pop() {
        for &(_, arg) in phis.get(&v).copied().unwrap_or_default() {
            if let Some(r) = read.get_mut(arg.index())
                && !*r
            {
                *r = true;
                work.push(arg);
            }
        }
    }
    read
}

/// Читает ли значение операция — сама или через цепочку φ, чей результат
/// читает операция; для всех значений одним обходом, при первом вопросе к
/// `ctx`.
///
/// Вещественный φ, который никто не читает, — не чтение: волатильный
/// `xmm0` после вызова сливается на стыке с `xmm0` другого пути, и φ без
/// читателя иначе делал вызывающего «потребителем» вещественного
/// результата (`lua_pushnil` в `luaB_getmetatable` x64-Od — возврат `void`
/// выходил `double`).
///
/// φ слота `ret_int` (`rax`) — чтение и без читателя: так стык путей
/// `return f(x)` и `return y` у `Return` отдаёт результат вызова дальше
/// (`luaL_addlstring` с `memcpy` в хвосте). Без этого вызываемый выходил
/// `void`, а модель C читала у `Return` регистр, испорченный вызовом
/// (out_of_ssa_gate: 13 → 200 расхождений).
/// Whether the caller reads value `v` (an op input, or through a φ of the
/// integer return slot).
pub(crate) fn value_read(ctx: &SiteCtx, ssa: &SsaFunc, ret_int: Varnode, v: ValueId) -> bool {
    read_by_op(ctx, ssa, ret_int).get(v.index()).copied().unwrap_or(false)
}

fn read_by_op<'a>(ctx: &'a SiteCtx, ssa: &SsaFunc, ret_int: Varnode) -> &'a [bool] {
    ctx.read.get_or_init(|| {
        let mut read = vec![false; ssa.values.len()];
        let mut work: Vec<ValueId> = Vec::new();
        for block in &ssa.blocks {
            for phi in &block.phis {
                let id = phi.output;
                if ssa.values[id.index()].location == Location::Slot(ret_int)
                    && let Some(r) = read.get_mut(id.index())
                    && !*r
                {
                    *r = true;
                    work.push(id);
                }
            }
            for op in &block.ops {
                for input in &op.inputs {
                    if let Operand::Value(id) = *input
                        && let Some(r) = read.get_mut(id.index())
                        && !*r
                    {
                        *r = true;
                        work.push(id);
                    }
                }
            }
        }
        let phis: ImageHashMap<ValueId, &[(BlockId, ValueId)]> = ssa
            .blocks
            .iter()
            .flat_map(|b| &b.phis)
            .map(|phi| (phi.output, phi.args.as_slice()))
            .collect();
        while let Some(v) = work.pop() {
            for &(_, arg) in phis.get(&v).copied().unwrap_or_default() {
                if let Some(r) = read.get_mut(arg.index())
                    && !*r
                {
                    *r = true;
                    work.push(arg);
                }
            }
        }
        read
    })
}
