//! Точка вызова глазами вызывающего и достигающие версии слотов.

use super::exit_leaves::{exit_lo, exit_pairs};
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
    caller_sites_kept(ssa, frame, abi, ats, &SiteHints::default())
}

/// What the base knows about a caller's calls beyond its SSA
/// ([`caller_sites_kept`]); every list by address, ascending.
#[derive(Clone, Copy, Debug, Default)]
pub struct SiteHints<'a> {
    /// Calls proven to keep `eax`/`rax` ([`ReturnHints::kept`]): a result
    /// reaching the exit through one is forwarded (`return f(x)` before the
    /// /GS cookie check), and the call's own result is no one's.
    pub kept: &'a [u64],
    /// Calls proven neither to keep nor to clobber it
    /// ([`ReturnHints::unproven`]): a result may reach the exit through one
    /// — forwarded too; the call's own result is forwarded as any other.
    pub unproven: &'a [u64],
    /// x64: calls and tail jumps that take no float first argument — an
    /// import's prototype says so (`tmpfile(void)`, `clock(void)`) or the
    /// callee provably never reads `xmm0` at its entry: `xmm0` left for one
    /// is no argument of it ([`CallerSite::ret_xmm`]). Ascending.
    pub no_float_first: &'a [u64],
    /// x64: direct tails into a target proven to write `rax` (its complete
    /// summary): `rax` left at one is no one's. At any other tail the
    /// target may keep it, handing it to the caller's own callers
    /// ([`CallerSite::ret_dword`]). Ascending.
    pub clobbering_tails: &'a [u64],
}

/// [`caller_sites`] with what the base knows beyond the SSA ([`SiteHints`]).
pub fn caller_sites_kept(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    ats: &[u64],
    hints: &SiteHints<'_>,
) -> Vec<Option<CallerSite>> {
    let mut ctx = SiteCtx::new(ssa);
    ctx.kept_ret = hints.kept.to_vec();
    ctx.unproven_ret = hints.unproven.to_vec();
    ctx.no_float_first = hints.no_float_first.to_vec();
    ctx.clobbering_tails = hints.clobbering_tails.to_vec();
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

    /// Distinct namespaces: a cell address is not a direct code target,
    /// even if both have the same number. Only an entry in the image's
    /// import list can identify an import with no declaration (inner None).
    pub(crate) fn declaration<'c>(
        &self,
        key: CalleeKey,
        direct: &'c [(u64, Signature)],
        imports: &'c [(u64, Option<Signature>)],
    ) -> Option<Option<&'c Signature>> {
        match key {
            CalleeKey::Direct(addr) => lookup(&self.callee_at, direct, addr).map(Some),
            CalleeKey::ImportCell(slot) => {
                lookup(&self.import_at, imports, slot).map(Option::as_ref)
            }
        }
    }

    /// Block and op of the call at `at`.
    pub(crate) fn call_op(&self, at: u64) -> Option<(usize, usize)> {
        self.call_ops.get(&at).copied()
    }

    /// Constant call targets and cells supplying an indirect target do not
    /// share a declaration key. A proven cell alone does not identify an
    /// import; the image supplies that fact from the IAT or dump evidence.
    pub(crate) fn callee_key(&self, ssa: &SsaFunc, op: &SsaOp) -> Option<CalleeKey> {
        match (op.code, op.inputs.first()?) {
            (OpCode::Call, Operand::Const { value, .. }) => Some(CalleeKey::Direct(*value)),
            (OpCode::CallInd | OpCode::BranchInd, Operand::Value(v)) => self
                .slot_loads
                .get_or_init(|| crate::high::slot_loads(ssa))
                .get(v)
                .copied()
                .map(CalleeKey::ImportCell),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CalleeKey {
    Direct(u64),
    ImportCell(u64),
}

/// First declaration for an address, indexed once per namespace and context.
/// A linear scan at every call would be quadratic on a large call fan-out.
fn lookup<'c, S>(
    cache: &std::cell::OnceCell<ImageHashMap<u64, usize>>,
    rows: &'c [(u64, S)],
    addr: u64,
) -> Option<&'c S> {
    cache
        .get_or_init(|| {
            let mut index = ImageHashMap::default();
            for (i, (a, _)) in rows.iter().enumerate() {
                index.entry(*a).or_insert(i);
            }
            index
        })
        .get(&addr)
        .map(|&i| &rows[i].1)
}

/// [`caller_site`] на заранее посчитанных картах функции.
fn caller_site_in(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    at: u64,
) -> Option<CallerSite> {
    caller_site_with_register_gaps(ctx, ssa, frame, abi, at).map(|(site, _)| site)
}

/// Return the regular facts and a private ABI mask of previously admitted
/// register merges proved to contain nothing but volatile call leftovers.
/// The mask is diagnostic to High, never argument evidence or a cache field.
pub(crate) fn caller_site_with_register_gaps(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    at: u64,
) -> Option<(CallerSite, u8)> {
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
    let ops = &ssa.blocks[block].ops[..index];
    let check = match ssa.blocks[block].ops[index].inputs.get(1) {
        Some(Operand::Const { value, .. }) if abi.bits == 32 => Some(*value),
        _ => None,
    };
    // `ecx` is the target for Control Flow Guard's check, and the check may
    // change `edx`: an argument is written behind it.
    let behind_check =
        |v: ValueId| check.is_none_or(|at| ops.iter().any(|o| o.output == Some(v) && o.addr > at));
    let positions = abi.int_args.len().max(abi.fastcall_args.len()).max(abi.float_args.len());
    debug_assert!(positions <= u8::BITS as usize);
    let mut gaps = 0u8;
    for i in 0..positions {
        let int_reg = if abi.bits == 64 { abi.int_args.get(i) } else { abi.fastcall_args.get(i) };
        // Положил — значит **написал операцией**. Ни входное значение
        // (регистр не тронут), ни синтезированный результат предыдущего
        // вызова (`Origin::Call`) аргументом не являются: волатильный
        // регистр после чужого `call` перекрыт остатком этого вызова, и
        // спрашивать «не `Origin::Entry`» значило бы считать мусор
        // аргументом (R17, задача 5b). Единственная оговорка — [`passed_on`]
        // (R18).
        let classify = |r: Option<&Varnode>| {
            let Some(&r) = r else { return (false, false) };
            let mut merged = false;
            let general = abi.fastcall_args.contains(&r);
            let roots = reaching(ssa, calls, entries, block, index, r)
                .into_iter()
                .filter(|v| !target_regs.contains(v) && (!general || behind_check(*v)))
                .inspect(|&v| merged |= ssa.values[v.index()].origin == Origin::Phi);
            let e = ctx.register_evidence(ssa, abi, r, roots, prev_call);
            (e.placed, merged && e.leftover && !e.entry && !e.incomplete)
        };
        let (int_placed, int_gap) = classify(int_reg);
        if int_placed {
            regs.push((i, ValueKind::Int));
        } else {
            let (float_placed, float_gap) = classify(abi.float_args.get(i));
            if float_placed {
                regs.push((i, ValueKind::Float));
            } else if int_gap || float_gap {
                gaps |= 1 << i;
            }
        }
    }
    let site = ctx.frame_call(frame, at);
    // x86: the bytes removed right after the call bound its arguments — the
    // callee's `ret N`, or else the caller's cleanup (`add esp, N`, `pop
    // ecx; pop ecx`; one after a callee that cleans up is the caller's own);
    // a slot beyond is the next call's early push
    // (`high::args::placed_by_call`).
    let removed = site.map_or(0, |c| u64::from(if c.purge > 0 { c.purge } else { c.cleanup }));
    for arg in site.iter().flat_map(|c| &c.stack_args) {
        let beyond =
            abi.bits == 32 && removed > 0 && (arg.index as u64) * u64::from(abi.ptr) >= removed;
        if !beyond {
            placed.push((arg.index, ValueKind::Int));
        }
    }
    placed.sort_by_key(|&(i, _)| i);
    placed.dedup_by_key(|&mut (i, _)| i);

    // x64 `xmm0`: read when an operation reads its low bytes. A scalar SSE
    // write keeps the upper lane (`cvtsi2sd xmm0, eax` is `Piece(SubPiece
    // (old, 8), new)`), which reads nothing of the old value — counted as a
    // read, a loop-head `xmm0` φ made every call in `luaV_execute` (x64-Od)
    // a reader of a `double` from `luaD_call`, `luaC_step`, ...
    let used =
        |slot: Option<Varnode>| {
            let low = &reads_of(ctx, ssa, abi).read;
            slot.is_some_and(|slot| {
                calls.get(&at).into_iter().flatten().any(|&v| {
                    ssa.values[v.index()].location == Location::Slot(slot) && low[v.index()]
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
        let low = &reads_of(ctx, ssa, abi).read;
        let results = || calls.get(&at).into_iter().flatten();
        results().any(|&v| {
            abi.ret_float.is_some_and(|f| ssa.values[v.index()].location == Location::Slot(f))
                && demanded[v.index()]
        }) && !results().any(|&v| {
            ssa.values[v.index()].location == Location::Slot(abi.ret_int) && low[v.index()]
        })
    };
    // The integer result is used only when an operation reads its low
    // bytes, or the caller's own integer return takes it ([`low_half`]); a
    // later write of `eax` rebuilds the slot and reads nothing. On x64 too:
    // a φ of `rax` nobody reads, or the call's `rax` handed to the caller's
    // own `Return`, is no read (`lua_callk` forwarding `luaD_callnoyield`
    // made that `void` callee `Int:8 Confirmed`); forwarding is decided by
    // the caller's own demand (`vect-db` `ret_demand`).
    let ret_lo = low_half(ctx, ssa, abi, at);
    let int_used = ret_lo == HighHalf::Read;
    // Read by a byte alone ([`CallerSite::ret_byte`]): every `eax` result of
    // the call is read only through its low byte, and none also reaches
    // the caller's own exit (handed on whole there).
    let ret_byte = int_used && {
        let low = reads_of(ctx, ssa, abi);
        calls.get(&at).into_iter().flatten().all(|&v| {
            ssa.values[v.index()].location != Location::Slot(abi.ret_int)
                || (!low.wide[v.index()] && !reaches_exit(ctx, ssa, abi.ret_int, v))
        })
    };
    // x64: what the reads take of `rax` ([`Span`]): beyond the low dword
    // ([`CallerSite::ret_full`]), the low dword alone, or nothing seen.
    let span = if int_used && abi.bits == 64 {
        let low = reads_of(ctx, ssa, abi);
        calls
            .get(&at)
            .into_iter()
            .flatten()
            .filter(|&&v| ssa.values[v.index()].location == Location::Slot(abi.ret_int))
            .map(|&v| low.span[v.index()])
            .max()
    } else {
        None
    };
    let ret_full = span == Some(Span::Full);
    // x64: proven read by the low dword alone by the caller's own
    // operations ([`CallerSite::ret_dword`]): every reader seen takes no
    // more, and none is unseen ([`Span::Open`]: handed to a call's argument
    // register, a tail, a dead copy) — the caller's own exit aside.
    let ret_dword = span == Some(Span::Low);
    // The call's `eax`/`rax` reaches the caller's own exit
    // ([`CallerSite::ret_handed`]): x64 any of its bytes past the low dword,
    // through copies, φs, rebuilds and the calls keeping it
    // ([`LowReads::handed`]); x86 as it is, behind φs and those calls.
    let of_ret = |v: &&ValueId| ssa.values[v.index()].location == Location::Slot(abi.ret_int);
    let ret_handed = if abi.bits == 64 {
        let low = reads_of(ctx, ssa, abi);
        calls.get(&at).into_iter().flatten().filter(of_ret).any(|&v| low.handed[v.index()])
    } else {
        calls
            .get(&at)
            .into_iter()
            .flatten()
            .filter(of_ret)
            .any(|&v| reaches_exit(ctx, ssa, abi.ret_int, v))
    };
    let xmm_read = abi.bits == 64 && used(abi.ret_float);
    let ret_used = if x87_double {
        Some(ValueKind::Float)
    } else if int_used {
        Some(ValueKind::Int)
    } else if xmm_read {
        Some(ValueKind::Float)
    } else {
        None
    };
    let ret_xmm = super::float_site::ret_xmm(ctx, ssa, frame, abi, at, xmm_read);

    let ret_hi = abi.ret_hi.map_or(HighHalf::Unused, |hi| high_half(ctx, ssa, abi, at, hi));

    Some((
        CallerSite {
            caller: ssa.entry_addr,
            at,
            placed,
            placed_regs,
            cleanup: site.map_or(0, |c| c.cleanup),
            ret_used,
            ret_hi,
            ret_lo,
            ret_xmm,
            ret_byte,
            ret_full,
            ret_dword,
            ret_handed,
        },
        gaps,
    ))
}

/// What the operations of the caller read of each value ([`low_reads`]),
/// at the first question; on x64 with the values live where SSA shows no
/// consumer ([`super::takes::hidden`]), those handed to the caller's own
/// exits ([`super::takes::exits`]) and the caller's own result at its
/// `Return`s as readers.
fn reads_of<'a>(ctx: &'a SiteCtx, ssa: &SsaFunc, abi: &Abi) -> &'a LowReads {
    ctx.hi_read.get_or_init(|| {
        if abi.bits == 64 {
            let hidden = super::takes::hidden(ctx, ssa, abi);
            let exits = super::takes::exits(ctx, ssa, abi);
            low_reads(ssa, abi.ptr, Some(abi.ret_int), &hidden, &exits)
        } else {
            low_reads(ssa, abi.ptr, None, &[], &[])
        }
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
    let Some(Operand::Value(mut target)) = call.inputs.first().copied() else { return out };
    out.push(target);
    let def = |v: ValueId| ops[..index].iter().rev().find(|o| o.output == Some(v));
    // x86 `call ecx` reads the low half of the slot `mov ecx, f` assembled.
    for code in [OpCode::SubPiece, OpCode::Piece] {
        let op = def(target).filter(|o| o.code == code);
        let Some(&Operand::Value(v)) = op.and_then(|o| match code {
            OpCode::Piece => o.inputs.last(),
            _ => o.inputs.first(),
        }) else {
            break;
        };
        target = v;
        out.push(v);
    }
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
/// свой `Return` — directly or behind φs, as `eax` ([`exit_lo`]: `-Od`
/// `return hash_search(t, j);` reaches the shared epilogue through the φ
/// beside `xor edx, edx` of the other `return`s; read as no exit, every
/// caller "ignored" `edx` and narrowed a `lua_Unsigned` to `Int:4
/// Confirmed`), — или ни то ни другое. Handed on only together with the
/// same call's `eax` at the same `Return` ([`super::exit_leaves::ExitPairs`]): the last `edx`
/// write on a path is no result where the exit returns another `eax`
/// (`if (c) g(); return 0;` merges `g`'s `edx` with the entry's at the
/// `Return`, a loop calling `g` at its head's φ).
fn high_half(ctx: &SiteCtx, ssa: &SsaFunc, abi: &Abi, at: u64, hi: Varnode) -> HighHalf {
    let of_slot = |slot: Varnode| -> SmallVec<[ValueId; 1]> {
        ctx.calls
            .get(&at)
            .into_iter()
            .flatten()
            .copied()
            .filter(|&v| ssa.values[v.index()].location == Location::Slot(slot))
            .collect()
    };
    let results = of_slot(hi);
    let read = &reads_of(ctx, ssa, abi).read;
    if results.iter().any(|&v| read.get(v.index()).copied().unwrap_or(false)) {
        return HighHalf::Read;
    }
    let pairs = ctx.exit_pairs.get_or_init(|| exit_pairs(ctx, ssa, hi, abi.ret_int));
    let lo = of_slot(abi.ret_int);
    let handed_on =
        pairs.hi.iter().zip(&pairs.lo).any(|(h, l)| {
            results.iter().any(|v| h.contains(v)) && lo.iter().any(|v| l.contains(v))
        });
    if handed_on {
        return HighHalf::Forwarded;
    }
    HighHalf::Unused
}

/// What the caller does with the `eax`/`rax` of the call at `at`
/// ([`CallerSite::ret_lo`]).
///
/// Passed to its own exit it is forwarded, even where the caller computes
/// an integer on another path (`return c ? f(x) : y`): such an operation may
/// be scratch left in `eax` by a `void` caller (`lua_callk` loads `L->ci`
/// into `rax` for `adjustresults` beside `luaD_call`), so whether the
/// callee's result is needed is the caller's own demand (`vect-db`
/// `ret_demand`). A caller whose integer is needed makes the callee needed
/// through it; one whose demand is unknown leaves the callee to its own
/// evidence, and the caller then is `void` if the callee is
/// (`exit_paths::infer_return`: a `void` callee's clobber at an exit).
fn low_half(ctx: &SiteCtx, ssa: &SsaFunc, abi: &Abi, at: u64) -> HighHalf {
    // A call proven to keep `eax` (the /GS cookie check) yields no result
    // of its own: what reaches the exit through it is the value before it
    // ([`exit_lo`]), not a demand on the callee.
    if ctx.kept_ret.binary_search(&at).is_ok() {
        return HighHalf::Unused;
    }
    let lo = abi.ret_int;
    let results: SmallVec<[ValueId; 2]> = ctx
        .calls
        .get(&at)
        .into_iter()
        .flatten()
        .copied()
        .filter(|&v| ssa.values[v.index()].location == Location::Slot(lo))
        .collect();
    let read = &reads_of(ctx, ssa, abi).read;
    if results.iter().any(|&v| read.get(v.index()).copied().unwrap_or(false)) {
        return HighHalf::Read;
    }
    let exits = exit_lo(ctx, ssa, lo);
    if results.iter().any(|v| exits.versions.contains(v)) {
        return HighHalf::Forwarded;
    }
    HighHalf::Unused
}
