//! Локальная сводка функции (CS-1, дизайн CS §3.1–3.3): что функция читает,
//! что может испортить и что доказанно сохраняет — по её собственным SSA и
//! кадру, **без** вызываемых. Полная сводка (CS-2) соберёт её с
//! [`LocalSummary`] вызываемых по SCC графа вызовов; потребители (построение
//! SSA, out-of-SSA, аргументы вызовов) перейдут на неё в CS-3/CS-4.
//!
//! # Классификация регистра
//!
//! Вселенная — общие регистры режима без SP и все xmm. Для регистра `r` на
//! каждой точке выхода (`Return`; при их отсутствии — хвостовые переходы)
//! берутся версии слота, доходящие до неё ([`super::reaching`]), и каждая
//! сводится к источникам сквозь `Copy` и φ:
//!
//! - входное значение того же слота — регистр не тронут;
//! - `Load` из слота кадра `Saved { reg: r }` (`pop rbx`, `mov rbx,
//!   [rsp+..]`) — восстановлен;
//! - запись любой другой операцией — **испорчен** самой функцией
//!   ([`WriteBy::Own`]);
//! - значение вызова (`Origin::Call`) — испорчен вызываемым по допущению
//!   ABI ([`WriteBy::Call`]; CS-2 сузит сводкой цели).
//!
//! Цикл φ (значение, гуляющее по витку) — коиндуктивно: источник, уже
//! стоящий на пути обхода, ничего не добавляет. Регистр хоть раз испорчен —
//! в [`LocalSummary::may_write`]; иначе — в [`LocalSummary::preserved`].
//! Инвариант `may_write ∩ preserved = ∅` — по построению.
//!
//! Сохранение, которое держится на вызове внутри функции или на хвосте,
//! опирается на то, что вызываемый сам сохраняет регистр (неволатильные ABI
//! SSA проводит сквозь вызов, не спрашивая), — это [`Proof::AssumedCallee`];
//! без вызовов и хвостов — [`Proof::Proven`].
//!
//! Чего сводка не говорит: о флагах (мертвы на выходе по ABI, DCE их не
//! держит) и сегментных базах. Сохранённый вручную волатильный регистр
//! (`push ecx` … `pop ecx`) кадр слотом `Saved` не называет — он уходит в
//! `may_write`: это консервативно и измеряется оракулом `summary_oracle`.

use super::exit_paths::is_entry_of;
use super::exit_points::{noreturn, restores};
use super::*;
use crate::abi::xmm;

/// Кто портит регистр.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum WriteBy {
    /// Запись операцией самой функции хотя бы на одном пути к выходу.
    Own,
    /// Только результат вызова (волатильный слот после `call`): допущение
    /// ABI о вызываемом.
    Call,
    /// Выхода не видно, а `noreturn` не доказан: портиться может всё.
    Unknown,
}

/// Регистр, который функция может оставить не таким, каким получила.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Written {
    pub reg: Varnode,
    pub by: WriteBy,
}

/// Как сохранён регистр.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum KeptHow {
    /// На каждом выходе — входное значение: функция его не пишет.
    Untouched,
    /// Хотя бы на одном выходе — восстановлен из своего слота `Saved`.
    Restored,
}

/// На чём держится утверждение о сохранении.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Proof {
    /// В функции нет ни вызовов, ни хвостов: видно целиком.
    Proven,
    /// Регистр проходит сквозь вызов или уходит в хвост: верно, если
    /// вызываемый его сохраняет (CS-2 проверит его сводкой).
    AssumedCallee,
}

/// Регистр, доходящий до каждого выхода входным значением.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Kept {
    pub reg: Varnode,
    pub how: KeptHow,
    pub proof: Proof,
}

/// Точка вызова или хвостовой переход функции.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SummaryCall {
    pub at: u64,
    /// Константная цель; `None` — косвенный вызов.
    pub target: Option<u64>,
    /// Хвостовой переход (`jmp` наружу), а не `call`.
    pub tail: bool,
}

/// Локальная сводка функции — см. модуль.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalSummary {
    /// Регистры, чьё входное значение читается (то же «использование на
    /// входе», что у сигнатуры), по возрастанию смещения.
    pub inputs: Vec<Varnode>,
    /// Смещения прочитанных стековых входов (`Arg`/`Home`) от SP на входе.
    pub stack_inputs: Vec<i64>,
    pub may_write: Vec<Written>,
    pub preserved: Vec<Kept>,
    /// Return slots (`rax`/`eax`, `edx`, `xmm0`) the function may define:
    /// it reads no incoming value of the slot and hands none back itself —
    /// the candidates [`super::compose()`] confirms by the callees of
    /// [`Self::ret_deps`] (module `summary_outputs`).
    pub outputs: Vec<Varnode>,
    /// What the function does with the incoming value of each return slot
    /// (module `summary_outputs`), in the order of [`summary_registers`].
    pub ret_deps: Vec<RetDeps>,
    pub calls: Vec<SummaryCall>,
    pub purge: u32,
    pub noreturn: bool,
    /// Выход виден только хвостами: `Return` нет.
    pub exits_assumed: bool,
    /// Мелкий отпечаток тела (FID-1, дизайн CS §3.2a).
    pub fingerprint: [u8; 32],
    /// CS-2: от каких точек вызова зависит каждый регистр, который функция
    /// сама не портит (по [`summary_registers`]) — для сборки с вызываемыми
    /// ([`super::compose()`]).
    pub deps: Vec<RegDeps>,
    /// CS-2: какие входные значения доходят до точек прямых вызовов и
    /// хвостов — транзитивные входы.
    pub passes: Vec<CallPass>,
    /// CS-2: входы, которые функция только кладёт в свой домашний слот и
    /// сама его не читает (вариадическая `f(fmt, ...)` спасает `r8`/`r9`
    /// для `va_arg`), — вход «может читаться», но через неё вызывающий
    /// параметра не получает: транзитивно они не переносятся.
    pub spilled: Vec<Varnode>,
    /// CS-2: точек вызова больше [`PASSES_MAX`] — `passes` пуст, транзитивных
    /// входов нет (вход только локальный).
    pub passes_overflow: bool,
}

/// Сколько точек зависимости держит один регистр в [`RegDeps`]; больше —
/// [`RegDeps::overflow`], и сборка берёт классификацию CS-1 (ABI).
pub const SITES_MAX: usize = 512;
/// Сколько точек вызова описывает [`LocalSummary::passes`].
pub const PASSES_MAX: usize = 4096;

/// От чего зависит регистр, который функция сама не пишет.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RegDeps {
    pub reg: Varnode,
    /// Адреса точек вызова и выходов-хвостов (в том числе косвенных), чьё
    /// поведение решает судьбу регистра: значение вызова доходит до выхода,
    /// неволатильный проходит сквозь вызов молча, хвост отдаёт регистр цели.
    /// По возрастанию.
    pub sites: Vec<u64>,
    /// Хотя бы на одном выходе — восстановлен из своего слота `Saved`.
    pub restored: bool,
    /// Своя запись дошла бы до выхода, если вызываемый регистр не трогает
    /// (значение до вызова — запись функции).
    pub own_behind: bool,
    /// Точек больше [`SITES_MAX`]: сборка не уточняет регистр.
    pub overflow: bool,
}

/// What the function does with the incoming value of a return slot
/// (module `summary_outputs`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RetDeps {
    pub reg: Varnode,
    /// An operation of the function reads the incoming value (behind
    /// copies, φs and the slot's rebuilds; not behind a call).
    pub read: bool,
    /// A `Return` may hand the incoming value back.
    pub kept: bool,
    /// The calls, tails and indirect jumps out the incoming value may reach
    /// — directly or through the result of another one —, by address.
    pub sites: Vec<RetSite>,
    /// More than [`SITES_MAX`] sites reached by the incoming value: nothing
    /// is proven of the slot.
    pub overflow: bool,
}

/// A call, tail or indirect jump out the incoming value of a return slot
/// may reach ([`RetDeps::sites`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RetSite {
    pub at: u64,
    /// The function reads the call's result of the slot (behind copies and
    /// φs): if the callee keeps the slot, it reads the incoming value.
    pub used: bool,
    /// The call's result of the slot reaches a `Return`; a tail's always
    /// does (the target returns to the caller).
    pub exits: bool,
    /// The incoming value itself reaches the site.
    pub from_entry: bool,
    /// The sites whose results reach this one, by address.
    pub via: Vec<u64>,
}

/// Входные значения, доходящие до одной точки вызова или хвоста.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallPass {
    pub at: u64,
    /// Слот в точке вызова → маска регистров [`summary_registers`] (бит `i` —
    /// `i`-й), чьё входное значение он может нести (сквозь копии и φ).
    pub regs: Vec<(Varnode, u64)>,
}

impl LocalSummary {
    /// Сводка, о которой ничего не известно: всё портится по ABI, входов не
    /// видно, ничего не сохранено.
    pub fn bottom(fingerprint: [u8; 32]) -> LocalSummary {
        LocalSummary {
            inputs: Vec::new(),
            stack_inputs: Vec::new(),
            may_write: Vec::new(),
            preserved: Vec::new(),
            outputs: Vec::new(),
            ret_deps: Vec::new(),
            calls: Vec::new(),
            purge: 0,
            noreturn: false,
            exits_assumed: false,
            fingerprint,
            deps: Vec::new(),
            passes: Vec::new(),
            passes_overflow: false,
            spilled: Vec::new(),
        }
    }

    /// Зависимости регистра `reg` (CS-2).
    pub fn deps_of(&self, reg: Varnode) -> Option<&RegDeps> {
        self.deps.iter().find(|d| d.reg == reg)
    }

    /// Сохранён ли регистр `reg` (любой степени доказанности).
    pub fn keeps(&self, reg: Varnode) -> Option<Kept> {
        self.preserved.iter().copied().find(|k| k.reg == reg)
    }
}

/// Регистры, о которых говорит сводка режима `abi.bits`.
pub fn summary_registers(abi: &Abi) -> Vec<Varnode> {
    let (gp, xmms) = if abi.bits == 64 { (16u64, 16u8) } else { (8, 8) };
    let mut out: Vec<Varnode> =
        (0..gp).filter(|&n| n != 4).map(|n| Varnode::reg(n * 8, 8)).collect();
    out.extend((0..xmms).map(xmm));
    out
}

/// Локальная сводка функции по её SSA (после проходов) и кадру. Исчерпание
/// бюджета — [`LocalSummary::bottom`] с диагностикой: наполовину
/// классифицированный регистр — «знаем неправильно».
pub fn local_summary(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    fingerprint: [u8; 32],
    budget: Budget,
) -> Partial<LocalSummary> {
    let mut meter = Meter::new(budget);
    match summarize(ssa, frame, abi, fingerprint, &mut meter) {
        Ok(s) if frame.balanced => Partial::complete(s),
        Ok(s) => Partial::partial(
            s,
            Diagnostic {
                kind: DiagnosticKind::FrameUnbalanced,
                addr: ssa.entry_addr,
                message: "кадр не сбалансирован: стековые входы и восстановления ненадёжны".into(),
            },
        ),
        Err(e) => Partial::partial(
            LocalSummary::bottom(fingerprint),
            Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr: ssa.entry_addr,
                message: e.to_string(),
            },
        ),
    }
}

fn summarize(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    fingerprint: [u8; 32],
    meter: &mut Meter,
) -> Result<LocalSummary, Exhausted> {
    let defs = definitions(ssa, meter)?;
    let calls_map = ssa.call_results();
    let entries = entry_values(ssa);
    let va = super::varargs::va_floor(ssa, frame, abi, &ssa.call_results(), &entry_values(ssa));
    let used =
        entry_uses(ssa, frame, abi, &entry_slots(ssa), va, &crate::frame_dead::no_out_args, meter)?;
    let universe = summary_registers(abi);
    let phis: ImageHashMap<ValueId, &vect_ir::Phi> =
        ssa.blocks.iter().flat_map(|b| b.phis.iter()).map(|p| (p.output, p)).collect();

    let mut s = LocalSummary::bottom(fingerprint);
    s.inputs = universe.iter().copied().filter(|r| used.contains(r)).collect();
    s.spilled = spilled_inputs(ssa, frame, &entries, &s.inputs);
    s.stack_inputs = frame
        .slots
        .iter()
        .filter(|sl| {
            sl.reads > 0 && matches!(sl.kind, SlotKind::Arg { .. } | SlotKind::Home { .. })
        })
        .map(|sl| sl.offset)
        .collect();
    s.calls = frame
        .calls
        .iter()
        .map(|c| SummaryCall { at: c.at, target: c.target, tail: false })
        .collect();
    s.calls.extend(frame.tails.iter().map(|&(at, _)| SummaryCall {
        at,
        target: tail_target(ssa, at),
        tail: true,
    }));
    s.calls.sort_by_key(|c| (c.at, c.tail));
    s.purge = if abi.bits == 64 { 0 } else { frame.purge.unwrap_or(0) };
    s.noreturn = noreturn(ssa, frame, meter)?;

    let ex = exit_points(ssa, frame, meter)?;
    s.exits_assumed = ex.returns == 0 && ex.leaves > 0;
    if ex.points.is_empty() {
        if !s.noreturn {
            // Выхода не видно, а «не возвращает» не доказано: обещать
            // сохранение нечем.
            s.may_write =
                universe.iter().map(|&reg| Written { reg, by: WriteBy::Unknown }).collect();
        }
        return Ok(s);
    }
    let proof =
        if frame.calls.is_empty() && ex.leaves == 0 { Proof::Proven } else { Proof::AssumedCallee };
    let ret_slots: Vec<Varnode> =
        std::iter::once(abi.ret_int).chain(abi.ret_hi).chain(abi.ret_float).collect();
    let call_pos = call_positions(ssa);
    let ctx = Ctx {
        ssa,
        frame,
        defs: &defs,
        phis: &phis,
        abi,
        calls_map: &calls_map,
        entries: &entries,
        call_pos: &call_pos,
    };
    // Точки вызова, мимо которых неволатильный доходит до выхода молча, — по
    // выходу: вызовы блоков, из которых выход достижим.
    let silent: Vec<Vec<u64>> =
        ex.points.iter().map(|&(b, i, _)| calls_before(ssa, &call_pos, b, i)).collect();
    let walk = super::summary_outputs::RetWalk::new(ssa, abi, &calls_map, &entries, &ex.points);
    for &r in &ret_slots {
        let d = walk.deps(r, meter)?;
        if !d.read && !d.kept && !d.overflow {
            s.outputs.push(r);
        }
        s.ret_deps.push(d);
    }
    for r in universe {
        meter.spend_ops(1)?;
        let mut acc = Sources::default();
        for (p, &(block, index, leaves)) in ex.points.iter().enumerate() {
            // Уход в чужую функцию (хвост, косвенный переход): её волатильные
            // по ABI портятся, как и после `call` (вызову это делает SSA).
            let mut here = Sources { call: leaves && !abi.is_nonvolatile(r), ..Sources::default() };
            let versions = reaching(ssa, &calls_map, &entries, block, index, r);
            // Ни одной версии — слот в функции не тронут и не прочитан:
            // входного значения в SSA нет, а на выходе — оно.
            here.entry = versions.is_empty();
            for v in versions {
                classify(&ctx, v, r, &mut here, meter)?;
            }
            if leaves {
                // Регистр на выходе хвостом — тот, с которым вернётся цель.
                let at = ssa.blocks[block].ops[index].addr;
                here.sites.push(at);
            }
            if here.entry && abi.is_nonvolatile(r) {
                here.sites.extend_from_slice(&silent[p]);
            }
            acc.merge(here);
        }
        if acc.own {
            s.may_write.push(Written { reg: r, by: WriteBy::Own });
        } else {
            if acc.call {
                s.may_write.push(Written { reg: r, by: WriteBy::Call });
            } else {
                let how = if acc.restored { KeptHow::Restored } else { KeptHow::Untouched };
                s.preserved.push(Kept { reg: r, how, proof });
            }
            acc.sites.sort_unstable();
            acc.sites.dedup();
            let overflow = acc.overflow || acc.sites.len() > SITES_MAX;
            if overflow {
                acc.sites.clear();
            }
            s.deps.push(RegDeps {
                reg: r,
                sites: acc.sites,
                restored: acc.restored,
                own_behind: acc.own_behind,
                overflow,
            });
        }
    }
    let (passes, overflow) =
        super::summary_passes::call_passes(ssa, frame, abi, &calls_map, &entries, meter)?;
    s.passes = passes;
    s.passes_overflow = overflow;
    Ok(s)
}

/// Что нужно [`classify`] о функции.
struct Ctx<'a> {
    ssa: &'a SsaFunc,
    frame: &'a Frame,
    defs: &'a [Option<(usize, usize)>],
    phis: &'a ImageHashMap<ValueId, &'a vect_ir::Phi>,
    abi: &'a Abi,
    calls_map: &'a ImageHashMap<u64, Vec<ValueId>>,
    entries: &'a ImageHashMap<Varnode, ValueId>,
    call_pos: &'a ImageHashMap<u64, (usize, usize)>,
}

/// Место (блок, операция) каждой `Call`/`CallInd` по адресу.
fn call_positions(ssa: &SsaFunc) -> ImageHashMap<u64, (usize, usize)> {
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

/// Адреса вызовов, которые могут стоять на пути к операции `index` блока
/// `block`: вызовы блоков, из которых блок достижим, и свои — до операции
/// (все, если блок на витке). По возрастанию; больше [`SITES_MAX`] — сколько
/// есть, сборка всё равно откажется.
fn calls_before(
    ssa: &SsaFunc,
    call_pos: &ImageHashMap<u64, (usize, usize)>,
    block: usize,
    index: usize,
) -> Vec<u64> {
    let mut seen = vec![false; ssa.blocks.len()];
    let mut work: Vec<usize> = ssa.blocks[block].preds.iter().map(|p| p.index()).collect();
    while let Some(b) = work.pop() {
        if std::mem::replace(&mut seen[b], true) {
            continue;
        }
        work.extend(ssa.blocks[b].preds.iter().map(|p| p.index()));
    }
    let on_loop = seen[block];
    let mut out: Vec<u64> = call_pos
        .iter()
        .filter(|&(_, &(b, i))| seen[b] || (b == block && (on_loop || i < index)))
        .map(|(&at, _)| at)
        .collect();
    out.sort_unstable();
    out
}

/// Точки, где управление уходит из функции, и сколько из них — `Return`.
struct ExitPoints {
    /// (блок, операция, уходит ли управление в чужую функцию).
    points: Vec<(usize, usize, bool)>,
    returns: usize,
    /// Хвостовые переходы и косвенные переходы без известных целей.
    leaves: usize,
}

/// Все выходы функции сразу: `Return`, хвостовые `Branch`/`CBranch` кадра и
/// `BranchInd` блока без преемников (переход по неразрешённой таблице или
/// хвост через регистр). У сигнатуры выходы — `Return`, а хвосты лишь при их
/// отсутствии; сводке нужен каждый путь наружу: регистр, испорченный перед
/// хвостом к соседу, — испорчен.
fn exit_points(ssa: &SsaFunc, frame: &Frame, meter: &mut Meter) -> Result<ExitPoints, Exhausted> {
    let tails: ImageHashSet<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    let mut ex = ExitPoints { points: Vec::new(), returns: 0, leaves: 0 };
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            let leaves = match op.code {
                OpCode::Return => false,
                OpCode::Branch | OpCode::CBranch if tails.contains(&op.addr) => true,
                OpCode::BranchInd if b.succs.is_empty() => true,
                _ => continue,
            };
            if leaves {
                ex.leaves += 1;
            } else {
                ex.returns += 1;
            }
            ex.points.push((bi, oi, leaves));
        }
    }
    Ok(ex)
}

/// Источники версий регистра на выходе.
///
/// `own`/`call`/`restored`/`entry` — то, что видно до первого вызова назад
/// от выхода (классификация CS-1); `own_behind`, `sites` — и за вызовами
/// (значение до вызова), для сборки CS-2.
#[derive(Default, Clone)]
struct Sources {
    own: bool,
    call: bool,
    restored: bool,
    /// Входное значение самого регистра дошло до выхода без вызова на пути
    /// в SSA.
    entry: bool,
    own_behind: bool,
    /// Точки вызова, чьё значение — источник (на любой глубине), и хвосты.
    sites: Vec<u64>,
    overflow: bool,
}

impl Sources {
    fn merge(&mut self, o: Sources) {
        self.own |= o.own;
        self.call |= o.call;
        self.restored |= o.restored;
        self.entry |= o.entry;
        self.own_behind |= o.own_behind;
        self.overflow |= o.overflow;
        self.sites.extend(o.sites);
    }
}

/// Свести версию `v` слота `r` к источникам (см. модуль). Обход в глубину
/// со стеком и множеством посещённых: φ витка, вернувшийся к себе, ничего
/// не добавляет (коиндукция). За значением вызова обход идёт в значение
/// слота **до** вызова (`behind`): оно и останется, если вызываемый регистр
/// не трогает.
fn classify(
    ctx: &Ctx<'_>,
    v: ValueId,
    r: Varnode,
    out: &mut Sources,
    meter: &mut Meter,
) -> Result<(), Exhausted> {
    let Ctx { ssa, frame, defs, phis, abi, .. } = *ctx;
    // Общий регистр 32-битного режима: архитектурны только младшие `ptr` байт.
    let narrow = abi.bits == 32 && r.offset < 128;
    let mut seen: ImageHashSet<(ValueId, bool)> = ImageHashSet::default();
    let mut work = vec![(v, false)];
    while let Some((cur, behind)) = work.pop() {
        if !seen.insert((cur, behind)) {
            continue;
        }
        meter.spend_ops(1)?;
        let def = ssa.values[cur.index()];
        let own = |out: &mut Sources| {
            if behind {
                out.own_behind = true;
            } else {
                out.own = true;
            }
        };
        match def.origin {
            Origin::Entry => {
                if !is_entry_of(ssa, cur, r) {
                    // Входное значение другого слота: `mov rbx, rcx`.
                    own(out);
                } else if !behind {
                    out.entry = true;
                }
            }
            Origin::Call { at } => {
                if !behind {
                    out.call = true;
                }
                out.sites.push(at);
                if out.sites.len() > SITES_MAX {
                    out.overflow = true;
                    continue;
                }
                if let Some(&(b, i)) = ctx.call_pos.get(&at) {
                    for pre in reaching(ssa, ctx.calls_map, ctx.entries, b, i, r) {
                        work.push((pre, true));
                    }
                }
            }
            Origin::Phi => match phis.get(&cur) {
                Some(phi) => work.extend(phi.args.iter().map(|&(_, a)| (a, behind))),
                None => own(out),
            },
            Origin::Op => {
                if restores(ssa, frame, defs, cur, r) {
                    out.restored = true;
                    continue;
                }
                let follow = def_op(ssa, defs, cur).and_then(|op| {
                    let at = |i: usize| match op.inputs.get(i) {
                        Some(&Operand::Value(next)) => Some(next),
                        _ => None,
                    };
                    match op.code {
                        OpCode::Copy => at(0),
                        // x86: запись 32-битного имени достраивает
                        // восьмибайтовый слот (`Piece(SubPiece(старое, 4),
                        // новое)`, R15) — байтов `[4, 8)` не называет ни одна
                        // инструкция, значение регистра — младшая половина.
                        OpCode::Piece if narrow => at(1),
                        OpCode::SubPiece
                            if narrow
                                && def.size == abi.ptr
                                && matches!(
                                    op.inputs.get(1),
                                    Some(Operand::Const { value: 0, .. })
                                ) =>
                        {
                            at(0)
                        }
                        _ => None,
                    }
                });
                match follow {
                    Some(next) => work.push((next, behind)),
                    None => own(out),
                }
            }
        }
    }
    Ok(())
}

/// Константная цель хвостового перехода по адресу `at`.
fn tail_target(ssa: &SsaFunc, at: u64) -> Option<u64> {
    ssa.blocks.iter().flat_map(|b| b.ops.iter()).find_map(|op| {
        if op.addr != at || !matches!(op.code, OpCode::Branch | OpCode::CBranch) {
            return None;
        }
        match op.inputs.first()? {
            Operand::Const { value, .. } => Some(*value),
            Operand::Value(_) => None,
        }
    })
}

/// Входы из `inputs`, чьё входное значение функция только сохраняет в слот
/// `Home` (тень Win64), который сама не читает: каждое использование —
/// `Store` в такой слот.
fn spilled_inputs(
    ssa: &SsaFunc,
    frame: &Frame,
    entries: &ImageHashMap<Varnode, ValueId>,
    inputs: &[Varnode],
) -> Vec<Varnode> {
    let of: ImageHashMap<ValueId, Varnode> =
        inputs.iter().filter_map(|&r| entries.get(&r).map(|&v| (v, r))).collect();
    if of.is_empty() {
        return Vec::new();
    }
    let mut stored: ImageHashSet<Varnode> = ImageHashSet::default();
    let mut other: ImageHashSet<Varnode> = ImageHashSet::default();
    for b in &ssa.blocks {
        for phi in &b.phis {
            for (_, a) in &phi.args {
                if let Some(&r) = of.get(a) {
                    other.insert(r);
                }
            }
        }
        for op in &b.ops {
            for (i, input) in op.inputs.iter().enumerate() {
                let Operand::Value(v) = *input else { continue };
                let Some(&r) = of.get(&v) else { continue };
                let unread_home = op.code == OpCode::Store
                    && i == 1
                    && matches!(op.inputs.first(), Some(&Operand::Value(addr))
                    if matches!(frame.rel.get(addr.index()), Some(&Rel::Known(k))
                        if frame.slots.iter().any(|s| {
                            s.offset <= k
                                && k < s.offset + i64::from(s.size)
                                && matches!(s.kind, SlotKind::Home { .. })
                                && s.reads == 0
                        })));
                if unread_home {
                    stored.insert(r);
                } else {
                    other.insert(r);
                }
            }
        }
    }
    inputs.iter().copied().filter(|r| stored.contains(r) && !other.contains(r)).collect()
}
