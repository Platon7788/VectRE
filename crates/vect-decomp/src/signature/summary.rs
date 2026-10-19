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

use super::exit_paths::{is_entry_of, noreturn, restores};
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
    /// Слоты возврата (`rax`/`eax`, `edx`, `xmm0`), записанные на каждом
    /// выходе.
    pub outputs: Vec<Varnode>,
    pub calls: Vec<SummaryCall>,
    pub purge: u32,
    pub noreturn: bool,
    /// Выход виден только хвостами: `Return` нет.
    pub exits_assumed: bool,
    /// Мелкий отпечаток тела (FID-1, дизайн CS §3.2a).
    pub fingerprint: [u8; 32],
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
            calls: Vec::new(),
            purge: 0,
            noreturn: false,
            exits_assumed: false,
            fingerprint,
        }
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
    let used = entry_uses(ssa, frame, abi, &entry_slots(ssa), meter)?;
    let universe = summary_registers(abi);
    let phis: ImageHashMap<ValueId, &vect_ir::Phi> =
        ssa.blocks.iter().flat_map(|b| b.phis.iter()).map(|p| (p.output, p)).collect();

    let mut s = LocalSummary::bottom(fingerprint);
    s.inputs = universe.iter().copied().filter(|r| used.contains(r)).collect();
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
    for r in universe {
        meter.spend_ops(1)?;
        let mut acc = Sources::default();
        let mut written_everywhere = true;
        for &(block, index, leaves) in &ex.points {
            // Уход в чужую функцию (хвост, косвенный переход): её волатильные
            // по ABI портятся, как и после `call` (вызову это делает SSA).
            let mut here = Sources { call: leaves && !abi.is_nonvolatile(r), ..Sources::default() };
            for v in reaching(ssa, &calls_map, &entries, block, index, r) {
                classify(ssa, frame, &defs, &phis, abi, v, r, &mut here, meter)?;
            }
            written_everywhere &= here.own || here.call;
            acc.merge(here);
        }
        if acc.own {
            s.may_write.push(Written { reg: r, by: WriteBy::Own });
        } else if acc.call {
            s.may_write.push(Written { reg: r, by: WriteBy::Call });
        } else {
            let how = if acc.restored { KeptHow::Restored } else { KeptHow::Untouched };
            s.preserved.push(Kept { reg: r, how, proof });
        }
        if written_everywhere && ret_slots.contains(&r) {
            s.outputs.push(r);
        }
    }
    Ok(s)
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
#[derive(Default, Clone, Copy)]
struct Sources {
    own: bool,
    call: bool,
    restored: bool,
}

impl Sources {
    fn merge(&mut self, o: Sources) {
        self.own |= o.own;
        self.call |= o.call;
        self.restored |= o.restored;
    }
}

/// Свести версию `v` слота `r` к источникам (см. модуль). Обход в глубину
/// со стеком и множеством посещённых: φ витка, вернувшийся к себе, ничего
/// не добавляет (коиндукция).
#[allow(clippy::too_many_arguments)]
fn classify(
    ssa: &SsaFunc,
    frame: &Frame,
    defs: &[Option<(usize, usize)>],
    phis: &ImageHashMap<ValueId, &vect_ir::Phi>,
    abi: &Abi,
    v: ValueId,
    r: Varnode,
    out: &mut Sources,
    meter: &mut Meter,
) -> Result<(), Exhausted> {
    // Общий регистр 32-битного режима: архитектурны только младшие `ptr` байт.
    let narrow = abi.bits == 32 && r.offset < 128;
    let mut seen: ImageHashSet<ValueId> = ImageHashSet::default();
    let mut work = vec![v];
    while let Some(cur) = work.pop() {
        if !seen.insert(cur) {
            continue;
        }
        meter.spend_ops(1)?;
        let def = ssa.values[cur.index()];
        match def.origin {
            Origin::Entry => {
                if !is_entry_of(ssa, cur, r) {
                    // Входное значение другого слота: `mov rbx, rcx`.
                    out.own = true;
                }
            }
            Origin::Call { .. } => out.call = true,
            Origin::Phi => match phis.get(&cur) {
                Some(phi) => work.extend(phi.args.iter().map(|&(_, a)| a)),
                None => out.own = true,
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
                    Some(next) => work.push(next),
                    None => out.own = true,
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
