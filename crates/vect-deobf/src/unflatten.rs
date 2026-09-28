//! Unflatten CFF (спек G §7): сшить руки `state = const` в прямой поток.
//! Диспетчер `BranchInd` (в High — `Return`) выпадает из графа.
//!
//! Реальный `trap_flatten`: `0 → 3 → 2 → 5 → 1 → 4(return)`. Не доказали —
//! диспетчер остаётся, без `recovered`. VM-диспетчер без слота состояния
//! не трогаем.
//!
//! **Только доказанное (DEOBF-3).** Соответствие «состояние → рука» берётся
//! из таблицы переходов в образе: индекс таблицы — сам слот состояния (со
//! смещением `state - k`, если диспетчер его вычитает), и для каждого
//! состояния, которое пишут руки, читается своя запись. Раньше без таблицы
//! состояния раздавались рукам по порядку адресов, и перепись CFG выдавала
//! догадку за «recovered». Нет таблицы — CFG не трогаем, а называем
//! подозрение диагностикой (`Flattening`, без `recovered`).
//!
//! **Только безусловные хвосты (DEOBF-4).** Переписывается лишь блок, чей
//! единственный путь (через пустые переходы) ведёт в заголовок или
//! диспетчер: условный переход руки не превращается в безусловный.

use rustc_hash::{FxHashMap, FxHashSet};
use vect_analysis::CodeSource;
use vect_decomp::high::{AliasClass, ExprId, ExprKind, HighBlock, HighFunc, Stmt, VarOrigin};
use vect_decomp::{Diagnostic, DiagnosticKind, Exhausted, Meter};
use vect_ir::{BlockId, ImageHashMap, ImageHashSet, OpCode, SsaFunc};

use crate::high_util::{self, Defs, Peel, Work};
use crate::validate::{self, Check, Cmp, Verdict};

/// Малое состояние CFF: шесть `case` плюс запас.
const MAX_STATE: u64 = 32;

/// Сшить диспетчер flattening. [`Meter::tick`] — один проход;
/// [`Meter::spend_ops`] — узлы доказательств и число блоков.
///
/// `check` — разрядность образа: перепись сверяется исполнением
/// ([`crate::validate`]) и откатывается в «suspected», если High до и после
/// расходятся. `None` — без сверки (разрядность неизвестна вызывающему).
pub(crate) fn apply(
    high: &mut HighFunc,
    ssa: &SsaFunc,
    code: Option<&dyn CodeSource>,
    check: Option<Check>,
    meter: &mut Meter,
) -> Result<Vec<Diagnostic>, Exhausted> {
    meter.tick()?;
    let defs = Defs::new(high);
    let mut w = Work::default();
    let found = detect(high, &defs, ssa, code, &mut w);
    w.settle(meter)?;
    let plan = match found {
        Detect::None => {
            spend_blocks(high, meter)?;
            return Ok(Vec::new());
        }
        Detect::Suspected { addr, why } => {
            spend_blocks(high, meter)?;
            return Ok(vec![Diagnostic {
                kind: DiagnosticKind::Flattening,
                addr,
                message: format!("flattening suspected, not rewritten: {why}"),
            }]);
        }
        Detect::Plan(plan) => plan,
    };
    let addr = plan.addr;
    let proof = plan.proof.clone();
    let shape = plan.shape.clone();
    // Перепись — на копии; `high` меняется только принятой переписью.
    // Исчерпание бюджета после переписи (RV-H, находка 9) или посреди
    // сверки оставляет `high` исходным.
    let mut after = high.clone();
    meter.spend_ops(clone_cost(high))?;
    rewrite(&mut after, plan);
    spend_blocks(high, meter)?;
    if let Some(why) = validate::lost_effects(high, &after) {
        return Ok(vec![Diagnostic {
            kind: DiagnosticKind::Flattening,
            addr,
            message: format!("flattening {}, not rewritten: {why}", crate::SUSPECTED),
        }]);
    }
    let mut how = None;
    if let (Some(chk), Some(code)) = (check, code) {
        let verdict = verify(high, &after, ssa, chk, code, &proof, shape.as_ref(), meter)?;
        if let Verdict::Disagrees(at) = &verdict {
            return Ok(vec![Diagnostic {
                kind: DiagnosticKind::Flattening,
                addr,
                message: format!(
                    "flattening {}, not rewritten: the rewrite disagrees with the original {at}",
                    crate::SUSPECTED
                ),
            }]);
        }
        how = Some(verdict.how());
    }
    *high = after;
    Ok(vec![Diagnostic {
        kind: DiagnosticKind::Flattening,
        addr,
        message: match how {
            Some(how) => format!("flattening recovered ({how})"),
            None => format!("flattening recovered ({})", crate::UNCHECKED),
        },
    }])
}

/// Сверка переписи (DEOBF-3): выборка по всей функции, затем перебор всех
/// состояний диспетчера из доказанной таблицы. Для состояния `s` исходный
/// High начинает с `s` (константа начальной записи слота заменена на `s`),
/// переписанный — с руки, которую для `s` выбрала перепись (вход
/// перенаправлен туда, начальная запись та же); две пробы:
/// 1. все руки — стражи ([`validate::sentinel`]): диспетчер исходного
///    обязан прийти ровно в эту руку;
/// 2. рука цела, прочие — стражи: её действие и следующее состояние (в
///    какую руку поток уходит дальше) обязаны совпасть. Только для рук,
///    живых после переписи: мёртвые ей не нужны.
///
/// Так ловится и то, что выборка пропустит: состояние, в которое исходный
/// High попадает лишь на редких входах, или начальное состояние, которое на
/// деле задаёт не найденная запись.
#[allow(clippy::too_many_arguments)]
fn verify(
    before: &HighFunc,
    after: &HighFunc,
    ssa: &SsaFunc,
    chk: Check,
    code: &dyn CodeSource,
    proof: &[validate::Range],
    shape: Option<&Shape>,
    meter: &mut Meter,
) -> Result<Verdict, Exhausted> {
    let image = validate::image_of(code, proof);
    if !validate::sampled(before, after, ssa, chk, &image, &[ssa.end], meter)? {
        return Ok(Verdict::Disagrees("on sample inputs".to_owned()));
    }
    let Some(shape) = shape else {
        return Ok(Verdict::Sampled(
            "the chain starts in the entry block, no state can be forced".to_owned(),
        ));
    };
    let n = shape.by_state.len();
    if n > validate::MAX_STATES {
        return Ok(Verdict::Sampled(format!(
            "{n} dispatcher states, over the budget of {}",
            validate::MAX_STATES
        )));
    }
    let mid: Vec<u64> =
        shape.arms.iter().filter_map(|&arm| before.block(arm).map(|b| b.start)).collect();
    for &(s, arm) in &shape.by_state {
        let live = after.block(arm).is_some_and(|b| !b.stmts.is_empty());
        let keeps: &[Option<BlockId>] = if live { &[None, Some(arm)] } else { &[None] };
        for &keep in keeps {
            // Две копии High на пробу — их цена.
            meter.spend_ops(clone_cost(before).saturating_add(clone_cost(after)))?;
            let (Some(b), Some(a)) =
                (force(before, shape, s, None, keep), force(after, shape, s, Some(arm), keep))
            else {
                return Ok(Verdict::Sampled(format!("dispatcher state {s} cannot be forced")));
            };
            match validate::probe(&b, &a, ssa, chk, &image, &[ssa.end], &mid, meter)? {
                Cmp::Same => {}
                Cmp::Differ => {
                    return Ok(Verdict::Disagrees(format!("from dispatcher state {s}")));
                }
                Cmp::BothFail => {
                    return Ok(Verdict::Sampled(format!(
                        "the probe from dispatcher state {s} does not run on either side"
                    )));
                }
            }
        }
    }
    Ok(Verdict::Checked { n, of: "dispatcher states" })
}

/// Проба: копия `high`, где начальная запись слота состояния пишет `s`,
/// вход (если `redirect`) ведёт в руку `redirect`, а все руки, кроме
/// `keep`, — стражи.
fn force(
    high: &HighFunc,
    shape: &Shape,
    s: u64,
    redirect: Option<BlockId>,
    keep: Option<BlockId>,
) -> Option<HighFunc> {
    let mut h = high.clone();
    validate::set_frame_store(&mut h, shape.init.0, shape.init.1, s)?;
    if let Some(to) = redirect {
        let b = h.blocks.iter_mut().find(|b| b.id == shape.redirect)?;
        let i = b.stmts.iter().rposition(Stmt::is_terminator)?;
        match &mut b.stmts[i] {
            Stmt::Branch { cond: None, leave: None, taken, .. } => *taken = to,
            _ => return None,
        }
        b.succs = vec![to];
    }
    for &arm in &shape.arms {
        if Some(arm) != keep {
            validate::sentinel(&mut h, arm);
        }
    }
    Some(h)
}

/// Что нужно перебору состояний ([`verify`]).
#[derive(Clone)]
struct Shape {
    /// Начальная запись слота состояния: блок и номер оператора (те же в
    /// High до и после переписи: перепись меняет только терминаторы).
    init: (BlockId, usize),
    /// Руки диспетчера.
    arms: Vec<BlockId>,
    /// Состояние → рука по таблице: начальное и все, что пишут руки.
    by_state: Vec<(u64, BlockId)>,
    /// Блок, чей переход перепись направила в первую руку.
    redirect: BlockId,
}

struct Plan {
    gotos: Vec<(BlockId, BlockId)>,
    addr: u64,
    /// Байты образа, на которых стоит доказательство: записи таблицы.
    proof: Vec<validate::Range>,
    /// `None` — вход сам первая рука: состояние не навязать, только выборка.
    shape: Option<Shape>,
}

enum Detect {
    /// Не похоже на CFF.
    None,
    /// Похоже (диспетчер, слот состояния, начальное состояние), но
    /// соответствие не доказано — перепись не делается.
    Suspected {
        addr: u64,
        why: &'static str,
    },
    Plan(Plan),
}

/// Цена копии High: узлы выражений и операторы.
pub(crate) fn clone_cost(high: &HighFunc) -> u64 {
    let stmts: usize = high.blocks.iter().map(|b| b.stmts.len()).sum();
    u64::try_from(high.exprs.len().saturating_add(stmts)).unwrap_or(u64::MAX)
}

fn spend_blocks(high: &HighFunc, meter: &mut Meter) -> Result<(), Exhausted> {
    let n = u64::try_from(high.blocks.len()).unwrap_or(u64::MAX);
    meter.spend_ops(n)
}

fn detect(
    high: &HighFunc,
    defs: &Defs,
    ssa: &SsaFunc,
    code: Option<&dyn CodeSource>,
    w: &mut Work,
) -> Detect {
    let Some(disp_i) = dispatcher_index(high, ssa) else {
        return Detect::None;
    };
    let disp_id = high.blocks[disp_i].id;
    let addr = high.blocks[disp_i].start;
    let mut cases = high.blocks[disp_i].succs.clone();
    cases.sort_by_key(|&id| start_of(high, defs, id).unwrap_or(u64::MAX));
    cases.dedup();
    if cases.len() < 3 {
        return Detect::None;
    }
    let Some(state_off) = state_slot(high, defs, &cases) else {
        return Detect::None;
    };
    let Some((init, init_at)) = entry_state(high, defs, disp_id, &cases, state_off) else {
        return Detect::None;
    };
    let mut next: FxHashMap<BlockId, u64> = FxHashMap::default();
    let mut exits: FxHashSet<BlockId> = FxHashSet::default();
    let mut states: Vec<u64> = vec![init];
    for &id in &cases {
        if let Some(n) = last_state_store(high, defs, id, state_off) {
            next.insert(id, n);
            states.push(n);
        } else if is_exit(high, defs, id) {
            exits.insert(id);
        } else {
            return Detect::None;
        }
    }
    if exits.is_empty() {
        return Detect::None;
    }
    states.sort_unstable();
    states.dedup();
    let (by_state, proof) = match table_map(high, defs, &cases, disp_i, state_off, &states, code, w)
    {
        Ok(found) => found,
        Err(why) => return Detect::Suspected { addr, why },
    };
    let Some(chain) = walk_chain(init, &by_state, &next, &exits) else {
        return Detect::None;
    };
    if chain.len() < 2 {
        return Detect::None;
    }
    let mut gotos: Vec<(BlockId, BlockId)> = chain.windows(2).map(|w| (w[0], w[1])).collect();
    let first = chain[0];
    let header = header_of(high, defs, disp_id);
    let Some(from) = redirect_from(high, defs, disp_id, header, first) else {
        return Detect::Suspected { addr, why: "no unconditional entry into the dispatcher" };
    };
    if from != first {
        gotos.push((from, first));
    }
    // Каждый переписываемый хвост руки — безусловный путь назад к
    // диспетчеру: иначе перепись съела бы условный переход (DEOBF-4).
    let back: FxHashSet<BlockId> = [Some(disp_id), header].into_iter().flatten().collect();
    for &(from_b, _) in &gotos {
        if from_b != from && !loops_back(high, defs, from_b, &back) {
            return Detect::Suspected { addr, why: "a case arm does not end in a plain jump back" };
        }
    }
    if dispatcher_still_live(high, defs, disp_id, &gotos) {
        return Detect::None;
    }
    let mut by: Vec<(u64, BlockId)> = by_state.into_iter().collect();
    by.sort_unstable_by_key(|&(s, _)| s);
    let shape = (from != first && !cases.contains(&from)).then(|| Shape {
        init: init_at,
        arms: cases.clone(),
        by_state: by,
        redirect: from,
    });
    Detect::Plan(Plan { gotos, addr, proof, shape })
}

/// Единственный путь из `id` — через блоки без операторов, кроме
/// безусловного перехода, — приходит в заголовок или диспетчер.
fn loops_back(high: &HighFunc, defs: &Defs, id: BlockId, back: &FxHashSet<BlockId>) -> bool {
    let mut cur = id;
    let mut seen = FxHashSet::default();
    loop {
        if !seen.insert(cur) {
            return false;
        }
        let Some(b) = high_util::block(high, defs, cur) else {
            return false;
        };
        let [s] = b.succs.as_slice() else {
            return false;
        };
        if !plain_jump(b) {
            return false;
        }
        if back.contains(s) {
            return true;
        }
        let Some(nb) = high_util::block(high, defs, *s) else {
            return false;
        };
        let plain =
            nb.stmts.iter().all(|st| matches!(st, Stmt::Branch { cond: None, leave: None, .. }));
        if !plain {
            return false;
        }
        cur = *s;
    }
}

/// Блок уходит дальше безусловно: терминатора нет (проход) или это
/// безусловный переход внутри функции.
fn plain_jump(b: &HighBlock) -> bool {
    matches!(
        b.stmts.iter().rev().find(|s| s.is_terminator()),
        None | Some(Stmt::Branch { cond: None, leave: None, .. })
    )
}

fn header_of(high: &HighFunc, defs: &Defs, disp: BlockId) -> Option<BlockId> {
    let preds = &high_util::block(high, defs, disp)?.preds;
    if let [p] = preds.as_slice() {
        return Some(*p);
    }
    preds.iter().copied().find(|&p| {
        matches!(
            high_util::block(high, defs, p).and_then(|b| b.stmts.last()),
            Some(Stmt::Branch { cond: Some(_), .. })
        )
    })
}

pub(crate) fn dispatcher_index(high: &HighFunc, ssa: &SsaFunc) -> Option<usize> {
    let ssa_by_start: ImageHashMap<u64, usize> =
        ssa.blocks.iter().enumerate().rev().map(|(i, b)| (b.start, i)).collect();
    let mut best: Option<(usize, usize)> = None;
    for (i, b) in high.blocks.iter().enumerate() {
        if b.succs.len() < 3 {
            continue;
        }
        if !matches!(b.stmts.last(), Some(Stmt::JumpInd { .. })) {
            continue;
        }
        if let Some(&si) = ssa_by_start.get(&b.start)
            && ssa.blocks[si].ops.last().is_none_or(|o| o.code != OpCode::BranchInd)
        {
            continue;
        }
        let n = b.succs.len();
        if best.is_none_or(|(_, m)| n > m) {
            best = Some((i, n));
        }
    }
    Some(best?.0)
}

fn state_slot(high: &HighFunc, defs: &Defs, cases: &[BlockId]) -> Option<i64> {
    let mut const_only: ImageHashMap<i64, ImageHashSet<u64>> = ImageHashMap::default();
    let mut mixed: ImageHashSet<i64> = ImageHashSet::default();
    for &id in cases {
        let Some(b) = high_util::block(high, defs, id) else { continue };
        let mut last: ImageHashMap<i64, Option<u64>> = ImageHashMap::default();
        for s in &b.stmts {
            let Some((off, val)) = frame_store(high, defs, s) else { continue };
            match last.get_mut(&off) {
                Some(slot) => {
                    if let (Some(_), None) = (*slot, val) {
                        *slot = None;
                    } else if let Some(c) = val {
                        *slot = Some(c);
                    }
                }
                None => {
                    last.insert(off, val);
                }
            }
        }
        for (off, val) in last {
            match val {
                Some(c) if c <= MAX_STATE => {
                    const_only.entry(off).or_default().insert(c);
                }
                _ => {
                    mixed.insert(off);
                }
            }
        }
    }
    let mut best: Option<(i64, usize)> = None;
    let mut offs: Vec<_> = const_only.into_iter().collect();
    offs.sort_by_key(|(off, _)| *off);
    for (off, vals) in offs {
        if mixed.contains(&off) || vals.len() < 3 {
            continue;
        }
        if best.is_none_or(|(_, n)| vals.len() > n) {
            best = Some((off, vals.len()));
        }
    }
    Some(best?.0)
}

fn frame_store(high: &HighFunc, defs: &Defs, s: &Stmt) -> Option<(i64, Option<u64>)> {
    match s {
        Stmt::Store { class: AliasClass::Frame { offset }, val, size, .. }
            if *size == 4 || *size == 8 =>
        {
            Some((*offset, const_u64(high, defs, *val)))
        }
        Stmt::Assign { dst, src, .. } => match high.vars.get(dst.index()).map(|v| v.origin) {
            Some(VarOrigin::Frame { offset }) => Some((offset, const_u64(high, defs, *src))),
            _ => None,
        },
        _ => None,
    }
}

/// Константа без подстановки переменных (прежнее правило прохода): записи
/// состояния — литералы.
fn const_u64(high: &HighFunc, defs: &Defs, id: ExprId) -> Option<u64> {
    let mut e = id;
    for _ in 0..high_util::MAX_DEPTH {
        e = match high.expr(e) {
            ExprKind::Const { .. } => return high_util::const_val(high, e, defs),
            ExprKind::Op {
                code: OpCode::SubPiece | OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy,
                args,
                ..
            } if !args.is_empty() => args[0],
            _ => return None,
        };
    }
    None
}

fn last_state_store(high: &HighFunc, defs: &Defs, id: BlockId, off: i64) -> Option<u64> {
    last_state_store_at(high, defs, id, off).map(|(c, _)| c)
}

/// Последняя константная запись слота `off` в блоке: значение и номер
/// оператора.
fn last_state_store_at(
    high: &HighFunc,
    defs: &Defs,
    id: BlockId,
    off: i64,
) -> Option<(u64, usize)> {
    let b = high_util::block(high, defs, id)?;
    let mut last = None;
    for (i, s) in b.stmts.iter().enumerate() {
        if let Some((o, Some(c))) = frame_store(high, defs, s)
            && o == off
            && c <= MAX_STATE
        {
            last = Some((c, i));
        }
    }
    last
}

fn entry_state(
    high: &HighFunc,
    defs: &Defs,
    disp: BlockId,
    cases: &[BlockId],
    off: i64,
) -> Option<(u64, (BlockId, usize))> {
    let mut skip: FxHashSet<BlockId> = cases.iter().copied().collect();
    skip.insert(disp);
    let mut cur = high.entry?;
    let mut seen = FxHashSet::default();
    let mut last = None;
    while seen.insert(cur) && !skip.contains(&cur) {
        if let Some((c, i)) = last_state_store_at(high, defs, cur, off) {
            last = Some((c, (cur, i)));
        }
        let succs = high_util::block(high, defs, cur).map(|b| b.succs.as_slice()).unwrap_or(&[]);
        if succs.iter().any(|s| skip.contains(s)) {
            break;
        }
        match succs {
            [s] => cur = *s,
            _ => break,
        }
    }
    last
}

/// Состояние → рука по таблице переходов диспетчера. Индекс таблицы — сам
/// слот состояния (линейная форма адреса находит его); адрес записи для
/// каждого состояния считается точно ([`high_util::eval_exact`]) с индексом,
/// равным состоянию — `state - k`, расширения и перенос учтены. Каждое
/// состояние из `states` обязано попасть в руку диспетчера, а его запись —
/// лежать в неизменяемой памяти (RV-H, находка 4: таблицу в `.data`
/// программа могла переписать). Второе — байты доказательства для сверки:
/// записи всех состояний `0..=max`, которые удалось посчитать (исходный High
/// читает запись того состояния, в котором он сейчас).
#[allow(clippy::too_many_arguments)]
fn table_map(
    high: &HighFunc,
    defs: &Defs,
    cases: &[BlockId],
    disp_i: usize,
    state_off: i64,
    states: &[u64],
    code: Option<&dyn CodeSource>,
    w: &mut Work,
) -> Result<(ImageHashMap<u64, BlockId>, Vec<validate::Range>), &'static str> {
    const NOT_PROVEN: &str = "state-to-case table not proven";
    let code = code.ok_or(NOT_PROVEN)?;
    let disp = &high.blocks[disp_i];
    let Some(Stmt::JumpInd { target: v, .. }) = disp.stmts.last() else {
        return Err(NOT_PROVEN);
    };
    let (load_addr, rva_base) = jump_load(high, defs, *v).ok_or(NOT_PROVEN)?;
    let (_, terms) = high_util::linear(high, load_addr, defs, w, Peel::Whole, &|_| None);
    let [(index, 4)] = terms.as_slice() else {
        return Err(NOT_PROVEN);
    };
    let index = *index;
    if !is_state_slot(high, defs, index, state_off) {
        return Err(NOT_PROVEN);
    }
    let slot_of = |s: u64, w: &mut Work| {
        let leaf = |e: ExprId| (e == index).then_some(s);
        high_util::eval_exact(high, load_addr, defs, &leaf, w)
    };
    let by_start: ImageHashMap<u64, BlockId> =
        high.blocks.iter().map(|b| (b.start, b.id)).collect();
    let case_set: FxHashSet<BlockId> = cases.iter().copied().collect();
    let mut map = ImageHashMap::default();
    for &s in states {
        let slot = slot_of(s, w).ok_or(NOT_PROVEN)?;
        let raw = read_u32(code, slot).ok_or(NOT_PROVEN)?;
        if !code.is_read_only(slot, 4) {
            return Err("state-to-case table is in writable memory");
        }
        let dest = match rva_base {
            Some(base) => base.wrapping_add(u64::from(raw)),
            None => u64::from(raw),
        };
        let id = *by_start.get(&dest).ok_or(NOT_PROVEN)?;
        if !case_set.contains(&id) {
            return Err(NOT_PROVEN);
        }
        map.insert(s, id);
    }
    let max = states.last().copied().unwrap_or(0);
    let proof = (0..=max).filter_map(|s| slot_of(s, w)).map(|slot| (slot, 4)).collect();
    Ok((map, proof))
}

/// Индекс таблицы — значение слота состояния (чтение слота кадра или
/// переменная этого слота) за расширениями и сужениями.
/// Индекс таблицы — значение слота состояния, в том числе через временный
/// слот: MSVC `/Od` копирует состояние перед `switch`
/// (`mov eax,[state]; mov [tmp],eax; movsxd rax,[tmp]`).
fn is_state_slot(high: &HighFunc, defs: &Defs, index: ExprId, off: i64) -> bool {
    high_util::through_slot_copies(high, defs, index, &mut |e| {
        high_util::frame_slot_of(high, defs, e) == Some(off)
    })
}

fn jump_load(high: &HighFunc, defs: &Defs, val: ExprId) -> Option<(ExprId, Option<u64>)> {
    let v = high_util::peel_value(high, val, defs);
    if let ExprKind::Load { addr, size: 4, .. } = high.expr(v) {
        return Some((*addr, None));
    }
    let ExprKind::Op { code: OpCode::IntAdd, args, .. } = high.expr(v) else {
        return None;
    };
    if args.len() != 2 {
        return None;
    }
    let a = high_util::peel_value(high, args[0], defs);
    let b = high_util::peel_value(high, args[1], defs);
    if let ExprKind::Load { addr, size: 4, .. } = high.expr(a) {
        return Some((*addr, high_util::const_val(high, b, defs)));
    }
    if let ExprKind::Load { addr, size: 4, .. } = high.expr(b) {
        return Some((*addr, high_util::const_val(high, a, defs)));
    }
    None
}

fn walk_chain(
    init: u64,
    by_state: &ImageHashMap<u64, BlockId>,
    next: &FxHashMap<BlockId, u64>,
    exits: &FxHashSet<BlockId>,
) -> Option<Vec<BlockId>> {
    let mut chain = Vec::new();
    let mut seen = ImageHashSet::default();
    let mut cur = init;
    loop {
        if !seen.insert(cur) {
            return None;
        }
        let id = *by_state.get(&cur)?;
        chain.push(id);
        if exits.contains(&id) {
            return Some(chain);
        }
        cur = *next.get(&id)?;
        if chain.len() > by_state.len() + 1 {
            return None;
        }
    }
}

fn is_exit(high: &HighFunc, defs: &Defs, id: BlockId) -> bool {
    let Some(b) = high_util::block(high, defs, id) else {
        return false;
    };
    if matches!(b.stmts.last(), Some(Stmt::Return { .. } | Stmt::JumpInd { .. })) {
        return true;
    }
    match b.succs.as_slice() {
        [] => true,
        [s] => high_util::block(high, defs, *s).is_some_and(|n| {
            matches!(n.stmts.last(), Some(Stmt::Return { .. } | Stmt::JumpInd { .. }))
        }),
        _ => false,
    }
}

/// Блок входной цепочки, чей **единственный** преемник — заголовок,
/// диспетчер или первая рука. `None` — такого нет (развилка до диспетчера):
/// переписывать нечего, а не «вход» по умолчанию (DEOBF-4).
fn redirect_from(
    high: &HighFunc,
    defs: &Defs,
    disp: BlockId,
    header: Option<BlockId>,
    first: BlockId,
) -> Option<BlockId> {
    let entry = high.entry?;
    if entry == first {
        return Some(entry);
    }
    let mut skip: FxHashSet<BlockId> = FxHashSet::default();
    skip.insert(disp);
    skip.insert(first);
    if let Some(h) = header {
        skip.insert(h);
    }
    let mut cur = entry;
    let mut seen = FxHashSet::default();
    while seen.insert(cur) {
        let b = high_util::block(high, defs, cur)?;
        match b.succs.as_slice() {
            [s] if skip.contains(s) => return plain_jump(b).then_some(cur),
            [s] => cur = *s,
            _ => return None,
        }
    }
    None
}

fn dispatcher_still_live(
    high: &HighFunc,
    defs: &Defs,
    disp: BlockId,
    gotos: &[(BlockId, BlockId)],
) -> bool {
    let over: FxHashMap<BlockId, BlockId> = gotos.iter().copied().collect();
    let Some(entry) = high.entry else {
        return true;
    };
    let mut q = vec![entry];
    let mut seen = FxHashSet::default();
    while let Some(id) = q.pop() {
        if !seen.insert(id) {
            continue;
        }
        if id == disp {
            return true;
        }
        if let Some(&d) = over.get(&id) {
            q.push(d);
            continue;
        }
        if let Some(b) = high_util::block(high, defs, id) {
            q.extend_from_slice(&b.succs);
        }
    }
    false
}

fn rewrite(high: &mut HighFunc, plan: Plan) {
    let ix: FxHashMap<BlockId, usize> =
        high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    for (from, to) in &plan.gotos {
        if let Some(&i) = ix.get(from) {
            let addr = high.blocks[i].stmts.last().map(stmt_addr).unwrap_or(high.blocks[i].start);
            set_goto(&mut high.blocks[i], *to, addr);
        }
    }
    let live = high_util::reachable(high);
    for b in &mut high.blocks {
        if !live.contains(&b.id) {
            b.stmts.clear();
            b.succs.clear();
        }
    }
    high_util::rebuild_preds(high);
    high.keep_reachable_vars();
}

fn set_goto(block: &mut HighBlock, dest: BlockId, addr: u64) {
    let stmt = Stmt::Branch { cond: None, taken: dest, fall: None, leave: None, addr };
    match block.stmts.iter().rposition(Stmt::is_terminator) {
        Some(i) => block.stmts[i] = stmt,
        None => block.stmts.push(stmt),
    }
    block.succs = vec![dest];
}

fn start_of(high: &HighFunc, defs: &Defs, id: BlockId) -> Option<u64> {
    high_util::block(high, defs, id).map(|b| b.start)
}

fn stmt_addr(s: &Stmt) -> u64 {
    match s {
        Stmt::Assign { addr, .. }
        | Stmt::Call { addr, .. }
        | Stmt::Branch { addr, .. }
        | Stmt::Return { addr, .. }
        | Stmt::JumpInd { addr, .. } => *addr,
        Stmt::Store { addr_insn, .. } => *addr_insn,
    }
}

fn read_u32(code: &dyn CodeSource, addr: u64) -> Option<u32> {
    let b = code.bytes_at(addr, 4)?;
    if b.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
