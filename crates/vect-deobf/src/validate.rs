//! Проверка переписи CFF/VM исполнением (DEOBF-3): High до и после
//! переписи исполняются [`eval_high`], и перепись принимается, только если
//! исходы совпали.
//!
//! Доказательство переписи — таблица переходов (и байткод) в образе; этот
//! шаг — вторая, независимая проверка: таблица в записываемой секции могла
//! бы значить не то, что прочитано, а разбор рук — ошибиться. Машины
//! получают из образа ровно те байты, на которых стоит доказательство
//! (`proof`); всё прочее — ленивая память, одинаковая у обеих сторон.
//!
//! Две ступени. Выборка ([`sampled`]): вся функция на [`SAMPLES`]
//! начальных состояниях генератора. Перебор ([`probe`]): пространство
//! состояний диспетчера конечно и известно из доказанной таблицы, и
//! каждое его состояние проверяется отдельной парой проб (для CFF —
//! «начать с состояния `s`», для VM — «остановиться после шага `k`») на
//! [`PROBE_DATA`] входах, которые строят [`crate::unflatten`] и
//! [`crate::vm`]. Это проверка исполнением на конечном числе входов, не
//! доказательство (RV-H, находка 26): прошёл перебор — [`Verdict::Checked`]
//! («checked by execution on 8 sample inputs and from each of all N
//! dispatcher states on 2 inputs»); не влез в [`MAX_STATES`] или пробу
//! нельзя построить или исполнить — [`Verdict::Sampled`] с причиной.
//!
//! Сравниваются: как кончилось исполнение (`Stop`), регистр возврата
//! (`rax`/`eax`), записи в память вне страницы стека и вызовы по порядку —
//! цель и значения аргументов (RV-H, находка 10: перепись, потерявшая вызов
//! эпилога, раньше проходила). Обе стороны исполняются до одной и той же
//! точки; сверка VM — дважды: до начала эпилога (там регистр возврата — ещё
//! результат VM) и до конца функции (эпилог с его вызовами — целиком).
//! Страница стека (`[DATA, DATA + PAGE)`, в ней `STACK` оракула) не
//! сравнивается: перепись VM убирает стек байткода и его обнуление, а
//! перепись CFF — записи слота состояния; это и есть то, что она устраняет.
//! В выборке ошибка исполнения с любой стороны (топливо, неотображённое,
//! неопределённое) — не согласие. В пробе ошибка с одной стороны —
//! расхождение, с обеих — «не проверено перебором» (откат к выборке), а не
//! отказ.
//!
//! Работа сверки платится [`Meter`] по факту: узлы выражений и передачи
//! управления каждого исполнения ([`eval_high_traced`]), копии High — их
//! размером.

use std::sync::Arc;

use vect_analysis::CodeSource;
use vect_analysis::oracle2::{ImageMap, seed_machine};
use vect_decomp::high::{ExprKind, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{CalleeReads, Exhausted, Meter, eval_high_traced};
use vect_ir::{BlockId, SsaFunc, Varnode};
use vect_vir_interp::states::{DATA, PAGE, State, states};
use vect_vir_interp::{InterpError, Machine, Segment, Stop};

/// Сколько начальных состояний генератора проходит вся функция: те же
/// восемь, что у тестов ловушек корпуса (`pin_live_out_eax`).
pub(crate) const SAMPLES: usize = 8;

/// Состояния генератора, на которых исполняется каждая проба перебора:
/// узор A2 (#0, все байты различимы) и первое случайное (#8).
const PROBE_DATA: [usize; 2] = [0, 8];

/// Потолок перебора: больше состояний диспетчера — только выборка.
/// `trap_flatten` — 6 состояний, `trap_vm` — 5 шагов; `MAX_STATE` CFF (32)
/// и `MAX_STEPS` VM (64) под ним.
pub(crate) const MAX_STATES: usize = 64;

/// Как сверять: разрядность образа (по ней машина моделирует вызовы и
/// регистр возврата) и входы вызываемых функций ([`CalleeReads`]; `None` —
/// неизвестны, сравниваются все аргументы вызова).
#[derive(Clone, Copy)]
pub(crate) struct Check<'a> {
    pub(crate) bits: u32,
    pub(crate) callee: &'a dyn Fn(u64) -> Option<CalleeReads>,
}

/// Байты образа `[addr, addr + len)`, на которых стоит доказательство.
pub(crate) type Range = (u64, u64);

/// Итог сверки переписи.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Выборка и перебор всех `n` состояний диспетчера (каждое — на
    /// [`PROBE_DATA`] входах) сошлись; `of` — как они называются
    /// («dispatcher states» CFF, «bytecode steps» VM). Исполнение на
    /// конечном числе входов, не доказательство.
    Checked { n: usize, of: &'static str },
    /// Сошлась выборка; перебора не было — причина.
    Sampled(String),
    /// Разошлись — где.
    Disagrees(String),
}

impl Verdict {
    /// Хвост сообщения «recovered»: чем проверено.
    pub(crate) fn how(&self) -> String {
        match self {
            Verdict::Checked { n, of } => format!(
                "checked by execution on {SAMPLES} sample inputs and from each of all {n} {of} \
                 on {} inputs",
                PROBE_DATA.len()
            ),
            Verdict::Sampled(why) => {
                format!("checked by execution on {SAMPLES} sample inputs only: {why}")
            }
            Verdict::Disagrees(at) => format!("disagrees {at}"),
        }
    }
}

/// Исход одной пары исполнений.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cmp {
    Same,
    Differ,
    /// Обе стороны отказали: проба ничего не доказывает.
    BothFail,
}

/// Что видно снаружи после исполнения.
#[derive(PartialEq, Eq)]
struct Seen {
    stop: Stop,
    ret: u64,
    mem: Vec<(u64, u8)>,
    calls: Vec<(u64, Vec<u128>)>,
}

/// Исполнить `high` до `exit`; второе — работа исполнения.
fn observe(
    high: &HighFunc,
    entry: u64,
    exit: u64,
    chk: Check,
    st: &State,
    image: &ImageMap,
) -> (Result<Seen, InterpError>, u64) {
    let bits = chk.bits;
    let mut m = seed_machine(st, bits, Some(image));
    let (stop, trace) = eval_high_traced(&mut m, high, entry, exit, chk.callee);
    let seen = stop.and_then(|stop| {
        let ret = m.read(&Varnode::reg(0, if bits == 32 { 4 } else { 8 }))?;
        Ok(Seen { stop, ret, mem: outside_stack(&m), calls: trace.calls })
    });
    (seen, trace.work.max(1))
}

fn outside_stack(m: &Machine) -> Vec<(u64, u8)> {
    let frame = DATA..DATA + PAGE as u64;
    let mut v: Vec<(u64, u8)> = m
        .overlay()
        .iter()
        .filter(|(addr, _)| !frame.contains(*addr))
        .map(|(&addr, &byte)| (addr, byte))
        .collect();
    v.sort_unstable();
    v
}

/// `before` и `after` на состоянии `st`, обе стороны до каждой точки
/// `exits` по очереди (`ssa.entry_addr` — вход). Работа платится `meter`.
///
/// `mid` — адреса стражей ([`sentinel`]): обе стороны, ушедшие в один и тот
/// же страж, остановились посреди функции, и регистр возврата там держит
/// мёртвое промежуточное (адрес перехода диспетчера) — он не сравнивается.
#[allow(clippy::too_many_arguments)]
fn compare(
    before: &HighFunc,
    after: &HighFunc,
    ssa: &SsaFunc,
    chk: Check,
    image: &ImageMap,
    exits: &[u64],
    mid: &[u64],
    st: &State,
    meter: &mut Meter,
) -> Result<Cmp, Exhausted> {
    for &exit in exits {
        let (a, wa) = observe(before, ssa.entry_addr, exit, chk, st, image);
        let (b, wb) = observe(after, ssa.entry_addr, exit, chk, st, image);
        meter.spend_ops(wa.saturating_add(wb))?;
        match (a, b) {
            (Ok(a), Ok(b)) => {
                let in_mid = matches!(a.stop, Stop::Left(at) if mid.contains(&at));
                let same = a.stop == b.stop
                    && (in_mid || a.ret == b.ret)
                    && a.mem == b.mem
                    && a.calls == b.calls;
                if !same {
                    return Ok(Cmp::Differ);
                }
            }
            (Err(_), Err(_)) => return Ok(Cmp::BothFail),
            _ => return Ok(Cmp::Differ),
        }
    }
    Ok(Cmp::Same)
}

/// `true` — `before` и `after` сходятся на [`SAMPLES`] состояниях
/// генератора до каждой точки `exits` (отказ с любой стороны — не
/// согласие).
pub(crate) fn sampled(
    before: &HighFunc,
    after: &HighFunc,
    ssa: &SsaFunc,
    chk: Check,
    image: &ImageMap,
    exits: &[u64],
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    for st in states().iter().take(SAMPLES) {
        if compare(before, after, ssa, chk, image, exits, &[], st, meter)? != Cmp::Same {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Одна проба перебора: пара `before`/`after` на [`PROBE_DATA`] со своей
/// памятью образа `image`, до каждой точки `exits`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn probe(
    before: &HighFunc,
    after: &HighFunc,
    ssa: &SsaFunc,
    chk: Check,
    image: &ImageMap,
    exits: &[u64],
    mid: &[u64],
    meter: &mut Meter,
) -> Result<Cmp, Exhausted> {
    let all = states();
    for &i in &PROBE_DATA {
        match compare(before, after, ssa, chk, image, exits, mid, &all[i], meter)? {
            Cmp::Same => {}
            other => return Ok(other),
        }
    }
    Ok(Cmp::Same)
}

/// Сегменты из байтов доказательства: диапазоны сливаются, каждый читается
/// из образа до первого нечитаемого байта. Сегменты read-only — это данные
/// образа, запись в них и так была бы отказом.
pub(crate) fn image_of(code: &dyn CodeSource, proof: &[Range]) -> ImageMap {
    let mut ranges: Vec<Range> = proof.iter().copied().filter(|&(_, len)| len > 0).collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (addr, len) in ranges {
        let end = addr.saturating_add(len);
        match merged.last_mut() {
            Some((_, e)) if addr <= *e => *e = (*e).max(end),
            _ => merged.push((addr, end)),
        }
    }
    let mut segments = Vec::new();
    for (start, end) in merged {
        let mut bytes = Vec::new();
        let mut at = start;
        while at < end {
            match code.bytes_at(at, 1).and_then(|b| b.first().copied()) {
                Some(byte) => bytes.push(byte),
                None => break,
            }
            at += 1;
        }
        segments.push(Segment { base: start, bytes: Arc::from(bytes), writable: false });
    }
    ImageMap::from_segments(segments)
}

/// Побочное действие, которое перепись выбросила бы вместе с блоком: блок
/// исходного High с операторами, опустевший после переписи, в котором есть
/// вызов или запись в глобал. Такую перепись не делают (RV-H, находка 10).
/// Запись по неизвестному адресу (`AliasClass::Unknown`) статически от
/// записи в кадр не отличить — стек VM пишется так же; её сверяет
/// исполнение ([`compare`]: память вне страницы стека).
pub(crate) fn lost_effects(before: &HighFunc, after: &HighFunc) -> Option<String> {
    for b in &before.blocks {
        if b.stmts.is_empty() || after.block(b.id).is_some_and(|a| !a.stmts.is_empty()) {
            continue;
        }
        for s in &b.stmts {
            match s {
                Stmt::Call { addr, .. } => {
                    return Some(format!(
                        "the removed block {:#x} has a call at {addr:#x}",
                        b.start
                    ));
                }
                Stmt::Store {
                    class: vect_decomp::AliasClass::Global { addr }, addr_insn, ..
                } => {
                    return Some(format!(
                        "the removed block {:#x} writes global {addr:#x} at {addr_insn:#x}",
                        b.start
                    ));
                }
                _ => {}
            }
        }
    }
    None
}

/// Голова руки диспетчера в пробе: сразу уйти наружу на её же адрес
/// (`Stop::Left(start)`), не исполнив ни одного оператора. Так проба видит,
/// в какую руку пришёл диспетчер, и не идёт дальше.
pub(crate) fn sentinel(high: &mut HighFunc, arm: BlockId) {
    if let Some(b) = high.blocks.iter_mut().find(|b| b.id == arm) {
        b.stmts = vec![Stmt::Branch {
            cond: None,
            taken: arm,
            fall: None,
            leave: Some(b.start),
            addr: b.start,
        }];
        b.succs.clear();
    }
}

/// Записать константу `value` вместо значения записи слота кадра — оператора
/// `idx` блока `block` (`Store` в слот кадра или `Assign` переменной слота).
/// `None` — там не такая запись.
pub(crate) fn set_frame_store(
    high: &mut HighFunc,
    block: BlockId,
    idx: usize,
    value: u64,
) -> Option<()> {
    let bi = high.blocks.iter().position(|b| b.id == block)?;
    let size = match high.blocks[bi].stmts.get(idx)? {
        Stmt::Store { class: vect_decomp::AliasClass::Frame { .. }, size, .. } => *size,
        Stmt::Assign { dst, .. } => match high.vars.get(dst.index())? {
            v if matches!(v.origin, VarOrigin::Frame { .. }) => hint_size(v.hint),
            _ => return None,
        },
        _ => return None,
    };
    let c = high.intern(ExprKind::Const { value, size });
    match &mut high.blocks[bi].stmts[idx] {
        Stmt::Store { val, .. } => *val = c,
        Stmt::Assign { src, .. } => *src = c,
        _ => return None,
    }
    Some(())
}

fn hint_size(hint: TypeHint) -> u16 {
    match hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

#[cfg(test)]
mod tests {
    use vect_decomp::high::{AliasClass, ExprKind, HighBlock, Stmt};
    use vect_decomp::{Budget, Profile};
    use vect_ir::{BlockId, RegisterLayout};

    use super::*;

    struct NoImage;

    impl CodeSource for NoImage {
        fn bytes_at(&self, _addr: u64, _len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
            None
        }

        fn is_executable(&self, _addr: u64) -> bool {
            false
        }
    }

    /// Один блок: `*(uint32_t *)0x5000 = value; return`.
    fn store(value: u64) -> HighFunc {
        let mut h = HighFunc::empty();
        let addr = h.intern(ExprKind::Const { value: 0x5000, size: 8 });
        let val = h.intern(ExprKind::Const { value, size: 4 });
        let id = BlockId::after([]);
        h.entry = Some(id);
        h.blocks.push(HighBlock {
            id,
            start: 0x1000,
            end: 0x1010,
            succs: vec![],
            preds: vec![],
            stmts: vec![
                Stmt::Store {
                    addr,
                    val,
                    size: 4,
                    class: AliasClass::Global { addr: 0x5000 },
                    addr_insn: 0x1000,
                },
                Stmt::Return { val: None, addr: 0x1008 },
            ],
        });
        h
    }

    #[test]
    fn a_rewrite_that_writes_other_memory_does_not_agree() {
        let layout = RegisterLayout::new(vec![Varnode::reg(0, 8)], vec![]);
        let ssa = SsaFunc::new(layout, BlockId::after([]), 0x1000, 0x1010);
        let image = image_of(&NoImage, &[]);
        let mut m = Meter::new(Budget::deterministic(Profile::Default));
        let none = |_: u64| None;
        let mut agrees = |a: &HighFunc, b: &HighFunc, bits| {
            let chk = Check { bits, callee: &none };
            sampled(a, b, &ssa, chk, &image, &[ssa.end], &mut m).unwrap()
        };
        assert!(agrees(&store(1), &store(1), 64));
        assert!(!agrees(&store(1), &store(2), 64));
        assert!(!agrees(&store(1), &store(2), 32));
    }
}
