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
//! «начать с состояния `s`», для VM — «остановиться после шага `k`»),
//! которые строят [`crate::unflatten`] и [`crate::vm`]. Пройден перебор —
//! [`Verdict::Proven`] («proven for all N dispatcher states»); не влез в
//! [`MAX_STATES`] или пробу нельзя построить или исполнить —
//! [`Verdict::Sampled`] с причиной («validated by sampling»), и
//! диагностика говорит, какой из двух.
//!
//! Сравниваются: как кончилось исполнение (`Stop`), регистр возврата
//! (`rax`/`eax`) и записи в память вне страницы стека. Страница стека
//! (`[DATA, DATA + PAGE)`, в ней `STACK` оракула) не сравнивается: перепись
//! VM убирает стек байткода и его обнуление, а перепись CFF — записи слота
//! состояния; это и есть то, что она устраняет. В выборке ошибка
//! исполнения с любой стороны (топливо, неотображённое, неопределённое) —
//! не согласие. В пробе ошибка с одной стороны — расхождение, с обеих —
//! «не проверено перебором» (откат к выборке), а не отказ.

use std::sync::Arc;

use vect_analysis::CodeSource;
use vect_analysis::oracle2::{ImageMap, seed_machine};
use vect_decomp::high::{ExprKind, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{Exhausted, Meter, eval_high};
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

/// Байты образа `[addr, addr + len)`, на которых стоит доказательство.
pub(crate) type Range = (u64, u64);

/// Итог сверки переписи.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Выборка и перебор всех `n` состояний диспетчера сошлись; `of` —
    /// как они называются («dispatcher states» CFF, «bytecode steps» VM).
    Proven { n: usize, of: &'static str },
    /// Сошлась выборка; перебора не было — причина.
    Sampled(String),
    /// Разошлись — где.
    Disagrees(String),
}

impl Verdict {
    /// Хвост сообщения «recovered»: чем проверено.
    pub(crate) fn how(&self) -> String {
        match self {
            Verdict::Proven { n, of } => format!("proven for all {n} {of}"),
            Verdict::Sampled(why) => format!("validated by sampling on {SAMPLES} inputs: {why}"),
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
}

fn observe(
    high: &HighFunc,
    entry: u64,
    exit: u64,
    bits: u32,
    st: &State,
    image: &ImageMap,
) -> Result<Seen, InterpError> {
    let mut m = seed_machine(st, bits, Some(image));
    let stop = eval_high(&mut m, high, entry, exit)?;
    let ret = m.read(&Varnode::reg(0, if bits == 32 { 4 } else { 8 }))?;
    Ok(Seen { stop, ret, mem: outside_stack(&m) })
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

/// `before` до `exit_before`, `after` до `ssa.end`, на состоянии `st`.
///
/// `exit_before` — где останавливать исходный High: `ssa.end` (как и
/// переписанный), или начало эпилога, в который уходит выход из диспетчера
/// VM. Эпилог `/Od` зовёт `__security_check_cookie`, а машина по модели
/// вызова портит на нём `rax` — результат VM сравним только до эпилога.
/// Тогда и способ остановки (`Stop`) не сравнивается: переписанный High
/// кончается `return`, исходный — достижением `exit_before`.
#[allow(clippy::too_many_arguments)]
fn compare(
    before: &HighFunc,
    after: &HighFunc,
    ssa: &SsaFunc,
    bits: u32,
    image: &ImageMap,
    exit_before: u64,
    mid: &[u64],
    st: &State,
) -> Cmp {
    match (
        observe(before, ssa.entry_addr, exit_before, bits, st, image),
        observe(after, ssa.entry_addr, ssa.end, bits, st, image),
    ) {
        (Ok(a), Ok(b)) => {
            let stop = exit_before != ssa.end || a.stop == b.stop;
            // Остановка в страже — середина функции: регистр возврата там
            // держит мёртвое промежуточное (адрес перехода диспетчера).
            let mid = matches!(a.stop, Stop::Left(at) if mid.contains(&at)) && a.stop == b.stop;
            if stop && (mid || a.ret == b.ret) && a.mem == b.mem { Cmp::Same } else { Cmp::Differ }
        }
        (Err(_), Err(_)) => Cmp::BothFail,
        _ => Cmp::Differ,
    }
}

/// `true` — `before` и `after` сходятся на [`SAMPLES`] состояниях
/// генератора (отказ с любой стороны — не согласие).
pub(crate) fn sampled(
    before: &HighFunc,
    after: &HighFunc,
    ssa: &SsaFunc,
    bits: u32,
    image: &ImageMap,
    exit_before: u64,
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    meter.spend_ops(SAMPLES as u64)?;
    Ok(states()
        .iter()
        .take(SAMPLES)
        .all(|st| compare(before, after, ssa, bits, image, exit_before, &[], st) == Cmp::Same))
}

/// Одна проба перебора: пара `before`/`after` на [`PROBE_DATA`] со своей
/// памятью образа `image`. `mid` — адреса стражей ([`sentinel`]): обе
/// стороны, ушедшие в один и тот же страж, остановились посреди функции, и
/// регистр возврата там не сравнивается (память и остановка — да).
#[allow(clippy::too_many_arguments)]
pub(crate) fn probe(
    before: &HighFunc,
    after: &HighFunc,
    ssa: &SsaFunc,
    bits: u32,
    image: &ImageMap,
    exit_before: u64,
    mid: &[u64],
    meter: &mut Meter,
) -> Result<Cmp, Exhausted> {
    meter.spend_ops(PROBE_DATA.len() as u64)?;
    let all = states();
    for &i in &PROBE_DATA {
        match compare(before, after, ssa, bits, image, exit_before, mid, &all[i]) {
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
        fn bytes_at(&self, _addr: u64, _len: usize) -> Option<&[u8]> {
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
        let mut agrees = |a: &HighFunc, b: &HighFunc, bits| {
            sampled(a, b, &ssa, bits, &image, ssa.end, &mut m).unwrap()
        };
        assert!(agrees(&store(1), &store(1), 64));
        assert!(!agrees(&store(1), &store(2), 64));
        assert!(!agrees(&store(1), &store(2), 32));
    }
}
