//! Проверка переписи CFF/VM исполнением (DEOBF-3): High до и после
//! переписи исполняются [`eval_high`] на одних и тех же начальных
//! состояниях генератора, и перепись принимается, только если исходы
//! совпали на каждом.
//!
//! Доказательство переписи — таблица переходов (и байткод) в образе; этот
//! шаг — вторая, независимая проверка: таблица в записываемой секции могла
//! бы значить не то, что прочитано, а разбор рук — ошибиться. Машины
//! получают из образа ровно те байты, на которых стоит доказательство
//! (`proof`); всё прочее — ленивая память, одинаковая у обеих сторон.
//!
//! Сравниваются: как кончилось исполнение (`Stop`), регистр возврата
//! (`rax`/`eax`) и записи в память вне страницы стека. Страница стека
//! (`[DATA, DATA + PAGE)`, в ней `STACK` оракула) не сравнивается: перепись
//! VM убирает стек байткода и его обнуление, а перепись CFF — записи слота
//! состояния; это и есть то, что она устраняет. Ошибка
//! исполнения с любой стороны (топливо, неотображённое, неопределённое) —
//! не согласие: доказать нечем, перепись не делается.

use std::sync::Arc;

use vect_analysis::CodeSource;
use vect_analysis::oracle2::{ImageMap, STACK, seed_machine};
use vect_decomp::{HighFunc, eval_high};
use vect_ir::{SsaFunc, Varnode};
use vect_vir_interp::Segment;
use vect_vir_interp::states::{DATA, PAGE, states};

/// Сколько начальных состояний генератора сравнивается: те же восемь, что
/// у тестов ловушек корпуса (`pin_live_out_eax`).
pub(crate) const SAMPLES: usize = 8;

/// Байты образа `[addr, addr + len)`, на которых стоит доказательство.
pub(crate) type Range = (u64, u64);

/// `true` — `before` и `after` сходятся на [`SAMPLES`] состояниях.
///
/// `exit_before` — где останавливать исходный High: `ssa.end` (как и
/// переписанный), или начало эпилога, в который уходит выход из диспетчера
/// VM. Эпилог `/Od` зовёт `__security_check_cookie`, а машина по модели
/// вызова портит на нём `rax` — результат VM сравним только до эпилога.
/// Тогда и способ остановки (`Stop`) не сравнивается: переписанный High
/// кончается `return`, исходный — достижением `exit_before`.
pub(crate) fn agrees(
    before: &HighFunc,
    after: &HighFunc,
    ssa: &SsaFunc,
    bits: u32,
    code: &dyn CodeSource,
    proof: &[Range],
    exit_before: u64,
) -> bool {
    let image = image_of(code, proof);
    let ret = Varnode::reg(0, if bits == 32 { 4 } else { 8 });
    let frame = DATA..DATA + PAGE as u64;
    for st in states().iter().take(SAMPLES) {
        let mut a = seed_machine(st, bits, Some(&image));
        let mut b = seed_machine(st, bits, Some(&image));
        if bits == 32 && !(first_param_in_ecx(&mut a) && first_param_in_ecx(&mut b)) {
            return false;
        }
        let (Ok(sa), Ok(sb)) = (
            eval_high(&mut a, before, ssa.entry_addr, exit_before),
            eval_high(&mut b, after, ssa.entry_addr, ssa.end),
        ) else {
            return false;
        };
        if exit_before == ssa.end && sa != sb {
            return false;
        }
        match (a.read(&ret), b.read(&ret)) {
            (Ok(x), Ok(y)) if x == y => {}
            _ => return false,
        }
        let outside = |m: &vect_vir_interp::Machine| {
            let mut v: Vec<(u64, u8)> = m
                .overlay()
                .iter()
                .filter(|(addr, _)| !frame.contains(*addr))
                .map(|(&addr, &byte)| (addr, byte))
                .collect();
            v.sort_unstable();
            v
        };
        if outside(&a) != outside(&b) {
            return false;
        }
    }
    true
}

/// x86: первый параметр — один и тот же и в `[esp + 4]` (cdecl/stdcall, так
/// его читает исходный код), и в `ecx` (так `eval_high` связывает `Param 0`
/// на 32 битах — модель fastcall). Перепись VM называет вход `a0` — «первый
/// параметр», — и без этого сверка сравнивала бы `(x+2)*3` исходника с
/// `(ecx+2)*3` переписи, то есть соглашение о вызове, а не перепись.
fn first_param_in_ecx(m: &mut vect_vir_interp::Machine) -> bool {
    let Ok(x) = m.read(&Varnode::ram(STACK + 4, 4)) else { return false };
    m.write(&Varnode::reg(8, 4), x).is_ok()
}

/// Сегменты из байтов доказательства: диапазоны сливаются, каждый читается
/// из образа до первого нечитаемого байта. Сегменты read-only — это данные
/// образа, запись в них и так была бы отказом.
fn image_of(code: &dyn CodeSource, proof: &[Range]) -> ImageMap {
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

#[cfg(test)]
mod tests {
    use vect_decomp::high::{AliasClass, ExprKind, HighBlock, Stmt};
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
        assert!(agrees(&store(1), &store(1), &ssa, 64, &NoImage, &[], ssa.end));
        assert!(!agrees(&store(1), &store(2), &ssa, 64, &NoImage, &[], ssa.end));
        assert!(!agrees(&store(1), &store(2), &ssa, 32, &NoImage, &[], ssa.end));
    }
}
