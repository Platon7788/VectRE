use rustc_hash::FxHashSet;
use vect_disasm::{Disassembler, Flow};
use vect_ir::Cfg;

use crate::{CodeSource, recover_cfg};

/// Найти начала функций образа.
///
/// `seeds` — точка входа и экспорты; `bounds` — пары `(начало, конец)` из
/// `.pdata`. Каждое начало из `bounds` само по себе является затравкой: у
/// функции, на которую никто не ссылается прямо, других свидетельств нет, а
/// компилятор про неё знает.
///
/// **Только прямые вызовы.** Косвенные цели в A1 не разрешаются: для этого
/// нужны таблицы переходов и таблица `/guard:cf`, и это отдельная работа.
/// Здесь важнее не выдумать функцию там, где её нет: ложное начало отравляет
/// весь анализ ниже по течению.
///
/// **Никакого линейного прочёсывания.** Пустой список затравок даёт пустой
/// результат, а не попытку разобрать всю секцию: линейная развёртка на
/// данных внутри `.text` производит мусорные функции пачками.
pub fn discover_functions(
    code: &dyn CodeSource,
    dis: &Disassembler,
    seeds: &[u64],
    bounds: &[(u64, u64)],
) -> Vec<u64> {
    let mut found: FxHashSet<u64> = FxHashSet::default();
    let mut queue: Vec<u64> = Vec::new();

    for &addr in seeds.iter().chain(bounds.iter().map(|(start, _)| start)) {
        if code.is_executable(addr) && found.insert(addr) {
            queue.push(addr);
        }
    }

    while let Some(start) = queue.pop() {
        let limit = bounds.iter().find(|(begin, _)| *begin == start).map(|(_, end)| *end);
        let cfg = recover_cfg(code, dis, start, limit);

        for target in direct_call_targets(code, dis, &cfg) {
            if code.is_executable(target) && found.insert(target) {
                queue.push(target);
            }
        }
    }

    let mut out: Vec<u64> = found.into_iter().collect();
    out.sort_unstable();
    out
}

/// Цели прямых `call` внутри уже построенного CFG — в порядке обхода блоков
/// и инструкций, как встретились: с повторами, если одна цель зовётся
/// дважды, и без проверки, что цель исполняема. Это ядро
/// [`discover_functions`] (там повторы гасит множество найденных, а
/// неисполняемые цели отбрасывает `is_executable`) и запроса
/// `direct_calls` в `vect-db`, который сортирует и снимает дубли сам.
///
/// Только прямые `call` с известной целью: косвенные (`call [rip+…]`,
/// `call rax`) цели не имеют, и здесь их нет.
pub fn direct_call_targets(code: &dyn CodeSource, dis: &Disassembler, cfg: &Cfg) -> Vec<u64> {
    let mut out = Vec::new();

    for (_, block) in cfg.blocks() {
        let mut addr = block.start;
        while addr < block.end {
            // Окно сужается и границей блока, и концом доступной памяти. Верхняя
            // граница — та же, что у `recover_cfg`: без неё этот проход мог бы
            // прочитать инструкцию, начавшуюся внутри блока, но уходящую хвостом
            // за `block.end` в следующий, и разойтись с тем, как блок был нарезан.
            let want = dis
                .max_insn_len()
                .min(usize::try_from(block.end - addr).unwrap_or(dis.max_insn_len()));
            let Some(bytes) = (1..=want).rev().find_map(|n| code.bytes_at(addr, n)) else {
                break;
            };
            let d = dis.decode_at(bytes, addr);
            if d.flow == Flow::Call
                && let Some(target) = d.target
            {
                out.push(target);
            }
            // Нет ветки на `d.len == 0`: `decode_at` гарантирует ненулевую длину
            // на каждом пути (нерасшифруемые байты — это `Invalid` длины 1), так
            // что `next_addr()` всегда двигает курсор вперёд. Ветка была бы
            // мёртвой; не возвращать её.
            addr = d.next_addr();
        }
    }

    out
}
