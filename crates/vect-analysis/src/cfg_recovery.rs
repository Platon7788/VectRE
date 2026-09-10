use rustc_hash::{FxHashMap, FxHashSet};
use vect_disasm::{Disassembler, Flow};
use vect_ir::{BlockId, Cfg, CfgBuilder};

use crate::CodeSource;

/// Восстановить CFG функции, начинающейся в `entry`, рекурсивным спуском.
///
/// `limit` — верхняя граница функции, когда она известна из `.pdata`. Без него
/// спуск идёт, пока поток не оборвётся: у функции без `ret` (хвостовой вызов,
/// `noreturn`) это правильное поведение, а вот у функции, чей последний байт
/// упирается в следующую, — нет, и там граница обязательна.
///
/// **Два прохода, а не один.** Первый находит все адреса, куда управление может
/// прийти; второй режет по ним. Одним проходом это не делается: переход назад,
/// в середину уже разобранного блока, обязан этот блок расколоть, а к моменту
/// его обнаружения блок уже записан.
///
/// **Предел.** Блоки режутся только по границам инструкций, до которых дошёл
/// сам обход. Переход, целящийся *внутрь* уже разобранной инструкции — приём
/// анти-дизассемблирования, где один байт читается и как хвост одной
/// инструкции, и как начало другой, — такой границей не является, и на выходе
/// получаются два блока с перекрывающимися диапазонами. Это свойство спуска по
/// лидерам вообще; разрешение перекрытий — работа стадии G.
pub fn recover_cfg(
    code: &dyn CodeSource,
    dis: &Disassembler,
    entry: u64,
    limit: Option<u64>,
) -> Cfg {
    let within = |addr: u64| code.is_executable(addr) && limit.is_none_or(|l| addr < l);

    if !within(entry) {
        return CfgBuilder::new(entry).build();
    }

    // ── Проход 1: линейный спуск, сбор лидеров ───────────────────────────────
    let mut leaders: FxHashSet<u64> = FxHashSet::default();
    leaders.insert(entry);

    // Для каждого адреса инструкции — её длина и поток. Заполняется один раз и
    // переиспользуется вторым проходом, чтобы не декодировать дважды.
    let mut insns: FxHashMap<u64, (u8, Flow, Option<u64>)> = FxHashMap::default();

    let mut queue = vec![entry];
    let mut seen: FxHashSet<u64> = FxHashSet::default();

    while let Some(mut addr) = queue.pop() {
        loop {
            if !within(addr) || !seen.insert(addr) {
                break;
            }
            let Some(bytes) = window(code, addr, limit, dis.max_insn_len()) else {
                break;
            };
            let d = dis.decode_at(bytes, addr);
            insns.insert(addr, (d.len, d.flow, d.target));

            if d.flow == Flow::Invalid {
                break;
            }

            if let Some(target) = d.target
                && matches!(d.flow, Flow::Jump | Flow::CondJump)
                && within(target)
            {
                leaders.insert(target);
                queue.push(target);
            }

            let next = d.next_addr();
            if d.flow.terminates_block() {
                // Блок кончился. У условного перехода поток продолжается и на
                // следующей инструкции — она становится отдельным лидером; у
                // `jmp`, `ret` и косвенного перехода следующая инструкция
                // достижима только чужой дугой, и сами мы её не заводим.
                if d.flow.falls_through() && within(next) {
                    leaders.insert(next);
                    queue.push(next);
                }
                break;
            }
            addr = next;
        }
    }

    // ── Проход 2: нарезка блоков по лидерам ──────────────────────────────────
    let mut sorted: Vec<u64> = leaders
        .iter()
        .copied()
        .filter(|a| insns.contains_key(a))
        .collect();
    sorted.sort_unstable();

    let mut builder = CfgBuilder::new(entry);
    let mut id_of: FxHashMap<u64, BlockId> = FxHashMap::default();
    // Дуги накапливаются по адресам и проставляются после, когда все блоки уже
    // получили идентификаторы.
    let mut edges: Vec<(u64, u64)> = Vec::new();

    for &start in &sorted {
        let mut addr = start;
        let end = loop {
            let Some(&(len, flow, target)) = insns.get(&addr) else {
                break addr;
            };
            let next = addr.saturating_add(u64::from(len));
            if next <= addr {
                // Инструкция нулевой длины или адрес у самого потолка `u64`:
                // и то и другое означает, что курсор не двинется, а цикл
                // никогда не кончится. Ни одно из двух не должно случаться,
                // но «не должно» — не то, на чём стоит вешать зависание.
                break next;
            }

            if flow == Flow::Invalid {
                break next;
            }
            if let Some(target) = target
                && matches!(flow, Flow::Jump | Flow::CondJump)
                && leaders.contains(&target)
            {
                edges.push((start, target));
            }
            if flow.terminates_block() {
                if flow.falls_through() && leaders.contains(&next) {
                    edges.push((start, next));
                }
                break next;
            }
            // Следующая инструкция — лидер, значит здесь блок кончается и
            // передаёт управление ей.
            if leaders.contains(&next) {
                edges.push((start, next));
                break next;
            }
            addr = next;
        };

        id_of.insert(start, builder.add_block(start, end));
    }

    for (from, to) in edges {
        if let (Some(&f), Some(&t)) = (id_of.get(&from), id_of.get(&to)) {
            builder.add_edge(f, t);
        }
    }

    builder.build()
}

/// Окно байтов под одну инструкцию: до `max_len` байт, обрезанное границей
/// функции и концом доступной памяти.
fn window(code: &dyn CodeSource, addr: u64, limit: Option<u64>, max_len: usize) -> Option<&[u8]> {
    let mut want = max_len;
    if let Some(limit) = limit {
        want = want.min(usize::try_from(limit.saturating_sub(addr)).unwrap_or(max_len));
    }
    // У последней инструкции образа полных 15 байт может не быть — сужаем окно,
    // пока что-то не отдастся.
    (1..=want).rev().find_map(|n| code.bytes_at(addr, n))
}
