use std::borrow::Cow;
use std::collections::BTreeMap;

use vect_disasm::{Disassembler, Flow, Insn};
use vect_ir::{BlockId, Cfg, CfgBuilder, ImageHashMap, ImageHashSet};

use crate::CodeSource;
use crate::discovery::{Bounds, Owner, is_image_base, jump_table, rva_table, table_entries};
use crate::extent::Extent;
use crate::noreturn::{AllReturn, CallExits};
mod table_proof;
mod table_range;
use table_range::{CachedTargets, TableCache};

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
/// лидерам вообще; hang на таком входе недопустим, Dual-decode образа — нет.
///
/// **Таблица переходов.** `Flow::IndirectJump` сам по себе цели не имеет, но
/// если селектор — индекс в таблицу в образе (`jmp [table+idx]`, x64 RVA),
/// слоты, указывающие внутрь этой функции, становятся лидерами и преемниками
/// блока. Те же `jump_table` / `rva_table`, что у discovery: затравки
/// функций не меняются.
pub fn recover_cfg(
    code: &dyn CodeSource,
    dis: &Disassembler,
    entry: u64,
    limit: Option<u64>,
) -> Cfg {
    recover_cfg_with(code, dis, entry, limit, &AllReturn)
}

/// [`recover_cfg`] с моделью вызовов, которые не возвращаются: блок
/// кончается на таком вызове, дуги на следующую инструкцию нет, и байты за
/// ним спуск из этого вызова не читает — это набивка, данные или соседняя
/// функция (см. `crate::noreturn`). Достижимы они только чужой дугой.
pub fn recover_cfg_with(
    code: &dyn CodeSource,
    dis: &Disassembler,
    entry: u64,
    limit: Option<u64>,
    exits: &dyn CallExits,
) -> Cfg {
    recover_cfg_until(code, dis, entry, limit, exits, &|| false)
        .unwrap_or_else(|| CfgBuilder::new(entry).build())
}

/// Сколько инструкций спуск декодирует между опросами `stop` в
/// [`recover_cfg_until`]: тысячи инструкций — десятые доли миллисекунды.
pub(crate) const STOP_CHECK_EVERY: usize = 4096;

/// [`recover_cfg`], которое можно прервать: `stop` опрашивается каждые
/// `STOP_CHECK_EVERY` декодированных инструкций, `true` — `None`, графа
/// нет. Для обнаружения функций (UI-C-14): отмена не ждёт конца обхода
/// одной огромной функции; для запроса `cfg` базы (RV-C 7) — отмена
/// задания не ждёт спуска по функции в миллионы инструкций.
pub fn recover_cfg_until(
    code: &dyn CodeSource,
    dis: &Disassembler,
    entry: u64,
    limit: Option<u64>,
    exits: &dyn CallExits,
    stop: &dyn Fn() -> bool,
) -> Option<Cfg> {
    recover_cfg_in(code, dis, entry, Extent::up_to(limit), exits, stop)
}

/// [`recover_cfg_until`] в пределах [`Extent`]: до конца первичной записи
/// `.pdata` и в кусках функции (`UNW_FLAG_CHAININFO`) — переход в свой
/// кусок не обрывает спуск, как переход за предел.
pub fn recover_cfg_in(
    code: &dyn CodeSource,
    dis: &Disassembler,
    entry: u64,
    extent: Extent<'_>,
    exits: &dyn CallExits,
    stop: &dyn Fn() -> bool,
) -> Option<Cfg> {
    recover_cfg_and_insns(code, dis, entry, extent, exits, stop).map(|(cfg, _)| cfg)
}

/// [`recover_cfg_until`] вместе с декодированными инструкциями спуска —
/// по адресу, те самые, по которым нарезаны блоки. Тому, кто следом
/// проходит инструкции блоков (`noreturn::summarize`), не нужно
/// декодировать их второй раз.
pub(crate) fn recover_cfg_and_insns(
    code: &dyn CodeSource,
    dis: &Disassembler,
    entry: u64,
    extent: Extent<'_>,
    exits: &dyn CallExits,
    stop: &dyn Fn() -> bool,
) -> Option<(Cfg, BTreeMap<u64, Insn>)> {
    // RGN-2: функция вне модулей (код региона дампа) в модуль не входит —
    // переход туда (возврат протектора за украденными байтами) — выход из
    // функции, не её блок. Переходы между модулями — как прежде.
    let outside = code.module_of(entry).is_none();
    let within = |addr: u64| {
        code.is_executable(addr)
            && extent.contains(addr)
            && !(outside && code.module_of(addr).is_some())
    };
    // Чья таблица переходов: эта функция до предела и её куски.
    let chunk_bounds = Bounds::new(extent.chunks());
    let owner = Owner { function: entry, limit: extent.limit(), bounds: &chunk_bounds };

    if !within(entry) {
        return Some((CfgBuilder::new(entry).build(), BTreeMap::new()));
    }

    // ── Проход 1: линейный спуск, сбор лидеров ───────────────────────────────
    let mut leaders: ImageHashSet<u64> = ImageHashSet::default();
    leaders.insert(entry);

    // Для каждого адреса инструкции — длина, поток и якоря таблиц. Заполняется
    // один раз и переиспользуется вторым проходом, чтобы не декодировать дважды.
    // По возрастанию адреса (ANA-3): слоты таблицы ищутся среди инструкций
    // блока `[начало, jmp]` — диапазонным запросом, а не обходом всех.
    let mut insns: BTreeMap<u64, Insn> = BTreeMap::new();
    // База образа среди `value_ref` функции — первая найденная, как её нашёл
    // бы проход по всем инструкциям; копится по мере декодирования.
    let mut image_base: Option<u64> = None;
    // Слоты таблицы на косвенный переход: `(jmp, инструкций в его блоке,
    // база) → цели`. Пересчёт — только когда что-то из ключа изменилось.
    let mut tables = TableCache::default();

    let mut queue = vec![entry];
    // Инструкции текущего линейного спуска до текущей — окно
    // `ends_in_noreturn_call`; буфер один на функцию.
    let mut run: Vec<Insn> = Vec::new();
    let mut seen: ImageHashSet<u64> = ImageHashSet::default();
    // Косвенные переходы: (начало блока, адрес jmp). Таблицу вяжем к этому jmp.
    let mut jmps: Vec<(u64, u64)> = Vec::new();
    // Инструкции, на которых спуск оборвался по нулевой заливке
    // (`is_zero_fill`): байтов во втором проходе нет, только адреса.
    let mut zero_fill: ImageHashSet<u64> = ImageHashSet::default();
    // Цели переходов, на которых спуск остановился как на хвостовом вызове
    // ([`Extent::foreign`]).
    let mut stopped: Vec<u64> = Vec::new();

    loop {
        while let Some(mut addr) = queue.pop() {
            let block_start = addr;
            run.clear();
            loop {
                if !within(addr) || !seen.insert(addr) {
                    break;
                }
                let Some(bytes) = window(code, addr, extent.end_at(addr), dis.max_insn_len())
                else {
                    break;
                };
                let d = dis.decode_insn(&bytes, addr);
                insns.insert(addr, d);
                if insns.len().is_multiple_of(STOP_CHECK_EVERY) && stop() {
                    drop_elsewhere((insns, seen, leaders, tables, queue, jmps, zero_fill));
                    return None;
                }
                if image_base.is_none()
                    && let Some(v) = d.value_ref
                    && is_image_base(code, v)
                {
                    image_base = Some(v);
                }

                if d.flow == Flow::Invalid {
                    break;
                }
                if is_zero_fill(&bytes) {
                    // Проход 2 режет блок здесь же (RV-B, находка 23): без
                    // отметки он шёл бы дальше — дугой проваливания на
                    // лидера за нулями или через чужой код за ними.
                    zero_fill.insert(addr);
                    break;
                }

                if let Some(target) = d.target
                    && matches!(d.flow, Flow::Jump | Flow::CondJump)
                    && within(target)
                {
                    if extent.foreign(target, d.flow == Flow::CondJump) {
                        stopped.push(target);
                    } else {
                        leaders.insert(target);
                        queue.push(target);
                    }
                }

                if d.flow == Flow::IndirectJump {
                    jmps.push((block_start, addr));
                    let targets = cached_table_targets(
                        &mut tables,
                        code,
                        dis,
                        &insns,
                        image_base,
                        &owner,
                        extent,
                        block_start,
                        addr,
                    );
                    for &t in targets.discovery() {
                        if within(t) {
                            leaders.insert(t);
                            queue.push(t);
                        }
                    }
                }

                if ends_in_noreturn_call(&d, &run, exits) {
                    break;
                }
                run.push(d);
                let next = d.next_addr();
                if d.flow.terminates_block() {
                    // Блок кончился. У условного перехода поток продолжается и на
                    // следующей инструкции — она становится отдельным лидером; у
                    // `jmp`, `ret` и косвенного перехода следующая инструкция
                    // достижима только чужой дугой, и сами мы её не заводим —
                    // кроме слотов таблицы, которые уже поставлены в очередь.
                    if d.flow.falls_through() && within(next) {
                        leaders.insert(next);
                        queue.push(next);
                    }
                    break;
                }
                addr = next;
            }
        }
        // Таблица могла ссылаться на блоки, чьи `lea`/`mem_ref` декодировались
        // после первого IndirectJump. Пока находятся новые слоты — спускаемся.
        let mut extra: Vec<u64> = Vec::new();
        for &(block_start, jmp) in &jmps {
            let targets = cached_table_targets(
                &mut tables,
                code,
                dis,
                &insns,
                image_base,
                &owner,
                extent,
                block_start,
                jmp,
            );
            extra.extend(
                targets.discovery().iter().copied().filter(|&t| within(t) && !seen.contains(&t)),
            );
        }
        if extra.is_empty() {
            break;
        }
        for t in extra {
            leaders.insert(t);
            queue.push(t);
        }
    }
    // Стоп, до которого спуск всё же дошёл своим путём — проваливанием или
    // условным переходом (`ja default` перед таблицей `switch`), — код этой
    // функции, а «начало» на нём — метка, названная эвристикой (слот
    // таблицы, пролог): переход туда — дуга, а не хвост. Тело за меткой уже
    // пройдено тем путём; не хватает только лидера, иначе безусловный `jmp`
    // уходил бы в середину своего блока без дуги (а с лидером от
    // проваливания — в начало блока без дуги).
    for t in stopped {
        if insns.contains_key(&t) {
            leaders.insert(t);
        }
    }

    // ── Проход 2: нарезка блоков по лидерам ──────────────────────────────────
    let mut sorted: Vec<u64> = leaders.iter().copied().filter(|a| insns.contains_key(a)).collect();
    sorted.sort_unstable();

    let mut builder = CfgBuilder::new(entry);
    let mut id_of: ImageHashMap<u64, BlockId> = ImageHashMap::default();
    // Дуги накапливаются по адресам и проставляются после, когда все блоки уже
    // получили идентификаторы.
    let mut edges: Vec<(u64, u64)> = Vec::new();
    // Отмена опрашивается и здесь: блок линейного кода в миллионы
    // инструкций нарезается секундами, и без опроса отмена ждала бы конца.
    let mut cut = 0usize;
    let mut cancelled = false;

    'blocks: for &start in &sorted {
        let mut addr = start;
        run.clear();
        let end = loop {
            cut += 1;
            if cut.is_multiple_of(STOP_CHECK_EVERY) && stop() {
                cancelled = true;
                break 'blocks;
            }
            let Some(insn) = insns.get(&addr).copied() else {
                break addr;
            };
            let next = addr.saturating_add(u64::from(insn.len));
            if next <= addr {
                // Инструкция нулевой длины или адрес у самого потолка `u64`:
                // и то и другое означает, что курсор не двинется, а цикл
                // никогда не кончится. Ни одно из двух не должно случаться,
                // но «не должно» — не то, на чём стоит вешать зависание.
                break next;
            }

            if insn.flow == Flow::Invalid || zero_fill.contains(&addr) {
                break next;
            }
            if let Some(target) = insn.target
                && matches!(insn.flow, Flow::Jump | Flow::CondJump)
                && leaders.contains(&target)
            {
                edges.push((start, target));
            }
            if insn.flow == Flow::IndirectJump {
                let targets = cached_table_targets(
                    &mut tables,
                    code,
                    dis,
                    &insns,
                    image_base,
                    &owner,
                    extent,
                    start,
                    addr,
                );
                for &t in &targets.hints {
                    if leaders.contains(&t) {
                        edges.push((start, t));
                    }
                }
            }
            if ends_in_noreturn_call(&insn, &run, exits) {
                break next;
            }
            run.push(insn);
            if insn.flow.terminates_block() {
                if insn.flow.falls_through() && leaders.contains(&next) {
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
    if cancelled {
        drop_elsewhere((insns, seen, leaders, tables, sorted, builder, id_of, edges, zero_fill));
        return None;
    }

    for (from, to) in edges {
        if let (Some(&f), Some(&t)) = (id_of.get(&from), id_of.get(&to)) {
            builder.add_edge(f, t);
        }
    }

    drop((seen, leaders, sorted, id_of, zero_fill));
    let cfg = table_proof::certify(
        builder.build(),
        &insns,
        tables.values().filter_map(|t| t.proof.as_ref()),
        entry,
    );
    Some((cfg, insns))
}

/// Освободить промежуточные структуры прерванного спуска на отдельном
/// потоке. Карта инструкций и множества растут с пройденным: на десятках
/// миллионов инструкций их освобождение — сотни миллисекунд, и отмена,
/// которая должна быть мгновенной, ждала бы их на потоке пула. Отменённый
/// ответ никому не нужен — пусть его память освобождает кто-то другой.
fn drop_elsewhere<T: Send + 'static>(garbage: T) {
    // Поток не создался (исчерпаны ресурсы) — замыкание с грузом
    // освобождается здесь же: медленнее, но верно.
    let _handed_off =
        std::thread::Builder::new().name("cfg-drop".into()).spawn(move || drop(garbage)).is_ok();
    #[cfg(test)]
    tests::HANDED_OFF.with(|n| n.set(n.get() + usize::from(_handed_off)));
}

/// Вызов, после которого поток не продолжается: блок кончается на нём.
/// `before` — инструкции блока перед ним (`CallExits::never_returns_after`).
fn ends_in_noreturn_call(insn: &Insn, before: &[Insn], exits: &dyn CallExits) -> bool {
    matches!(insn.flow, Flow::Call | Flow::IndirectCall)
        && exits.never_returns_after(insn, &mut before.iter().rev().copied())
}

/// [`table_targets`] с памятью: ответ для `jmp` пересчитывается, только
/// если с прошлого раза в его блоке `[block_start, jmp]` прибавились
/// инструкции или нашлась база образа (ANA-3). Прежде таблица искалась
/// заново на каждый косвенный переход на каждом круге и во втором проходе —
/// обходом всех инструкций функции.
#[allow(clippy::too_many_arguments)]
fn cached_table_targets<'t>(
    tables: &'t mut TableCache,
    code: &dyn CodeSource,
    dis: &Disassembler,
    insns: &BTreeMap<u64, Insn>,
    image_base: Option<u64>,
    owner: &Owner<'_>,
    extent: Extent<'_>,
    block_start: u64,
    jmp_addr: u64,
) -> &'t CachedTargets {
    let in_block = insns.range(block_start..=jmp_addr).count();
    // A newly decoded branch can bypass a guard outside this block.
    let candidate = table_proof::recognize(code, dis, insns, jmp_addr);
    let guard_generation = table_range::guard(code, dis, insns, jmp_addr).map(|_| insns.len());
    let fresh = tables.get(&jmp_addr).is_some_and(|cached| {
        cached.in_block == in_block
            && cached.image_base == image_base
            && cached.guard_generation == guard_generation
            && cached.candidate == candidate
    });
    if !fresh {
        let hints = table_targets(code, dis, insns, image_base, owner, block_start, jmp_addr);
        let proof = match tables.get(&jmp_addr).filter(|old| old.candidate == candidate) {
            Some(old) => old.proof.clone(),
            None => candidate.and_then(|c| c.read_exact(code, dis, insns, owner, extent)),
        };
        let discovery = if let Some(p) = &proof {
            let mut discovery = hints.clone();
            discovery.extend_from_slice(&p.targets);
            discovery.sort_unstable();
            discovery.dedup();
            discovery
        } else {
            Vec::new()
        };
        tables.insert(
            jmp_addr,
            CachedTargets {
                in_block,
                image_base,
                guard_generation,
                hints,
                candidate,
                discovery,
                proof,
            },
        );
    }
    &tables[&jmp_addr]
}

/// Слоты таблицы этого `IndirectJump`: `mem_ref` / `indexed_disp` инструкций
/// его блока (включая сам jmp), плюс ImageBase, уже найденный в функции.
/// `owner` — эта функция до предела и её куски, без остального `.pdata`.
fn table_targets(
    code: &dyn CodeSource,
    dis: &Disassembler,
    insns: &BTreeMap<u64, Insn>,
    image_base: Option<u64>,
    owner: &Owner<'_>,
    block_start: u64,
    jmp_addr: u64,
) -> Vec<u64> {
    let ptr = (dis.bits() / 8) as usize;
    let entry = owner.function;
    let mut out = Vec::new();
    for insn in insns.range(block_start..=jmp_addr).map(|(_, i)| i) {
        if let Some(mem) = insn.mem_ref
            && code.is_executable(mem)
        {
            let slots = table_range::guarded_slots(code, dis, insns, entry, jmp_addr, mem);
            if let Some(slots) = slots {
                out.extend(
                    table_entries(code, ptr, mem, |v| v)
                        .take(slots)
                        .take_while(|&v| owner.owns_block(code, dis, v)),
                );
            } else {
                out.extend(jump_table(code, dis, ptr, mem, owner));
            }
        }
    }
    if let Some(base) = image_base {
        for insn in insns.range(block_start..=jmp_addr).map(|(_, i)| i) {
            if let Some(disp) = insn.indexed_disp
                && let Some(table) = base.checked_add(disp)
            {
                out.extend(rva_table(code, dis, base, table, owner));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Инструкция из двух нулевых байтов (`add [eax], al` / `add [rax], al`) —
/// не код, а незаполненная память: хвост секции, у которой виртуальный
/// размер больше сырого (упакованный образ, код которого распаковывается
/// при запуске, — Engine.dll под `.ncg0`: 29 МБ нулей за 10 МБ файла), или
/// набивка. Компилятор её не выпускает (`Decoded::odd`), а спуск по ней не
/// кончается: `00 00` не уводит поток, и каждый корень в такой области
/// декодировал бы её до конца секции — миллионы инструкций на корень.
/// Блок на ней обрывается, как на недекодируемой.
fn is_zero_fill(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0, 0])
}

/// Окно байтов под одну инструкцию: до `max_len` байт, обрезанное границей
/// функции и концом доступной памяти.
fn window(
    code: &dyn CodeSource,
    addr: u64,
    limit: Option<u64>,
    max_len: usize,
) -> Option<Cow<'_, [u8]>> {
    let mut want = max_len;
    if let Some(limit) = limit {
        want = want.min(usize::try_from(limit.saturating_sub(addr)).unwrap_or(max_len));
    }
    // У последней инструкции образа полных 15 байт может не быть — сужаем окно,
    // пока что-то не отдастся.
    (1..=want).rev().find_map(|n| code.bytes_at(addr, n))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// Линейный код: `n` раз `nop`, затем `ret`.
    struct Sled(Vec<u8>);

    const BASE: u64 = 0x40_0000;

    impl CodeSource for Sled {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
            let off = usize::try_from(addr.checked_sub(BASE)?).ok()?;
            self.0.get(off..off.checked_add(len)?).map(std::borrow::Cow::Borrowed)
        }

        fn is_executable(&self, addr: u64) -> bool {
            addr >= BASE && addr < BASE + self.0.len() as u64
        }
    }

    thread_local! {
        /// Сколько раз [`drop_elsewhere`] отдал груз другому потоку (на
        /// этом потоке теста).
        pub(super) static HANDED_OFF: Cell<usize> = const { Cell::new(0) };
    }

    /// [`Sled`], считающий чтения байтов: работа спуска, видимая снаружи.
    struct Counting<'a>(&'a Sled, Cell<usize>);

    impl CodeSource for Counting<'_> {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
            self.1.set(self.1.get() + 1);
            self.0.bytes_at(addr, len)
        }

        fn is_executable(&self, addr: u64) -> bool {
            self.0.is_executable(addr)
        }
    }

    /// Что спуск сделал после отмены, поднятой на `raise_at`-м опросе:
    /// `(чтений байтов после отмены, отдано ли освобождение другому потоку)`.
    fn after_cancel(code: &Sled, raise_at: usize) -> (usize, bool) {
        let dis = Disassembler::new(32).expect("x86");
        let code = Counting(code, Cell::new(0));
        let polls = Cell::new(0usize);
        let reads_at_raise: Cell<Option<usize>> = Cell::new(None);
        let stop = || {
            polls.set(polls.get() + 1);
            if polls.get() >= raise_at {
                if reads_at_raise.get().is_none() {
                    reads_at_raise.set(Some(code.1.get()));
                }
                return true;
            }
            false
        };
        let handed_before = HANDED_OFF.with(Cell::get);
        let out = recover_cfg_until(&code, &dis, BASE, None, &AllReturn, &stop);
        assert!(out.is_none(), "raised at poll {raise_at} of {}", polls.get());
        assert_eq!(polls.get(), raise_at, "stop is not polled again once it said true");
        let reads = code.1.get() - reads_at_raise.get().expect("stop was raised");
        (reads, HANDED_OFF.with(Cell::get) == handed_before + 1)
    }

    /// RV-B (23): блок, оборванный первым проходом на нулевой заливке, и во
    /// втором кончается на ней: ни дуги проваливания на лидера сразу за
    /// нулями, ни продолжения через него.
    #[test]
    fn a_block_cut_at_zero_fill_has_no_fall_through_in_pass_two() {
        // jz +2 (→ +4); +2: `00 00` (add [eax], al); +4: ret.
        let code = Sled(vec![0x74, 0x02, 0x00, 0x00, 0xC3]);
        let dis = Disassembler::new(32).expect("x86");
        let cfg = recover_cfg(&code, &dis, BASE, None);
        let zero = cfg.block_at(BASE + 2).expect("the zero-fill block");
        let zero = cfg.block(zero);
        assert_eq!((zero.start, zero.end), (BASE + 2, BASE + 4));
        assert!(zero.succs.is_empty(), "spurious fall-through: {:?}", zero.succs);
        let ret = cfg.block_at(BASE + 4).expect("the ret block, reached by the jump");
        let entry = cfg.block(cfg.entry().expect("entry"));
        assert!(entry.succs.contains(&ret));
    }

    /// Задержка отмены не зависит от того, сколько спуск успел пройти: и в
    /// начале первого прохода, и в конце второго (нарезка блоков, где
    /// раньше опроса не было) спуск опрашивает `stop` каждые
    /// [`STOP_CHECK_EVERY`] инструкций, после `true` не читает ни байта и
    /// отдаёт память пройденного другому потоку. Проверяется это, а не
    /// часы (RV-F1: граница «< 50 мс» флапала бы под нагрузкой): опрос на
    /// `2·N/K − 2`-м шаге достижим, только если второй проход опрашивает.
    #[test]
    fn cancellation_latency_does_not_grow_with_progress() {
        const N: usize = 2_000_000;
        let mut bytes = vec![0x90u8; N];
        bytes.push(0xC3);
        let code = Sled(bytes);
        let polls_per_pass = N / STOP_CHECK_EVERY;
        for (what, raise_at) in [
            ("early", 2),
            ("end of pass 1", polls_per_pass - 1),
            ("pass 2", 2 * polls_per_pass - 2),
        ] {
            let (reads, handed_off) = after_cancel(&code, raise_at);
            assert_eq!(reads, 0, "{what}: decoding went on after cancel");
            assert!(handed_off, "{what}: the walked state was freed on the cancelling thread");
        }
    }
}
