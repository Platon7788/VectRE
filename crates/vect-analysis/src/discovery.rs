use vect_disasm::{Disassembler, Flow, Insn};
use vect_ir::{Cfg, ImageHashMap, ImageHashSet};

use crate::CodeSource;
use crate::cfg_recovery::recover_cfg_until;
use crate::noreturn::AllReturn;

/// Найти начала функций образа.
///
/// `seeds` — точка входа и экспорты; `bounds` — пары `(начало, конец)` из
/// `.pdata`. Каждое начало из `bounds` само по себе является затравкой: у
/// функции, на которую никто не ссылается прямо, других свидетельств нет, а
/// компилятор про неё знает.
///
/// Четыре источника новых функций, все — из уже найденных:
///
/// 1. **Прямые `call`** ([`direct_call_targets`]) — кроме `call` в
///    собственную следующую инструкцию: это `call $+5; pop`, способ узнать
///    свой адрес, а не вызов.
/// 2. **Адрес кода как значение** (`Decoded::value_ref`): `push offset f`,
///    `lea rcx,[rip+f]`, `mov [g], offset f` — так функция уходит в
///    `lua_pcallk`, в `qsort`, в поле структуры. На корпусе B0 ни одно такое
///    значение не указало мимо функции. Исключение — адрес, положенный на
///    стек прямо перед `ret` (`push_ret_target`): `push imm; ret` и
///    `lea r,[t]; push r; ret` — это `jmp t`, продолжение той же функции,
///    а не указатель на другую.
/// 3. **Таблицы указателей** (`pointer_table`): операнд, указывающий в
///    данные (`value_ref` или `mem_ref`: `push offset base_funcs`,
///    `call [ops+eax*4]`), — якорь; от него читаются слоты ширины адреса,
///    пока каждый — указатель в образ или ноль; исполняемые — функции.
///    Первый слот, который не указатель, кончает таблицу — это то, что
///    отличает `luaL_Reg`/`ops[]` от таблиц областей SEH (`-2, filter,
///    handler`: `-2` первым и обрывает) и от текста.
/// 4. **Хвостовые вызовы** (хвостовые переходы в `drain`): безусловный `jmp` из функции
///    наружу её диапазона в адрес, которого нет ни в одном диапазоне
///    `.pdata`, — вызов листовой функции, а не переход: у листовой функции
///    записи в `.pdata` нет, а блоки самой функции за её концом бывают
///    только как фрагменты с собственной записью (`UNW_FLAG_CHAININFO`), и
///    те в диапазонах есть. Диапазон функции — её запись `.pdata`; у
///    функции без записи (листовой, как `intarith` в lua) он — от начала до
///    ближайшей следующей записи, и наружу считается только вперёд:
///    компилятор функции не перемежает, а `jmp` назад за начало — это и
///    хвостовой вызов, и вход внутри цикла (задача 4 B0), и различить их
///    нечем. Без `.pdata` вовсе (x86) правила нет; такая функция остаётся
///    невидимой, если её не зовут иначе (lua x86 O2: `luaE_warning`,
///    `checkcontrol` — два из 773).
///
/// Без 2 и 3 на x86, где нет `.pdata`, lua виден на десятую часть: весь
/// интерпретатор входит через `pmain`, переданный указателем в
/// `lua_pcallk`, а библиотеки регистрируются таблицами `luaL_Reg`.
///
/// И ещё одно, что не источник функций, а источник *кода для просмотра*:
/// **таблицы переходов `switch`** (`jump_table`). `recover_cfg` косвенный
/// переход не разрешает, и всё, что лежит за `jmp [table+eax*4]`, — тела
/// `case` — в CFG не попадает; вызовы оттуда никто не видит. На x86 таблица
/// лежит в `.text` за функцией и адресуется абсолютно, так что `mem_ref` в
/// исполняемой памяти — это она: её элементы (адреса блоков той же
/// функции, не раньше её начала) обходятся как дополнительные корни
/// просмотра — из них собираются вызовы и операнды, но функциями они не
/// становятся. На x64 таблица — 32-битные RVA, индексуемые от регистра с
/// базой образа (`lea rdx,[rip+__ImageBase]; mov ecx,[rdx+rax*4+disp]`):
/// база узнаётся по `MZ` в её байтах, `disp` — по `indexed_disp`, и таблица
/// `base + disp` обходится так же (`rva_table`). Тела `case` там покрыты
/// `.pdata`, но листовая функция без `.pdata`, которую зовут только из
/// `case`, без этого не видна. Полное разрешение переходов — в CFG, а не
/// здесь, — отдельная работа стадии B.
///
/// Здесь важнее не выдумать функцию там, где её нет: ложное начало
/// отравляет весь анализ ниже по течению. Поэтому таблица указателей
/// читается только от якоря из кода, а не прочёсыванием секции, а кандидат
/// из указателя (источники 2–4; не прямой `call`, не `.pdata`, не
/// затравка) обязан выдержать две проверки. Первая — начало похоже на код
/// (`looks_like_code`: не текст, не слот таблицы указателей, и
/// `Disassembler::plausible_code` на первых инструкциях). Вторая — CFG от
/// него строится как у функции (`sane_function`): ни одной странной
/// инструкции и ни одного перехода внутрь инструкции. В `.text` у MSVC
/// лежат не только функции: таблицы переходов, областей SEH, `FuncInfo`, а
/// в системных DLL с `/MERGE:.rdata=.text` — и таблицы виртуальных
/// функций, GUID, строки (wintrust x86: `0x10001000..0x10001200`, первые
/// байты `.text`, — таблицы, а не код). Указатель на них приходит из кода
/// так же, как указатель на функцию, а четыре байта таблицы декодируются в
/// инструкцию не хуже пролога, — но `jo`/`loopne` из таких «инструкций»
/// ведут в середину соседних, GUID кончается `aaa` и `retf`, и это их
/// выдаёт.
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
    discover_functions_checked(code, dis, seeds, &[], bounds)
}

/// [`discover_functions`], где затравки из `checked` (по возрастанию)
/// недоверенные (ANA-5): эвристика вроде слотов таблиц указателей
/// (`rdex::pointer_tables`) может назвать середину функции или данные в
/// `.text`. Такая затравка становится функцией, только если выдержит те же
/// две проверки, что кандидат из указателя: `looks_like_code` и
/// `sane_function`. Доверенные затравки (вход, экспорты, `.pdata`,
/// таблицы загрузчика) идут как есть. Затравка, которая есть и в `seeds`, и
/// в `checked`, проверяется: вызывающий кладёт в `checked` только адреса,
/// которых нет ни в одном доверенном источнике. Порядок `seeds` сохраняется.
pub fn discover_functions_checked(
    code: &dyn CodeSource,
    dis: &Disassembler,
    seeds: &[u64],
    checked: &[u64],
    bounds: &[(u64, u64)],
) -> Vec<u64> {
    // Без флага отмены обход не прерывается: `Err` здесь не бывает.
    discover(code, dis, seeds, checked, bounds, None).unwrap_or_default()
}

/// Обнаружение прервано флагом отмены ([`install_cancel`]): частичный
/// список функций не отдаётся — его нельзя принять за полный.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("function discovery was cancelled")]
pub struct DiscoveryCancelled;

/// [`discover_functions_checked`], которое можно отменить (UI-C-14): флаг,
/// поставленный на этом потоке [`install_cancel`], проверяется на каждом
/// корне обхода, каждом слоте прохода по данным и внутри спуска по CFG
/// (раз в несколько тысяч инструкций) — задержка отмены не зависит от
/// размера одной функции; поднятый флаг — `Err(DiscoveryCancelled)`, и
/// частичного результата нет. Без установленного флага — то же, что
/// `discover_functions_checked`.
pub fn discover_functions_cancellable(
    code: &dyn CodeSource,
    dis: &Disassembler,
    seeds: &[u64],
    checked: &[u64],
    bounds: &[(u64, u64)],
) -> Result<Vec<u64>, DiscoveryCancelled> {
    let flag = DISCOVERY_CANCEL.with(|slot| slot.borrow().clone());
    discover(code, dis, seeds, checked, bounds, flag.as_deref())
}

/// Флаг отмены обхода. Опрос — одно `Relaxed`-чтение атомика, поэтому
/// смотрят на него на каждом шаге: прежде (раз в 64 корня) один корень на
/// 29 МБ нулей Engine.dll стоил 10–20 с, и отмена ждала минуты.
struct Cancel<'a> {
    flag: Option<&'a std::sync::atomic::AtomicBool>,
}

impl Cancel<'_> {
    fn raised(&self) -> bool {
        self.flag.is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn check_now(&self) -> Result<(), DiscoveryCancelled> {
        if self.raised() { Err(DiscoveryCancelled) } else { Ok(()) }
    }

    /// CFG корня; спуск опрашивает флаг изнутри.
    fn cfg(
        &self,
        code: &dyn CodeSource,
        dis: &Disassembler,
        entry: u64,
        limit: Option<u64>,
    ) -> Result<Cfg, DiscoveryCancelled> {
        recover_cfg_until(code, dis, entry, limit, &AllReturn, &|| self.raised())
            .ok_or(DiscoveryCancelled)
    }

    /// [`sane_function`] с опросом флага внутри спуска.
    fn sane(
        &self,
        code: &dyn CodeSource,
        dis: &Disassembler,
        addr: u64,
    ) -> Result<bool, DiscoveryCancelled> {
        sane_function(code, dis, addr, &|| self.raised()).ok_or(DiscoveryCancelled)
    }
}

fn discover(
    code: &dyn CodeSource,
    dis: &Disassembler,
    seeds: &[u64],
    checked: &[u64],
    bounds: &[(u64, u64)],
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Vec<u64>, DiscoveryCancelled> {
    let cancel = Cancel { flag: cancel };
    cancel.check_now()?;
    // ANA-1: `.pdata` индексируется один раз — точный поиск начала, «следующее
    // начало», «внутри какого-нибудь диапазона» — вместо линейного прохода по
    // десяткам тысяч записей на каждый корень и каждого кандидата.
    let bounds = &Bounds::new(bounds);
    let mut found: ImageHashSet<u64> = ImageHashSet::default();
    // Корни просмотра: начала функций и цели таблиц переходов; для каждого —
    // начало функции, которой он принадлежит.
    let mut scanned: ImageHashSet<u64> = ImageHashSet::default();
    let mut queue: Vec<(u64, u64)> = Vec::new();
    let mut walked: ImageHashSet<u64> = ImageHashSet::default();
    // Кандидаты из указателей, которых `sane_function` уже отверг: на
    // одну таблицу виртуальных функций ссылаются десятки методов, и без
    // памяти каждый корень строил бы CFG отвергнутого слота заново.
    let mut rejected: ImageHashSet<u64> = ImageHashSet::default();
    let ptr = (dis.bits() / 8) as usize;
    // Проход по указателям в данных (C2) — один раз, после того как
    // основной цикл вытянул всё, что видно из кода. Rust `&[fn]` и
    // статические vtable-ы, на которые из кода никто не ссылается,
    // сеют свои методы только через data-xref.
    let mut data_seeded = false;

    progress_stage(discovery_stage::SEEDS);
    // Начальные семена = только `seeds`; `bounds` больше НЕ авто-сеятся
    // (C4): фрагмент функции, у которого `UNW_FLAG_CHAININFO` даёт родителя,
    // тоже лежит в `bounds` — с ним `Owner`/`tail_jumps` работают правильно,
    // но семя из него сделало бы фрагмент отдельной функцией. Кто хочет
    // сеять из `bounds` — сеет сам (`queries::functions` фильтрует по
    // `parent.is_none()`, тестовые харнесы — берут всё).
    for &addr in seeds {
        if !code.is_executable(addr) || found.contains(&addr) {
            continue;
        }
        if checked.binary_search(&addr).is_ok() {
            if rejected.contains(&addr) {
                continue;
            }
            if !(looks_like_code(code, dis, addr) && cancel.sane(code, dis, addr)?) {
                rejected.insert(addr);
                continue;
            }
        }
        found.insert(addr);
        scanned.insert(addr);
        queue.push((addr, addr));
    }
    progress_found_set(found.len());

    loop {
        progress_stage(discovery_stage::CODE_DRAIN);
        drain(
            code,
            dis,
            ptr,
            bounds,
            &mut queue,
            &mut found,
            &mut scanned,
            &mut walked,
            &mut rejected,
            &cancel,
        )?;
        if data_seeded {
            break;
        }
        data_seeded = true;
        progress_stage(discovery_stage::DATA_SWEEP);
        let seeds = data_pointer_seeds(code, dis, ptr, bounds, &found, &rejected, &cancel)?;
        for seed in seeds {
            if found.insert(seed) {
                scanned.insert(seed);
                queue.push((seed, seed));
            }
        }
        progress_found_set(found.len());
        if queue.is_empty() {
            break;
        }
    }

    progress_stage(discovery_stage::DONE);
    progress_found_set(found.len());
    let mut out: Vec<u64> = found.into_iter().collect();
    out.sort_unstable();
    Ok(out)
}

/// Тело основного цикла [`discover_functions`], вынесенное отдельной
/// функцией, чтобы вызвать его дважды: до и после прохода по указателям
/// в данных ([`data_pointer_seeds`]).
#[allow(clippy::too_many_arguments)]
fn drain(
    code: &dyn CodeSource,
    dis: &Disassembler,
    ptr: usize,
    bounds: &Bounds,
    queue: &mut Vec<(u64, u64)>,
    found: &mut ImageHashSet<u64>,
    scanned: &mut ImageHashSet<u64>,
    walked: &mut ImageHashSet<u64>,
    rejected: &mut ImageHashSet<u64>,
    cancel: &Cancel<'_>,
) -> Result<(), DiscoveryCancelled> {
    while let Some((root, function)) = queue.pop() {
        cancel.check_now()?;
        // Одна итерация обхода = один «шаг работы» для heartbeat'а UI. Плюс
        // держим актуальный счётчик найденных — прогресс-полоса сама решит,
        // как часто снимать статус.
        progress_checked_add(1);
        progress_found_set(found.len());
        let limit = bounds.end_of(function);
        let cfg = cancel.cfg(code, dis, root, limit)?;

        // ANA-2: один проход по инструкциям CFG, без текста, вместо четырёх
        // (вызовы, хвостовые переходы, операнды, `push …; ret`) с форматтером.
        let scan = scan_cfg(code, dis, &cfg);
        let mut candidates: Vec<u64> = scan.calls;
        // Кандидаты из указателей — через `sane_function`.
        let mut pointed: Vec<u64> = Vec::new();
        let own = match limit {
            Some(end) => Some(function..end),
            None => bounds.next_start_after(function).map(|next| 0..next),
        };
        if let Some(own) = own {
            pointed.extend(
                scan.jumps.iter().copied().filter(|t| !own.contains(t) && !bounds.contains(*t)),
            );
        }
        let refs = scan.refs;
        let image_base = refs.values.iter().copied().find(|&v| is_image_base(code, v));
        let jumped_to = scan.push_ret;
        for value in refs.values {
            if jumped_to.contains(&value) {
                continue;
            }
            if code.is_executable(value) {
                if looks_like_code(code, dis, value) {
                    pointed.push(value);
                }
            } else {
                pointer_table(code, dis, ptr, value, walked, &mut pointed);
            }
        }
        let mut roots: Vec<u64> = Vec::new();
        let owner = Owner { function, limit, bounds };
        for mem in refs.memory {
            if code.is_executable(mem) {
                roots.extend(jump_table(code, dis, ptr, mem, &owner));
            } else {
                pointer_table(code, dis, ptr, mem, walked, &mut pointed);
            }
        }
        if let Some(base) = image_base {
            for disp in refs.indexed {
                if let Some(table) = base.checked_add(disp) {
                    roots.extend(rva_table(code, dis, base, table, &owner));
                }
            }
        }
        for target in roots {
            if scanned.insert(target) {
                queue.push((target, function));
            }
        }
        // Цель таблицы переходов — блок своей функции, не функция, откуда бы
        // ни пришёл указатель на неё: после `call` в функцию, которая не
        // возвращается, `recover_cfg` проваливается в таблицу за ней, и её
        // элементы читаются как непосредственные операнды (lua x86 /O2,
        // `luaV_execute`: `imul eax,[edx],426A74h` — это два слота таблицы).
        // Один кандидат — одна проверка: слот, повторённый в таблице, и
        // адрес, названный дважды, отсеиваются до `sane_function`, а
        // отвергнутый однажды не проверяется снова ни из этого корня, ни
        // из следующих.
        pointed.sort_unstable();
        pointed.dedup();
        for t in pointed {
            if found.contains(&t) || scanned.contains(&t) || rejected.contains(&t) {
                continue;
            }
            if cancel.sane(code, dis, t)? {
                candidates.push(t);
            } else {
                rejected.insert(t);
            }
        }

        for target in candidates {
            if code.is_executable(target) && found.insert(target) {
                scanned.insert(target);
                queue.push((target, target));
            }
        }
    }
    Ok(())
}

/// Семена по указателям в данных: каждый выровненный слот неисполняемых
/// диапазонов ([`CodeSource::data_ranges`]), чьё значение — исполняемый
/// адрес, похожий на начало функции ([`starts_like_a_function`]) и
/// прошедший [`sane_function`]. «Похоже на начало» — байт перед адресом
/// `int3`/`ret`/`nop`/хвост `ud2`, или начало диапазона, или запись
/// `.pdata`; сам адрес — через `sane_function`, чтобы середины функций,
/// на которые случайно указывают биты данных, не становились функциями.
/// Так IDA создаёт функции по data-xref — без этого шага статические
/// vtable-ы и Rust-`&[fn]` теряются в счёте.
/// Проверка отмены — на каждом слоте обоих проходов и внутри
/// `sane_function`.
fn data_pointer_seeds(
    code: &dyn CodeSource,
    dis: &Disassembler,
    ptr: usize,
    bounds: &Bounds,
    already_found: &ImageHashSet<u64>,
    already_rejected: &ImageHashSet<u64>,
    cancel: &Cancel<'_>,
) -> Result<Vec<u64>, DiscoveryCancelled> {
    // Проход 1: собираем счётчики упоминаний. Одна цель, упомянутая двумя
    // и более слотами данных, — vtable/dispatch-table pattern (RTTI, Rust
    // `&[fn]`, MSVC vtable): даже если её пролог нестандартный (thunk,
    // `xor eax,eax; ret`, `sub rsp,imm32` без REX-префикса и т.п.),
    // множественная ссылка снаружи — сильный сигнал, что это функция.
    let mut refs: ImageHashMap<u64, u32> = ImageHashMap::default();
    for (start, end) in code.data_ranges() {
        let mut slot = start;
        while let Some(next) = slot.checked_add(ptr as u64) {
            if next > end {
                break;
            }
            cancel.check_now()?;
            if let Some(value) = read_pointer(code, slot, ptr)
                && value != 0
                && code.is_executable(value)
            {
                *refs.entry(value).or_insert(0) += 1;
            }
            slot = next;
        }
    }
    // Проход 2: пропускаем кандидатов через фильтры. Одиночный указатель
    // — полный набор (пролог обязателен, чтобы не подхватить середины
    // функций). Ссылка ≥2 раз — послабление: пролог можно не проверять,
    // остаются `sane_function` (валидный CFG без пересечений блоков) и
    // `looks_like_code` (первые байты не текст и не таблица указателей).
    let mut out: Vec<u64> = Vec::new();
    let mut seen: ImageHashSet<u64> = ImageHashSet::default();
    for (start, end) in code.data_ranges() {
        let mut slot = start;
        while let Some(next) = slot.checked_add(ptr as u64) {
            if next > end {
                break;
            }
            cancel.check_now()?;
            if let Some(value) = read_pointer(code, slot, ptr)
                && value != 0
                && code.is_executable(value)
                && seen.insert(value)
                && !already_found.contains(&value)
                && !already_rejected.contains(&value)
                && starts_like_a_function(code, value, bounds)
                && (starts_with_prologue(code, value, dis.bits())
                    || refs.get(&value).copied().unwrap_or(0) >= 2)
                && looks_like_code(code, dis, value)
                && cancel.sane(code, dis, value)?
            {
                out.push(value);
            }
            slot = next;
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// «Адрес выглядит как начало функции»: он числится в `bounds` (границы
/// `.pdata`), либо предыдущего байта нет (начало диапазона), либо этот
/// байт — типичный «хвост» кода перед функцией: `int3` (0xCC), `ret`
/// (0xC3), `nop` (0x90) или второй байт `ud2` (0x0B). Пропуск отсеивает
/// середины функций, на которые случайно указывают биты данных.
fn starts_like_a_function(code: &dyn CodeSource, addr: u64, bounds: &Bounds) -> bool {
    if bounds.end_of(addr).is_some() {
        return true;
    }
    let Some(prev) = addr.checked_sub(1) else {
        return true;
    };
    match code.bytes_at(prev, 1) {
        None => true,
        Some(b) => matches!(b[0], 0xCC | 0xC3 | 0x90 | 0x0B),
    }
}

/// Первые байты кандидата похожи на пролог функции. Дополнительный фильтр
/// прохода C2 по указателям в данных: `starts_like_a_function` пропустит
/// середину функции, у которой перед ней в коде оказался `ret`/`int3`;
/// прологовый набор (`push`, `sub rsp,imm`, thunk `jmp`, hot-patch
/// `mov edi,edi`) отсеивает такие середины без специального `.pdata`.
fn starts_with_prologue(code: &dyn CodeSource, addr: u64, bits: u32) -> bool {
    // Хватает 4 байт для любого признака ниже; ближе к концу секции
    // берём столько, сколько удаётся, но минимум 2 (пролог короче не бывает).
    let Some(bytes) = (2..=4).rev().find_map(|n| code.bytes_at(addr, n)) else {
        return false;
    };
    let b0 = bytes[0];
    // `jmp rel32`, `jmp rel8`, `jmp [imm]` — thunks (impruntime, IAT).
    if b0 == 0xE9 || b0 == 0xEB {
        return true;
    }
    if b0 == 0xFF && bytes.len() >= 2 && matches!(bytes[1], 0x25 | 0x15) {
        return true;
    }
    // `nop` (F3 90 endbr / 90 padding), `int3` — редко пролог, но
    // MS hot-patchable функции иногда начинаются с `90` (endbr64 = `F3 0F 1E FA`).
    if b0 == 0xF3 && bytes.len() >= 4 && bytes[..4] == [0xF3, 0x0F, 0x1E, 0xFA] {
        return true; // endbr64
    }
    match bits {
        64 => {
            // REX.W префикс + `sub rsp, imm` / `push rbp` / `mov [rsp+…], reg` /
            // REX-префикс + `push r8..r15` (`41 5x`).
            if b0 == 0x55 {
                return true; // push rbp
            }
            if (0x40..=0x4F).contains(&b0) && bytes.len() >= 2 {
                // REX-префикс, следующая инструкция — push/sub rsp/mov.
                let b1 = bytes[1];
                return matches!(b1, 0x50..=0x57) // push reg
                    || (b1 == 0x83 && bytes.len() >= 3 && bytes[2] == 0xEC) // sub rsp, imm8
                    || (b1 == 0x81 && bytes.len() >= 3 && bytes[2] == 0xEC) // sub rsp, imm32
                    || (b1 == 0x89 || b1 == 0x8B); // mov [rsp+…], reg / mov reg, [rsp+…]
            }
            // `mov edi, edi` hot-patch (`8B FF`) — WinAPI на x64 тоже.
            b0 == 0x8B && bytes.len() >= 2 && bytes[1] == 0xFF
        }
        _ => {
            // x86: push reg (50..57), sub esp,imm (83 EC / 81 EC), mov edi,edi (8B FF),
            // xor ebp,ebp (33 ED / 31 ED) — стартовые wrappers.
            matches!(b0, 0x50..=0x57)
                || (b0 == 0x83 && bytes.len() >= 2 && bytes[1] == 0xEC)
                || (b0 == 0x81 && bytes.len() >= 2 && bytes[1] == 0xEC)
                || (b0 == 0x8B && bytes.len() >= 2 && bytes[1] == 0xFF)
                || (b0 == 0x33 && bytes.len() >= 2 && bytes[1] == 0xED)
                || (b0 == 0x31 && bytes.len() >= 2 && bytes[1] == 0xED)
        }
    }
}

/// Границы `.pdata` для анализа: запись, чей конец заходит за начало
/// следующей (по адресу) записи, кончается там, где та начинается. Порядок
/// и число записей — как на входе.
///
/// Корректная `.pdata` отсортирована и не перекрывается (PE spec) — на
/// ней это тождество. Враждебная (fuzz `slow-unit`, `image_open`: 1064
/// записи, каждая до конца `.text`) иначе делает предел CFG каждой функции
/// концом секции: обнаружение и каждый `cfg` проходят один и тот же код
/// сотни раз — квадрат от размера (45,4 с в release на 196-КБ `.text` из
/// NOP, 164 мс после усечения). Начало каждой записи остаётся
/// началом функции; усекается только предел её обхода.
pub fn clamp_overlapping_bounds(bounds: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut starts: Vec<u64> = bounds.iter().map(|&(s, _)| s).collect();
    starts.sort_unstable();
    starts.dedup();
    bounds
        .iter()
        .map(|&(s, e)| {
            let i = starts.partition_point(|&x| x <= s);
            match starts.get(i) {
                Some(&next) if next < e => (s, next),
                _ => (s, e),
            }
        })
        .collect()
}

/// Диапазоны `.pdata` с индексами для трёх вопросов обнаружения (ANA-1):
/// конец записи, начинающейся ровно здесь; начало ближайшей записи после
/// адреса; лежит ли адрес внутри какой-нибудь записи. Ответы — те же, что у
/// линейного прохода по срезу, при любом порядке и любых пересечениях
/// записей.
pub(crate) struct Bounds {
    /// Начало → конец первой (по исходному порядку) записи с этим началом.
    end_by_start: ImageHashMap<u64, u64>,
    /// Записи по возрастанию начала.
    sorted: Vec<(u64, u64)>,
    /// `max_end[i]` — наибольший конец среди `sorted[..=i]`.
    max_end: Vec<u64>,
}

impl Bounds {
    pub(crate) fn new(bounds: &[(u64, u64)]) -> Self {
        let mut end_by_start: ImageHashMap<u64, u64> = ImageHashMap::default();
        for &(s, e) in bounds {
            end_by_start.entry(s).or_insert(e);
        }
        let mut sorted = bounds.to_vec();
        sorted.sort_unstable();
        let mut max_end = Vec::with_capacity(sorted.len());
        let mut m = 0u64;
        for &(_, e) in &sorted {
            m = m.max(e);
            max_end.push(m);
        }
        Self { end_by_start, sorted, max_end }
    }

    /// Пустой индекс — функция без `.pdata`.
    pub(crate) fn empty() -> Self {
        Self { end_by_start: ImageHashMap::default(), sorted: Vec::new(), max_end: Vec::new() }
    }

    /// Конец записи, начинающейся ровно в `start`.
    pub(crate) fn end_of(&self, start: u64) -> Option<u64> {
        self.end_by_start.get(&start).copied()
    }

    /// Начало ближайшей записи строго после `addr`.
    fn next_start_after(&self, addr: u64) -> Option<u64> {
        let i = self.sorted.partition_point(|&(s, _)| s <= addr);
        self.sorted.get(i).map(|&(s, _)| s)
    }

    /// Лежит ли `addr` в `[s, e)` какой-нибудь записи.
    pub(crate) fn contains(&self, addr: u64) -> bool {
        let i = self.sorted.partition_point(|&(s, _)| s <= addr);
        i.checked_sub(1).is_some_and(|i| self.max_end[i] > addr)
    }
}

/// Чья таблица переходов читается: функция, её конец по `.pdata` и все
/// диапазоны `.pdata` образа — блок `case` может лежать во фрагменте функции
/// с собственной записью.
#[derive(Clone, Copy)]
pub(crate) struct Owner<'a> {
    pub function: u64,
    pub limit: Option<u64>,
    pub bounds: &'a Bounds,
}

impl Owner<'_> {
    /// Адрес — блок этой функции: не раньше её начала и до её конца (если
    /// известен), либо внутри любого диапазона `.pdata`; исполняемый и
    /// похожий на код.
    pub(crate) fn owns_block(&self, code: &dyn CodeSource, dis: &Disassembler, addr: u64) -> bool {
        let in_range = (addr >= self.function && self.limit.is_none_or(|end| addr < end))
            || self.bounds.contains(addr);
        in_range && code.is_executable(addr) && looks_like_code(code, dis, addr)
    }
}

/// Адреса, названные операндами инструкций CFG: значения и обращения к
/// памяти, в порядке обхода, с повторами.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct OperandReferences {
    pub values: Vec<u64>,
    pub memory: Vec<u64>,
    /// Смещения `[base+index*4+disp]` — см. `Decoded::indexed_disp`.
    pub indexed: Vec<u64>,
}

/// База образа — заголовок PE (`MZ`), не исполняемая секция. Проба в `.text`
/// (`lea` на соседнюю функцию) читала бы чужую страницу кода, и salsa
/// пересчитывала бы `cfg` без таблицы на этой странице.
pub(crate) fn is_image_base(code: &dyn CodeSource, addr: u64) -> bool {
    !code.is_executable(addr) && code.bytes_at(addr, 2).as_deref() == Some(b"MZ")
}

/// Живой прогресс `discover_functions` для внешнего наблюдателя (UI): счётчики
/// обновляются из горячего цикла (2 атомарных ops на итерацию), стадия —
/// на переключениях фаз обхода. Snapshot читается heartbeat-потоком раз в
/// 500 мс и превращается в человекочитаемый `detail` полосы прогресса.
///
/// Salsa-чистоту не ломает: `discover_functions` возвращает то же значение
/// для тех же входов независимо от установленного прогресса — счётчики
/// только записываются, не читаются алгоритмом.
pub struct DiscoveryProgress {
    /// Сколько функций подтверждено (добавлено в `found`).
    pub found: std::sync::atomic::AtomicUsize,
    /// Сколько адресов проверено (кандидаты + слоты таблиц) — грубая
    /// метрика «работа идёт», монотонная.
    pub checked: std::sync::atomic::AtomicUsize,
    /// Стадия обхода: 0 — семена, 1 — основной цикл по коду, 2 — sweep
    /// по указателям в данных, 3 — готово. Держим `u8`-атомик, а не
    /// строку, чтобы не тянуть блокировку в горячий путь; строку
    /// склеивает потребитель.
    pub stage: std::sync::atomic::AtomicU8,
}

/// Стадии [`DiscoveryProgress::stage`].
pub mod discovery_stage {
    pub const SEEDS: u8 = 0;
    pub const CODE_DRAIN: u8 = 1;
    pub const DATA_SWEEP: u8 = 2;
    pub const DONE: u8 = 3;
}

impl DiscoveryProgress {
    #[must_use]
    pub fn new() -> Self {
        Self {
            found: std::sync::atomic::AtomicUsize::new(0),
            checked: std::sync::atomic::AtomicUsize::new(0),
            stage: std::sync::atomic::AtomicU8::new(discovery_stage::SEEDS),
        }
    }
}

impl Default for DiscoveryProgress {
    fn default() -> Self {
        Self::new()
    }
}

std::thread_local! {
    /// Прогресс текущего вызова [`discover_functions`] на этом потоке.
    /// Устанавливается [`install_progress`] перед вызовом и снимается
    /// [`clear_progress`] после. Гарантия «per thread» подходит и для
    /// пула воркеров: у каждого потока — свой Arc.
    static DISCOVERY_PROGRESS: std::cell::RefCell<Option<std::sync::Arc<DiscoveryProgress>>>
        = const { std::cell::RefCell::new(None) };
}

/// Поставить прогресс на этот поток; следующий [`discover_functions`]
/// начнёт заполнять его счётчики.
pub fn install_progress(p: std::sync::Arc<DiscoveryProgress>) {
    DISCOVERY_PROGRESS.with(|slot| *slot.borrow_mut() = Some(p));
}

/// Снять прогресс — счётчики больше не обновляются.
pub fn clear_progress() {
    DISCOVERY_PROGRESS.with(|slot| *slot.borrow_mut() = None);
}

std::thread_local! {
    /// Флаг отмены [`discover_functions_cancellable`] на этом потоке — пара
    /// к `DISCOVERY_PROGRESS` (UI-C-14).
    static DISCOVERY_CANCEL: std::cell::RefCell<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>>
        = const { std::cell::RefCell::new(None) };
}

/// Поставить флаг отмены на этот поток: поднятый (`true`) флаг прерывает
/// следующий и текущий [`discover_functions_cancellable`] этого потока.
pub fn install_cancel(flag: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    DISCOVERY_CANCEL.with(|slot| *slot.borrow_mut() = Some(flag));
}

/// Флаг отмены, поставленный на этот поток [`install_cancel`], если есть.
/// Им же останавливаются долгие двери rdex в запросах `vect-db` (R8):
/// флаг — отмена задания (вкладки) целиком, не только обхода.
#[must_use]
pub fn installed_cancel() -> Option<std::sync::Arc<std::sync::atomic::AtomicBool>> {
    DISCOVERY_CANCEL.with(|slot| slot.borrow().clone())
}

/// Снять флаг отмены — обход на этом потоке больше не прерывается.
pub fn clear_cancel() {
    DISCOVERY_CANCEL.with(|slot| *slot.borrow_mut() = None);
}

fn progress_stage(stage: u8) {
    DISCOVERY_PROGRESS.with(|slot| {
        if let Some(p) = slot.borrow().as_ref() {
            p.stage.store(stage, std::sync::atomic::Ordering::Relaxed);
        }
    });
}

fn progress_checked_add(n: usize) {
    DISCOVERY_PROGRESS.with(|slot| {
        if let Some(p) = slot.borrow().as_ref() {
            p.checked.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        }
    });
}

fn progress_found_set(n: usize) {
    DISCOVERY_PROGRESS.with(|slot| {
        if let Some(p) = slot.borrow().as_ref() {
            p.found.store(n, std::sync::atomic::Ordering::Relaxed);
        }
    });
}

/// Верхняя граница таблицы в слотах: `luaL_Reg` самой большой библиотеки —
/// десятки, таблицы виртуальных функций — сотни; тысячи слотов подряд —
/// уже не таблица, а секция.
const MAX_TABLE_SLOTS: usize = 4096;

/// Сколько подряд «не указателей» (ноль или маленькое целое вне образа)
/// обход таблицы терпит, прежде чем счесть её законченной. Rust-vtable
/// несёт два таких слота (`size`, `align`), MSVC-структуры и `luaL_Reg`-и
/// — по нескольку; девятый пропущенный слот подряд — уже не встроенное
/// целое, а хвост секции.
const MAX_NON_POINTER_RUN: usize = 8;

/// «Часовой»-битовый узор (`-1`, `-2`, `0xFFFF_FFFE`, значения с
/// установленным старшим битом при данной разрядности указателя): такие
/// значения — жёсткая метка конца, а не встроенное целое. Пример —
/// `_except_handler4`-scopetable, начинающийся с `-2`. Без этого чека
/// обход прошёл бы через часового и «нашёл» середины функций, на
/// которые указывают следующие слоты. Зовётся только для значения, которое
/// в образе не отображено (указатель в образ проверяется раньше).
///
/// ANA-10: «старший бит — конец» верно, только пока сам образ живёт в
/// нижней половине (userspace). У драйвера x64 (`0xFFFFF800…`) и у x86-образа
/// над `0x8000_0000` (ядро, `/LARGEADDRESSAWARE` с `/3GB`) старший бит есть у
/// всех адресов — и у указателя в соседний модуль, которого в образе нет: по
/// старому правилу таблица такого образа обрывалась на первом же внешнем
/// указателе. Там концом служит только маленькое отрицательное число (`-1`,
/// `-2`, … до `-0x10000`), а прочее неотображённое — как любой
/// не-указатель (счётчик [`MAX_NON_POINTER_RUN`]). Где живёт образ, говорит
/// адрес самой таблицы (`anchor`): он в образе.
///
/// x86 — то же правило при любом `anchor`: процесс `/LARGEADDRESSAWARE`
/// (на 64-битной Windows — до `0xFFFE_FFFF`) держит модули и кучу выше
/// `0x8000_0000`, пока сам exe сидит на `0x40_0000`, — указатель таблицы в
/// такую DLL или на такой объект в образе не отображён, но и концом не
/// является. Маленькие отрицательные (`0xFFFF_0000..`) выше любого
/// пользовательского адреса, они остаются концом.
fn is_sentinel_word(value: u64, ptr: usize, anchor: u64) -> bool {
    let bits = ptr * 8;
    let high = |v: u64| v >> (bits - 1) == 1;
    if bits == 32 || high(anchor) {
        let all_ones = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
        value >= all_ones - 0xFFFF && value <= all_ones
    } else {
        // Знаковый бит установлен — код userspace таких адресов не образует
        // ни на x86 (>= 0x8000_0000 — ядро), ни на x64 (>= 0x8000_…_0000 —
        // канонично только в верхней половине, где userspace не живёт).
        high(value)
    }
}

/// Пройти таблицу указателей от `anchor`: слот за слотом шириной `ptr`,
/// исполняемые указатели, похожие на код, — в `out`; маленькие целые
/// слоты (0 или значение вне образа без старшего бита) не обрывают
/// обход, пока их подряд не более [`MAX_NON_POINTER_RUN`] — иначе
/// Rust-vtable отдал бы лишь `drop`, до `size`/`align`. Указатели
/// внутрь данных (RTTI-строка, вложенный vtable) продолжают таблицу и
/// не тратят счётчик. Слот со «часовым» узором ([`is_sentinel_word`])
/// или слот, уже пройденный из другого якоря (`walked`), — жёсткий
/// конец: дальше по этой оси нечего искать.
pub(crate) fn pointer_table(
    code: &dyn CodeSource,
    dis: &Disassembler,
    ptr: usize,
    anchor: u64,
    walked: &mut ImageHashSet<u64>,
    out: &mut Vec<u64>,
) {
    let mut slot = anchor;
    let mut non_pointers = 0usize;
    for _ in 0..MAX_TABLE_SLOTS {
        if !walked.insert(slot) {
            break;
        }
        let Some(value) = read_pointer(code, slot, ptr) else { break };
        if value != 0 && code.is_executable(value) {
            non_pointers = 0;
            if looks_like_code(code, dis, value) {
                out.push(value);
            }
        } else if value != 0 && code.bytes_at(value, 1).is_some() {
            non_pointers = 0;
        } else if is_sentinel_word(value, ptr, anchor) {
            break;
        } else {
            non_pointers += 1;
            if non_pointers > MAX_NON_POINTER_RUN {
                break;
            }
        }
        let Some(next) = slot.checked_add(ptr as u64) else { break };
        slot = next;
    }
}

/// Элементы таблицы переходов `switch` по адресу `table` в коде функции
/// `owner`: слоты ширины `ptr`, пока каждый — блок этой функции
/// ([`Owner::owns_block`]). Первый слот, что не таков, — конец таблицы: за
/// ней идёт байтовая таблица индексов или следующая функция, и ни то ни
/// другое такого числа не образует.
pub(crate) fn jump_table(
    code: &dyn CodeSource,
    dis: &Disassembler,
    ptr: usize,
    table: u64,
    owner: &Owner<'_>,
) -> Vec<u64> {
    table_entries(code, ptr, table, |v| v).take_while(|&v| owner.owns_block(code, dis, v)).collect()
}

/// То же для таблицы RVA на x64: элемент — 32 бита, адрес — `base + RVA`.
pub(crate) fn rva_table(
    code: &dyn CodeSource,
    dis: &Disassembler,
    base: u64,
    table: u64,
    owner: &Owner<'_>,
) -> Vec<u64> {
    table_entries(code, 4, table, move |v| base.saturating_add(v))
        .take_while(|&v| owner.owns_block(code, dis, v))
        .collect()
}

/// Элементы таблицы по `width` байт от `table`, до конца образа или
/// [`MAX_TABLE_SLOTS`], каждый через `to_addr`.
pub(crate) fn table_entries<'a>(
    code: &'a dyn CodeSource,
    width: usize,
    table: u64,
    to_addr: impl Fn(u64) -> u64 + 'a,
) -> impl Iterator<Item = u64> + 'a {
    (0..MAX_TABLE_SLOTS as u64)
        .map_while(move |i| read_pointer(code, table.checked_add(i * width as u64)?, width))
        .map(to_addr)
}

/// Слот ширины `ptr` (4 или 8) как число.
fn read_pointer(code: &dyn CodeSource, slot: u64, ptr: usize) -> Option<u64> {
    match *code.bytes_at(slot, ptr)? {
        [a, b, c, d] => Some(u64::from(u32::from_le_bytes([a, b, c, d]))),
        [a, b, c, d, e, f, g, h] => Some(u64::from_le_bytes([a, b, c, d, e, f, g, h])),
        _ => None,
    }
}

/// CFG от `addr` строится как у функции: ни одного перехода внутрь
/// инструкции (два блока с общими адресами — это переход в середину
/// инструкции другого), и каждая инструкция каждого блока —
/// расшифровываемая, не странная (`Decoded::odd`) и с абсолютным адресом
/// внутри образа. Так отсеиваются данные в исполняемой секции, первые
/// байты которых `Disassembler::plausible_code` пропустил: GUID, у которого
/// `push`/`pop` в начале, а `aaa` и `retf` — дальше.
///
/// `stop` опрашивается внутри спуска по CFG (отмена обнаружения); `None` —
/// прервано, ответа нет.
fn sane_function(
    code: &dyn CodeSource,
    dis: &Disassembler,
    addr: u64,
    stop: &dyn Fn() -> bool,
) -> Option<bool> {
    #[cfg(test)]
    SANE_FUNCTION_CALLS.with(|c| c.set(c.get() + 1));
    let cfg = recover_cfg_until(code, dis, addr, None, &AllReturn, stop)?;
    let mut ranges: Vec<(u64, u64)> = cfg.blocks().map(|(_, b)| (b.start, b.end)).collect();
    if ranges.is_empty() {
        return Some(false);
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[0].1 > w[1].0) {
        return Some(false);
    }
    let mut valid = true;
    for_each_insn(code, dis, &cfg, |d| {
        valid &= d.flow != Flow::Invalid
            && !d.odd
            && d.mem_ref.is_none_or(|m| code.bytes_at(m, 1).is_some());
    });
    Some(valid)
}

#[cfg(test)]
thread_local! {
    /// Сколько раз `sane_function` звали в этом потоке — счётчик для теста
    /// памяти отвергнутых кандидатов.
    static SANE_FUNCTION_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Байты по адресу похожи на код: не текст, не слот таблицы указателей
/// ([`looks_like_data`]) и `Disassembler::plausible_code` на окне до
/// четырёх самых длинных инструкций (меньше у конца доступной памяти).
fn looks_like_code(code: &dyn CodeSource, dis: &Disassembler, addr: u64) -> bool {
    !looks_like_data(code, dis, addr)
        && (1..=4 * dis.max_insn_len()).rev().find_map(|n| code.bytes_at(addr, n)).is_some_and(
            |bytes| dis.plausible_code(&bytes, addr, |a| code.bytes_at(a, 1).is_some()),
        )
}

/// Данные, которые декодируются в правдоподобные инструкции: текст (буквы
/// — это `inc`, `push`, `dec`: `"CRYPT"` = `inc ebx; push edx; pop ecx;
/// push eax; push esp`) и таблицы указателей (первый слот — адрес внутрь
/// образа; у кода первые четыре-восемь байт адресом образа не бывают).
/// В системных DLL с `.rdata`, слитым в `.text`, и то и другое лежит в
/// исполняемой секции и достаётся из кода через `push offset`.
fn looks_like_data(code: &dyn CodeSource, dis: &Disassembler, addr: u64) -> bool {
    let ptr = (dis.bits() / 8) as usize;
    if let Some(slot) = read_pointer(code, addr, ptr)
        && slot != 0
        && code.bytes_at(slot, 1).is_some()
    {
        return true;
    }
    let Some(bytes) = code.bytes_at(addr, 8) else { return false };
    let printable = |b: u8| (0x20..0x7f).contains(&b) || matches!(b, 9 | 10 | 13);
    let ascii = bytes.iter().all(|&b| printable(b));
    let wide = bytes.chunks(2).all(|c| printable(c[0]) && c[1] == 0);
    ascii || wide
}

/// Каждая инструкция каждого блока CFG, в порядке обхода.
fn for_each_insn(
    code: &dyn CodeSource,
    dis: &Disassembler,
    cfg: &Cfg,
    mut visit: impl FnMut(&Insn),
) {
    for (_, block) in cfg.blocks() {
        for_each_block_insn(code, dis, block, &mut visit);
    }
}

/// Каждая инструкция одного блока, по порядку. Без текста
/// (`Disassembler::decode_insn`, ANA-2): здесь его никто не читает.
pub(crate) fn for_each_block_insn(
    code: &dyn CodeSource,
    dis: &Disassembler,
    block: &vect_ir::BasicBlock,
    mut visit: impl FnMut(&Insn),
) {
    let mut addr = block.start;
    while addr < block.end {
        // Окно сужается и границей блока, и концом доступной памяти. Верхняя
        // граница — та же, что у `recover_cfg`: без неё этот проход мог бы
        // прочитать инструкцию, начавшуюся внутри блока, но уходящую хвостом
        // за `block.end` в следующий, и разойтись с тем, как блок был нарезан.
        let want =
            dis.max_insn_len().min(usize::try_from(block.end - addr).unwrap_or(dis.max_insn_len()));
        let Some(bytes) = (1..=want).rev().find_map(|n| code.bytes_at(addr, n)) else {
            break;
        };
        let d = dis.decode_insn(&bytes, addr);
        visit(&d);
        // Нет ветки на `d.len == 0`: `decode_insn` гарантирует ненулевую длину
        // на каждом пути (нерасшифруемые байты — это `Invalid` длины 1), так
        // что `next_addr()` всегда двигает курсор вперёд. Ветка была бы
        // мёртвой; не возвращать её.
        addr = d.next_addr();
    }
}

/// Всё, что [`drain`] берёт из инструкций CFG корня, — за один проход:
/// цели прямых `call` ([`direct_call_targets`]), цели безусловных прямых
/// `jmp` (кандидаты в хвостовые вызовы, хвостовые переходы в [`drain`] без фильтра),
/// операнды (`OperandReferences`) и цели `push …; ret`
/// (`push_ret_target`). Порядок и повторы в каждом списке — те же, что у
/// отдельных проходов.
struct CfgScan {
    calls: Vec<u64>,
    jumps: Vec<u64>,
    refs: OperandReferences,
    push_ret: Vec<u64>,
}

fn scan_cfg(code: &dyn CodeSource, dis: &Disassembler, cfg: &Cfg) -> CfgScan {
    let mut out = CfgScan {
        calls: Vec::new(),
        jumps: Vec::new(),
        refs: OperandReferences::default(),
        push_ret: Vec::new(),
    };
    for (_, block) in cfg.blocks() {
        let mut recent: [Option<Insn>; 2] = [None, None];
        for_each_block_insn(code, dis, block, |d| {
            if d.flow == Flow::Call
                && let Some(target) = d.target
                && target != d.next_addr()
            {
                out.calls.push(target);
            }
            if d.flow == Flow::Jump
                && let Some(target) = d.target
            {
                out.jumps.push(target);
            }
            out.refs.values.extend(d.value_ref);
            out.refs.memory.extend(d.mem_ref);
            out.refs.indexed.extend(d.indexed_disp);
            if let Some(value) = push_ret_target(d, &recent) {
                out.push_ret.push(value);
            }
            recent = [recent[1], Some(*d)];
        });
    }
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
/// `call rax`) цели не имеют, и здесь их нет. `call` в собственную
/// следующую инструкцию (`E8 00000000`) — тоже нет: это не вызов, а способ
/// положить свой адрес на стек (`call $+5; pop rax`), и «вызванное» —
/// продолжение той же функции.
pub fn direct_call_targets(code: &dyn CodeSource, dis: &Disassembler, cfg: &Cfg) -> Vec<u64> {
    let mut out = Vec::new();
    for_each_insn(code, dis, cfg, |d| {
        if d.flow == Flow::Call
            && let Some(target) = d.target
            && target != d.next_addr()
        {
            out.push(target);
        }
    });
    out
}

/// Цель `push …; ret` на инструкции `d` с двумя предыдущими в блоке.
fn push_ret_target(d: &Insn, recent: &[Option<Insn>; 2]) -> Option<u64> {
    if d.flow != Flow::Return {
        return None;
    }
    let [Some(before), Some(last)] = recent else { return None };
    if !last.is_push {
        return None;
    }
    if let Some(value) = last.value_ref {
        return Some(value);
    }
    let dest = last.op0?;
    before.value_ref.filter(|_| before.op0 == Some(dest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_well_formed_pdata_is_not_clamped() {
        let table = [(0x1000, 0x1020), (0x1020, 0x1080), (0x1100, 0x1200)];
        assert_eq!(clamp_overlapping_bounds(&table), table.to_vec());
        assert!(clamp_overlapping_bounds(&[]).is_empty());
    }

    /// fuzz `slow-unit`: каждая запись тянется до конца `.text` — предел
    /// обхода каждой становится началом следующей; порядок входа (у дампа
    /// модули не по адресу) и записи с одним началом сохраняются.
    #[test]
    fn an_entry_overlapping_the_next_ends_where_the_next_begins() {
        let table = [(0x1000, 0x9000), (0x1001, 0x9000), (0x1001, 0x1002), (0x8000, 0x9000)];
        assert_eq!(
            clamp_overlapping_bounds(&table),
            vec![(0x1000, 0x1001), (0x1001, 0x8000), (0x1001, 0x1002), (0x8000, 0x9000)]
        );
        let unsorted = [(0x5000, 0x6000), (0x1000, 0x5800)];
        assert_eq!(clamp_overlapping_bounds(&unsorted), vec![(0x5000, 0x6000), (0x1000, 0x5000)]);
        // Сумма пределов не больше самого диапазона: обход линеен.
        let hostile: Vec<(u64, u64)> = (0..1000).map(|i| (0x1000 + i, 0x40000)).collect();
        let clamped = clamp_overlapping_bounds(&hostile);
        let total: u64 = clamped.iter().map(|&(s, e)| e - s).sum();
        assert_eq!(total, 0x40000 - 0x1000);
    }

    /// Код исполняем, данные — нет; читаются оба.
    struct Memory {
        code: (u64, Vec<u8>),
        data: (u64, Vec<u8>),
    }

    impl Memory {
        fn slice(region: &(u64, Vec<u8>), addr: u64, len: usize) -> Option<&[u8]> {
            let off = usize::try_from(addr.checked_sub(region.0)?).ok()?;
            let end = off.checked_add(len)?;
            (end <= region.1.len()).then(|| &region.1[off..end])
        }
    }

    impl CodeSource for Memory {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
            Self::slice(&self.code, addr, len)
                .or_else(|| Self::slice(&self.data, addr, len))
                .map(std::borrow::Cow::Borrowed)
        }

        fn is_executable(&self, addr: u64) -> bool {
            (self.code.0..self.code.0 + self.code.1.len() as u64).contains(&addr)
        }

        fn data_ranges(&self) -> Vec<(u64, u64)> {
            vec![(self.data.0, self.data.0 + self.data.1.len() as u64)]
        }
    }

    const CODE: u64 = 0x40_1000;
    const DATA: u64 = 0x40_3000;

    fn le32(v: u64) -> [u8; 4] {
        (v as u32).to_le_bytes()
    }

    fn sane_function_calls() -> usize {
        SANE_FUNCTION_CALLS.with(|c| c.get())
    }

    #[test]
    fn a_function_repeated_in_every_slot_of_a_table_is_checked_once() {
        // `mov eax, offset vtable; ret` — таблица из восьми слотов, и в
        // каждом одна и та же функция f. Без снятия дублей `sane_function`
        // строила бы CFG f восемь раз.
        // mov eax, imm32 (B8 xx xx xx xx); ret; f: mov eax,7; ret.
        let mut code = vec![0xB8];
        code.extend_from_slice(&le32(DATA));
        code.push(0xC3);
        let f = CODE + 6;
        code.extend_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]);
        let mut data = Vec::new();
        for _ in 0..8 {
            data.extend_from_slice(&le32(f));
        }
        data.extend_from_slice(&[0x0A, 0, 0, 0]); // не указатель — конец
        let mem = Memory { code: (CODE, code), data: (DATA, data) };
        let dis = Disassembler::new(32).expect("valid bitness");

        let before = sane_function_calls();
        let found = discover_functions(&mem, &dis, &[CODE], &[]);
        assert_eq!(found, vec![CODE, f], "{found:x?}");
        assert_eq!(sane_function_calls() - before, 1, "one candidate, one CFG");
    }

    #[test]
    fn a_rejected_candidate_is_not_walked_again_from_another_root() {
        // Две функции-затравки берут адрес одних и тех же данных в `.text`:
        // четыре правдоподобные инструкции (их видит `plausible_code`), а
        // за ними `aaa` — `sane_function` отвергает. Второй корень обязан
        // помнить отказ первого.
        // a: mov eax, offset junk; ret   b: mov ecx, offset junk; ret
        // junk: push ebp; mov ebp,esp; push esi; push edi; aaa; ret
        let junk = CODE + 12;
        let mut code = vec![0xB8];
        code.extend_from_slice(&le32(junk));
        code.push(0xC3);
        let b = CODE + 6;
        code.push(0xB9);
        code.extend_from_slice(&le32(junk));
        code.push(0xC3);
        assert_eq!(CODE + code.len() as u64, junk);
        code.extend_from_slice(&[0x55, 0x8B, 0xEC, 0x56, 0x57, 0x37, 0xC3]);
        let mem = Memory { code: (CODE, code), data: (DATA, vec![]) };
        let dis = Disassembler::new(32).expect("valid bitness");

        let before = sane_function_calls();
        let found = discover_functions(&mem, &dis, &[CODE, b], &[]);
        assert_eq!(found, vec![CODE, b], "junk promoted: {found:x?}");
        assert_eq!(sane_function_calls() - before, 1, "rejected once, remembered after");
    }

    #[test]
    fn a_rust_vtable_yields_the_methods_behind_size_and_align() {
        // Слоты `size` и `align` (целые, не адреса) не обрывают обход
        // таблицы: IDA берёт все методы, у нас `pointer_table` обрывался
        // после первого целого. Расклад Rust vtable:
        // `[drop, size=0x78, align=8, m1, m2, 0]`. Код-затравка:
        // `mov eax, offset table; ret`, а drop/m1/m2 — три одинаковые
        // `mov eax, 7; ret`.
        let mut code = vec![0xB8];
        code.extend_from_slice(&le32(DATA));
        code.push(0xC3);
        let f = |k: u32| CODE + 6 + u64::from(k) * 6; // каждая — 6 байт
        for _ in 0..3 {
            code.extend_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]);
        }
        let mut data = Vec::new();
        for v in [f(0), 0x78, 8, f(1), f(2), 0] {
            data.extend_from_slice(&le32(v));
        }
        let mem = Memory { code: (CODE, code), data: (DATA, data) };
        let dis = Disassembler::new(32).expect("valid bitness");

        let found = discover_functions(&mem, &dis, &[CODE], &[]);
        assert!(
            found.contains(&f(1)) && found.contains(&f(2)),
            "методы за size/align не найдены: {found:x?}"
        );
    }

    /// ANA-10: драйвер x64 живёт в верхней половине (`0xFFFFF800…`), и у
    /// указателя в соседний модуль (которого в образе нет) тоже старший бит.
    /// Раньше такой слот считался «часовым» и обрывал таблицу — методы за ним
    /// не находились. `-2` (scopetable) по-прежнему конец.
    #[test]
    fn a_kernel_table_goes_past_a_pointer_into_another_module_but_stops_at_minus_two() {
        const KCODE: u64 = 0xFFFF_F800_0000_1000;
        const KDATA: u64 = 0xFFFF_F800_0000_3000;
        const OTHER_MODULE: u64 = 0xFFFF_F802_1234_5678;
        // entry: mov rax, imm64 (KDATA); ret; затем f, g, h: mov eax,7; ret.
        let mut code = vec![0x48, 0xB8];
        code.extend_from_slice(&KDATA.to_le_bytes());
        code.push(0xC3);
        let f = |k: u64| KCODE + 11 + k * 6;
        for _ in 0..3 {
            code.extend_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]);
        }
        let mut data = Vec::new();
        for v in [f(0), OTHER_MODULE, f(1), u64::MAX - 1, f(2)] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        let mem = Memory { code: (KCODE, code), data: (KDATA, data) };
        let dis = Disassembler::new(64).expect("valid bitness");
        let mut walked = ImageHashSet::default();
        let mut out = Vec::new();
        pointer_table(&mem, &dis, 8, KDATA, &mut walked, &mut out);
        assert_eq!(out, vec![f(0), f(1)], "{out:x?}");
        // x64 в нижней половине — правило прежнее: старший бит — конец.
        assert!(is_sentinel_word(0x8000_0000_0000_0000, 8, 0x1_4000_3000));
        // x86: и над 0x8000_0000, и под ним — конец только `-1..-0x10000`.
        assert!(!is_sentinel_word(0x8000_0000, 4, 0x40_3000));
        assert!(!is_sentinel_word(0x8000_0000, 4, 0x8040_3000));
        assert!(is_sentinel_word(0xFFFF_FFFE, 4, 0x8040_3000));
        assert!(is_sentinel_word(0xFFFF_FFFE, 4, 0x40_3000));
    }

    /// ANA-10: x86-exe на `0x40_0000` в процессе `/LARGEADDRESSAWARE`;
    /// таблица указывает и в свой код, и в DLL выше `0x8000_0000` (в образе
    /// её нет). Обход идёт дальше такого слота, а `-2` — по-прежнему конец.
    #[test]
    fn a_large_address_aware_x86_table_goes_past_a_pointer_above_two_gigabytes() {
        const CODE32: u64 = 0x40_1000;
        const DATA32: u64 = 0x40_3000;
        const HIGH_DLL: u64 = 0x9234_5678;
        // entry: mov eax, DATA32; ret; затем f, g, h: mov eax,7; ret.
        let mut code = vec![0xB8];
        code.extend_from_slice(&(DATA32 as u32).to_le_bytes());
        code.push(0xC3);
        let f = |k: u64| CODE32 + 6 + k * 6;
        for _ in 0..3 {
            code.extend_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]);
        }
        let mut data = Vec::new();
        for v in [f(0), HIGH_DLL, f(1), 0xFFFF_FFFE, f(2)] {
            data.extend_from_slice(&(v as u32).to_le_bytes());
        }
        let mem = Memory { code: (CODE32, code), data: (DATA32, data) };
        let dis = Disassembler::new(32).expect("valid bitness");
        let mut walked = ImageHashSet::default();
        let mut out = Vec::new();
        pointer_table(&mem, &dis, 4, DATA32, &mut walked, &mut out);
        assert_eq!(out, vec![f(0), f(1)], "{out:x?}");
    }

    #[test]
    fn a_pointer_table_nobody_references_still_seeds_its_functions() {
        // В данных лежит `[g, h]`, а из кода на таблицу никто не ссылается
        // (Rust `&[fn]`, статические `PROTECTABLE_TABLE`-ы). Без прохода
        // по указателям в данных мы бы нашли только `entry` (`CODE`);
        // IDA сеет по data-xref и находит методы. `g`/`h` начинаются с
        // `push ebx` — `starts_with_prologue` их принимает; функции
        // без пролога (например, `mov eax,imm; ret`) отсекаются как
        // потенциально «середина функции» (см. corpus_gate).
        let g = CODE + 5;
        let h = CODE + 10;
        let mut code = vec![0x53, 0x33, 0xC0, 0x5B, 0xC3]; // entry: push ebx; xor eax,eax; pop ebx; ret
        code.extend_from_slice(&[0x53, 0x33, 0xC0, 0x5B, 0xC3]); // g
        code.extend_from_slice(&[0x53, 0x33, 0xC0, 0x5B, 0xC3]); // h
        let mut data = Vec::new();
        for v in [g, h] {
            data.extend_from_slice(&le32(v));
        }
        let mem = Memory { code: (CODE, code), data: (DATA, data) };
        let dis = Disassembler::new(32).expect("valid bitness");
        let found = discover_functions(&mem, &dis, &[CODE], &[]);
        assert_eq!(found, vec![CODE, g, h]);
    }
}
