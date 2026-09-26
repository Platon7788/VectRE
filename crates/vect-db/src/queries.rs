//! Запросы — по одному на анализ (спек §5).
//!
//! Каждый — строчка: вытянуть вход, позвать ядро. Ядра не знают о salsa, а
//! запросы не знают об x86: всё, что здесь есть от архитектуры, — `bits`
//! образа, по которому создаются дизассемблер и лифтер.
//!
//! Все запросы — `returns(ref)`: результаты крупные, а потребители читают их,
//! не владея. Салса откатывает дату результата, когда пересчёт дал равное
//! значение, — для этого у каждого результата есть `PartialEq`.
//!
//! Запросы по функции берут `img` явно, а не из базы: у базы может быть
//! несколько образов (стадия D), и ключ запроса обязан уметь это уже сейчас.
//!
//! Единственная межпроцедурная зависимость (B1, задача 3b): SSA функции
//! зависит от Low её прямых вызываемых — через [`call_purges`] →
//! [`stack_purge`] → `vir_low(цель)`. Цикла нет и при рекурсии: Low
//! функции не зависит ни от кого, кроме её собственных страниц и CFG.

use rustc_hash::FxHashMap;
use vect_analysis::oracle2::ImageMap;
use vect_analysis::{
    CallExits, ExitSummary, LiftedFunc, NoReturnTargets, SsaBuildError, SummaryOf,
    build_ssa_with_purges, direct_callee, discover_functions_cancellable, is_noreturn_import,
    lift_function, recover_cfg_with, run_passes, slot_of, solve_noreturn, stack_purge as purge_of,
    summarize,
};
use vect_disasm::{Disassembler, Flow, Insn};
use vect_ir::{Cfg, OpCode, Space, SsaFunc};
use vect_lift::x86::X86Lifter;

use crate::{Db, ImageInput, PageSource};

/// Функция — интернированный адрес входа: два `Function::new` с одним
/// `entry` дают одну и ту же ручку, и запросы по ней делят один кэш.
///
/// `'db` — как у всякой интернированной структуры salsa: ручка живёт, пока
/// жив заём базы, и в новой ревизии её создают заново (`new` по тому же
/// адресу — дёшево). Значение, интернированное вне запроса, salsa не
/// освобождает никогда; внутри запроса — наследует его длительность.
#[salsa::interned(debug)]
pub struct Function<'db> {
    #[returns(copy)]
    pub entry: u64,
}

/// Дизассемблер для образа с `bits` разрядами. Не запрос: он хранит только
/// `bits`, и создать его дешевле, чем найти в кэше.
///
/// `expect` безопасен: `bits` приходит из разобранного `Image::bits`, а тот
/// отдаёт только 32 или 64 — оба принимает `Disassembler::new`.
pub fn disassembler(bits: u32) -> Disassembler {
    Disassembler::new(bits).expect("a parsed image is 32- or 64-bit")
}

/// Границы функций из `.pdata`: `(start, end)` в порядке образа. У
/// 32-битного образа `.pdata` нет — список пуст.
///
/// Запись, заходящая за начало следующей, кончается на нём
/// ([`vect_analysis::clamp_overlapping_bounds`]): это предел обхода и в
/// обнаружении, и в [`cfg`]. На корректной `.pdata` — те же пары, что у
/// `Image::function_bounds` (он отдаёт записи как объявлены).
#[salsa::tracked(returns(ref))]
pub fn function_bounds(db: &dyn Db, img: ImageInput) -> Vec<(u64, u64)> {
    let declared: Vec<(u64, u64)> =
        img.parsed(db).function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();
    vect_analysis::clamp_overlapping_bounds(&declared)
}

/// Память образа для оракула 2: секции как сегменты машины, один раз на
/// образ. Читает только `ImageInput.parsed` — байты как в файле, патчей
/// не замечает: патч меняет код, который исполнитель получает через
/// `vir_low`, а не читает из памяти; функция, читающая собственные байты,
/// увидела бы непатченные — и на живой, и на свежей базе одинаково.
#[salsa::tracked(returns(ref))]
pub fn image_map(db: &dyn Db, img: ImageInput) -> ImageMap {
    ImageMap::from(&**img.parsed(db))
}

/// Найденные функции: `discover_functions` над страницами, с теми же
/// семенами, что у `vect-cli` — адреса экспортов и точка входа.
#[salsa::tracked(returns(ref))]
pub fn functions(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let _prof = prof_core::profile_scope!("db::functions", category = "db");
    let image = img.parsed(db);
    let mut seeds: Vec<u64> = image.exports_slice().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());
    // C3: семена из таблиц загрузчика. `GuardCFFunctionTable` перечисляет
    // все функции с взятым адресом (обычно 600–1000 записей на средний
    // MSVC-бинарь). TLS-callbacks, SafeSEH и __try/__finally funclet-ы
    // читает `rdex::pe_seeds` через `Image::seed_entries()`;
    // discover_functions дедуп берёт на себя. Точки возобновления
    // (EH-continuation, long-jump-targets, отделённые сегменты C++ EH) —
    // не начала функций (R7, расхождения 1–2): не сеются
    // (`SeedKind::starts_a_function`). Код за ними обход находит сам — это
    // продолжение функции, куда управление приходит и обычным путём.
    let loader_seeds = || image.seed_entries().iter().filter(|s| s.kind.starts_a_function());
    seeds.extend(loader_seeds().map(|s| s.addr));
    // C4: начала функций из `.pdata` — но НЕ фрагменты с `UNW_FLAG_CHAININFO`
    // (их семя дало бы отдельную функцию вместо продолжения родителя).
    // `discover_functions` больше не авто-сеет из `bounds`, поэтому этот
    // extend теперь обязателен. R7 расхождение 4: `BeginAddress` внутри
    // `int3`-заполнителя сеется с первого байта после него, запись из одного
    // заполнителя — не сеется вовсе (`pdata_start`, правило rdex); границы
    // остаются как объявлены.
    seeds.extend(image.function_bounds_slice().iter().filter(|b| b.parent.is_none()).filter_map(
        |b| {
            let len = usize::try_from((b.end - b.start).min(PDATA_START_WINDOW)).ok()?;
            let rva = b.start.checked_sub(image.base())?;
            match image.bytes_at(b.start, len) {
                Some(code) => pdata_start(code, rva, b.end - b.start, image.bits())
                    .map(|offset| b.start + offset),
                None => Some(b.start),
            }
        },
    ));
    // B9b: пользовательские семена «Make function here». В исполняемых
    // секциях (defense-in-depth: битый `.vectre` не должен уронить
    // discovery на чтении данных); дедуп берёт на себя `discover_functions`.
    seeds.extend(img.user_seeds(db).iter().copied().filter(|&addr| image.is_executable(addr)));
    // ANA-5: семена-эвристики (слоты таблиц указателей) — только через
    // проверку кода в discovery, если адреса нет ни в одном доверенном
    // источнике выше.
    let mut checked: Vec<u64> =
        loader_seeds().filter(|s| s.kind.needs_code_check()).map(|s| s.addr).collect();
    if !checked.is_empty() {
        // `seed_entries` без дублей по адресу, так что адрес семени-эвристики
        // встречается в `seeds` ещё раз, только если его назвал доверенный
        // источник (экспорт, вход, `.pdata`, пользователь).
        checked.sort_unstable();
        let mut hits: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
        for a in seeds.iter().filter(|a| checked.binary_search(a).is_ok()) {
            *hits.entry(*a).or_default() += 1;
        }
        checked.retain(|a| hits.get(a).copied().unwrap_or(0) <= 1);
        checked.dedup();
    }
    let dis = disassembler(image.bits());
    let found = discover_functions_cancellable(
        &PageSource::new(db, img),
        &dis,
        &seeds,
        &checked,
        function_bounds(db, img),
    );
    match found {
        Ok(found) => found,
        // UI-C-14: отмена обнаружения — отмена запроса в понятиях salsa.
        // Раскрутка с `salsa::Cancelled` в грузе: memo не пишется (следующий
        // вызов посчитает заново и целиком), а `catch_cancelled` у
        // вызывающего ловит ровно её — как отмену ревизии.
        Err(vect_analysis::DiscoveryCancelled) => {
            std::panic::resume_unwind(Box::new(salsa::Cancelled::Local))
        }
    }
}

/// Сколько байт записи `.pdata` [`pdata_start`] смотрит: заполнитель у rdex
/// — не длиннее 64 байт (`MAX_PDATA_FILLER_RUN`), а запись длиннее окна из
/// одного заполнителя не бывает (у rdex самая длинная такая — 8 байт на
/// Chromium x64). Окно ограничивает и цену враждебной `.pdata`.
const PDATA_START_WINDOW: u64 = 256;

/// Потолок серии `int3` в начале записи (`MAX_PDATA_FILLER_RUN` rdex).
const MAX_PDATA_FILLER_RUN: usize = 64;

/// Выравнивание, до которого компоновщик добивает `int3` между функциями.
const FILLER_ALIGNMENT: u64 = 16;

/// Где начинается код первичной записи `.pdata` (R7, расхождение 4) —
/// смещение от `BeginAddress`, или `None`, если запись от начала до конца —
/// заполнитель и функции в ней нет. Правило rdex
/// (`function_map::discovery::pdata_start`, задача PAD), в фасаде его нет —
/// здесь та же проверка байт; тест сверяет ответ с картой rdex:
///
/// - первый байт не `int3` → `Some(0)`;
/// - серия `int3` (не длиннее [`MAX_PDATA_FILLER_RUN`]) до конца записи —
///   `None`; упёрлась в потолок — `Some(0)` (не заполнитель);
/// - за серией только `nop`/`int3` до конца записи — `None`;
/// - серия кончается на границе 16 байт, выровненной строже, чем
///   `BeginAddress` (`trailing_zeros` по RVA), — начало после неё;
///   иначе `int3` — настоящая первая инструкция (`DbgBreakPoint` ntdll:
///   `int3; ret` по границе 16) → `Some(0)`.
///
/// `code` — байты записи с `BeginAddress`, не больше окна; `len` — длина
/// записи по таблице; `rva` — RVA `BeginAddress`. Запись длиннее окна,
/// которую окно не покрыло, считается кодом (как у rdex запись, на которую
/// не хватило бюджета).
fn pdata_start(code: &[u8], rva: u64, len: u64, bits: u32) -> Option<u64> {
    const INT3: u8 = 0xCC;
    if code.first() != Some(&INT3) {
        return Some(0);
    }
    let ceiling = code.len().min(MAX_PDATA_FILLER_RUN);
    let run = code[..ceiling].iter().take_while(|&&b| b == INT3).count();
    if run as u64 == len {
        return None;
    }
    match code.get(run) {
        None | Some(&INT3) => return Some(0),
        Some(_) => {}
    }
    if code.len() as u64 == len {
        let mut decoder = iced_x86::Decoder::with_ip(
            bits,
            &code[run..],
            rva + run as u64,
            iced_x86::DecoderOptions::NONE,
        );
        let mut filler = true;
        while decoder.can_decode() {
            let insn = decoder.decode();
            if insn.is_invalid()
                || !matches!(insn.mnemonic(), iced_x86::Mnemonic::Int3 | iced_x86::Mnemonic::Nop)
            {
                filler = false;
                break;
            }
        }
        // Инструкция, вылезшая за конец записи, — `can_decode` кончился
        // посреди неё: iced отдаёт её как `is_invalid`, и это «код».
        if filler {
            return None;
        }
    }
    let at = rva + run as u64;
    if at.is_multiple_of(FILLER_ALIGNMENT) && at.trailing_zeros() > rva.trailing_zeros() {
        Some(run as u64)
    } else {
        Some(0)
    }
}

/// Выполнить `f` с флагом отмены обнаружения функций на этом потоке
/// (UI-C-14). Пока `f` идёт, поднятый `flag` прерывает [`functions`] —
/// и всё, что его спрашивает, — раскруткой с `salsa::Cancelled`: частичный
/// список не запоминается, [`crate::catch_cancelled`] вокруг вызова даёт
/// `None`, а следующий вызов без поднятого флага считает список заново и
/// целиком. Флаг снимается с потока и при выходе раскруткой.
///
/// R8: тот же флаг — отмена задания целиком, не только обхода: его видят
/// долгие двери rdex в запросах ([`crate::function_map`],
/// [`crate::module_layout`], [`crate::pointer_relocations`] — модуль
/// `cancel`) и открытие образа через [`crate::job_cancel`].
pub fn with_discovery_cancel<T>(
    flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    f: impl FnOnce() -> T,
) -> T {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            vect_analysis::clear_cancel();
        }
    }
    vect_analysis::install_cancel(flag);
    let _clear = Clear;
    f()
}

/// [`function_bounds`] по возрастанию начала, по одной записи на начало —
/// первой в порядке образа (как у прежнего линейного `find`). У PE `.pdata`
/// уже отсортирован, а у дампа границы модулей идут в порядке списка
/// модулей, поэтому сортировка своя. Поиск конца функции в [`cfg`] —
/// бинарный, а не проход по всей таблице на каждую функцию.
#[salsa::tracked(returns(ref))]
pub fn bounds_by_start(db: &dyn Db, img: ImageInput) -> Vec<(u64, u64)> {
    let mut v = function_bounds(db, img).clone();
    // Устойчивая сортировка: среди равных начал первой остаётся запись,
    // что стояла первой в образе.
    v.sort_by_key(|&(start, _)| start);
    v.dedup_by_key(|&mut (start, _)| start);
    v
}

/// Конец функции с началом `entry` по `.pdata`, если он там есть.
fn limit_of(db: &dyn Db, img: ImageInput, entry: u64) -> Option<u64> {
    let by_start = bounds_by_start(db, img);
    by_start.binary_search_by_key(&entry, |&(b, _)| b).ok().map(|i| by_start[i].1)
}

/// CFG функции `f`; предел — её конец по `.pdata`, если он там есть.
///
/// Вызов, который не возвращается (импорт из [`noreturn_slots`] или
/// цель, для которой [`is_noreturn`]), кончает блок без дуги на следующую
/// инструкцию. Зависимость межпроцедурная, но узкая: CFG читает
/// [`is_noreturn`] только своих прямых вызываемых, и смена факта у чужой
/// функции его не пересчитывает.
#[salsa::tracked(returns(ref))]
pub fn cfg<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Cfg {
    let _prof = prof_core::profile_scope!("db::cfg", "{:#x}", f.entry(db));
    let entry = f.entry(db);
    let limit = limit_of(db, img, entry);
    let dis = disassembler(img.parsed(db).bits());
    let exits = DbExits { db, img, slots: noreturn_slots(db, img) };
    recover_cfg_with(&PageSource::new(db, img), &dis, entry, limit, &exits)
}

/// Адреса вызовов, на которых [`cfg`] функции `f` кончил блок, потому что
/// они не возвращаются, — по возрастанию. Кадр (`analyze_frame_with`) по
/// ним отличает функцию, которая не возвращается, от обрыва CFG.
#[salsa::tracked(returns(ref))]
pub fn noreturn_calls<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Vec<u64> {
    use vect_analysis::CodeSource as _;
    let g = cfg(db, img, f);
    let dis = disassembler(img.parsed(db).bits());
    let code = PageSource::new(db, img);
    let exits = DbExits { db, img, slots: noreturn_slots(db, img) };
    let mut out = Vec::new();
    for (_, b) in g.blocks().filter(|(_, b)| b.succs.is_empty()) {
        let mut addr = b.start;
        let mut last: Option<Insn> = None;
        while addr < b.end {
            let want = dis.max_insn_len().min(usize::try_from(b.end - addr).unwrap_or(usize::MAX));
            let Some(bytes) = (1..=want).rev().find_map(|n| code.bytes_at(addr, n)) else {
                break;
            };
            let d = dis.decode_insn(bytes, addr);
            addr = d.next_addr();
            last = Some(d);
        }
        if let Some(d) = last
            && matches!(d.flow, Flow::Call | Flow::IndirectCall)
            && exits.never_returns(&d)
        {
            out.push(d.addr);
        }
    }
    out.sort_unstable();
    out
}

/// [`CallExits`] над базой: прямой вызов — [`is_noreturn`] цели, вызов или
/// переход через ячейку — [`noreturn_slots`].
struct DbExits<'a> {
    db: &'a dyn Db,
    img: ImageInput,
    slots: &'a [u64],
}

impl CallExits for DbExits<'_> {
    fn never_returns(&self, insn: &Insn) -> bool {
        match insn.flow {
            Flow::Call => direct_callee(insn)
                .is_some_and(|t| is_noreturn(self.db, self.img, Function::new(self.db, t))),
            Flow::IndirectCall | Flow::IndirectJump => {
                slot_of(insn).is_some_and(|s| self.slots.binary_search(&s).is_ok())
            }
            _ => false,
        }
    }
}

/// Ячейки IAT импортов, которые не возвращаются
/// ([`vect_analysis::is_noreturn_import`]), по возрастанию.
#[salsa::tracked(returns(ref))]
pub fn noreturn_slots(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let mut slots: Vec<u64> = img
        .parsed(db)
        .imports_slice()
        .iter()
        .filter(|i| i.name.as_deref().is_some_and(is_noreturn_import))
        .map(|i| i.iat_addr)
        .collect();
    slots.sort_unstable();
    slots.dedup();
    slots
}

/// Сводка выходов функции с началом `entry` для [`noreturn_functions`]:
/// CFG, где режутся только вызовы noreturn-импортов (локальные вызовы —
/// переменные неподвижной точки, здесь они «возвращаются»), сжатый
/// [`vect_analysis::summarize`]. Не запрос: сводки живут только внутри
/// [`noreturn_functions`] — на дампе в сотни тысяч функций мемо каждой
/// стоило бы памяти, а пересчёт их всех на патче — того же прохода, что уже
/// делает обнаружение.
fn exit_summary_of(db: &dyn Db, img: ImageInput, entry: u64, slots: &[u64]) -> ExitSummary {
    let limit = limit_of(db, img, entry);
    let dis = disassembler(img.parsed(db).bits());
    let exits = NoReturnTargets { functions: &[], slots };
    summarize(&PageSource::new(db, img), &dis, entry, limit, &exits)
}

/// Диапазоны `.pdata` функций с обработчиком исключений
/// (`FunctionBounds::handler`), по возрастанию: первичные записи и
/// фрагменты (`UNW_FLAG_CHAININFO`) родителя с обработчиком — фрагмент
/// исполняется под его кадром.
#[salsa::tracked(returns(ref))]
pub fn handler_ranges(db: &dyn Db, img: ImageInput) -> Vec<(u64, u64)> {
    let bounds = img.parsed(db).function_bounds_slice();
    let with_handler: FxHashMap<u64, bool> =
        bounds.iter().filter(|b| b.parent.is_none()).map(|b| (b.start, b.handler)).collect();
    let mut out: Vec<(u64, u64)> = bounds
        .iter()
        .filter(|b| match b.parent {
            None => b.handler,
            // Родитель без записи — не знаем: как с обработчиком.
            Some(p) => with_handler.get(&p).copied().unwrap_or(true),
        })
        .map(|b| (b.start, b.end))
        .collect();
    out.sort_unstable();
    out
}

/// Начала найденных функций ([`functions`]), которые не возвращаются, по
/// возрастанию — **один** запрос на образ: сводки выходов всех функций и
/// фрагментов `.pdata` ([`exit_summary_of`]) и наименьшая неподвижная
/// точка «возвращается» по графу вызовов ([`vect_analysis::solve_noreturn`]:
/// рабочий список, без рекурсии — глубина цепочки вызовов стека не
/// тратит; дамп в 10^5–10^6 функций не переполняет его, как переполняла
/// рекурсия запросов по функции).
///
/// Двухфазно, без курицы и яйца: сводка строится на CFG, где локальные
/// вызовы проваливаются (фаза 1), точка решается над сводками (фаза 2), и
/// только потом [`cfg`] режет блоки по ответу ([`is_noreturn`], фаза 3).
///
/// Функция с обработчиком исключений ([`handler_ranges`], x64) и функция,
/// ставящая кадр SEH x86 (`fs:[0]` своё или помощника-пролога, которого
/// зовёт), возвращается всегда: `catch`/`__except` возвращают управление
/// мимо дуг CFG.
#[salsa::tracked(returns(ref))]
pub fn noreturn_functions(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let _prof = prof_core::profile_scope!("db::noreturn_functions", category = "db");
    let found = functions(db, img);
    let slots = noreturn_slots(db, img);
    let ranges = handler_ranges(db, img);
    let has_handler = |entry: u64| {
        let i = ranges.partition_point(|&(s, _)| s <= entry);
        i.checked_sub(1).is_some_and(|i| entry < ranges[i].1)
    };
    // Фрагменты `.pdata` — тоже узлы: функция уходит в них переходом или
    // проваливанием за свой предел, и возвращается ли она, решает фрагмент.
    // В ответ фрагменты не попадают.
    let fragments = img
        .parsed(db)
        .function_bounds_slice()
        .iter()
        .filter(|b| b.parent.is_some() && found.binary_search(&b.start).is_err())
        .map(|b| b.start);
    let nodes: Vec<u64> = found.iter().copied().chain(fragments).collect();
    let summaries: Vec<ExitSummary> =
        nodes.iter().map(|&e| exit_summary_of(db, img, e, slots)).collect();
    let items: Vec<SummaryOf<'_>> = nodes
        .iter()
        .zip(&summaries)
        .map(|(&entry, summary)| SummaryOf { entry, summary, handler: has_handler(entry) })
        .collect();
    let mut out = solve_noreturn(&items);
    out.retain(|e| found.binary_search(e).is_ok());
    out
}

/// Не возвращается ли `f` — ответ [`noreturn_functions`] для одной
/// функции. Отдельный запрос ради узкой зависимости [`cfg`]: когда набор
/// меняется, пересчитываются только CFG тех, чей вызываемый сменил ответ.
#[salsa::tracked(returns(copy))]
pub fn is_noreturn<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> bool {
    noreturn_functions(db, img).binary_search(&f.entry(db)).is_ok()
}

/// VIR-Low функции `f`: подъём каждого блока её CFG.
///
/// Слой L2 (BD-11, `working_set`): `lru = 0` — вытеснение спит, пока хост
/// не включит рабочий набор ([`crate::Database::set_decomp_working_set`]).
#[salsa::tracked(returns(ref), lru = 0)]
pub fn vir_low<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> LiftedFunc {
    let _prof = prof_core::profile_scope!("db::vir_low", "{:#x}", f.entry(db));
    let bits = img.parsed(db).bits();
    let dis = disassembler(bits);
    lift_function(&PageSource::new(db, img), &dis, cfg(db, img, f), &X86Lifter::new(bits))
}

/// `ret imm` функции `f` по её Low: `imm`, если все её `Return` согласны,
/// `Some(0)` у простого `ret`, `None` — нет `Return` или они расходятся
/// ([`vect_analysis::stack_purge`]).
#[salsa::tracked(returns(copy))]
pub fn stack_purge<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Option<u32> {
    purge_of(vir_low(db, img, f))
}

/// Снятия аргументов вызываемыми по точкам вызова `f`: адрес `Call` с
/// константной целью из `functions` → [`stack_purge`] цели. Нули не
/// хранятся — таблица без записи и означает «только адрес возврата», и
/// у функции, все вызываемые которой `cdecl`, она пуста, как у x64 вообще.
/// Цель, которой нет среди `functions`, пропускается: у неё нет CFG, и
/// спрашивать её Low значило бы поднимать что попало.
#[salsa::tracked(returns(ref))]
pub fn call_purges<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> FxHashMap<u64, u32> {
    let found = functions(db, img);
    let low = vir_low(db, img, f);
    let mut purges = FxHashMap::default();
    for (id, op) in low.ir.ops() {
        if op.code != OpCode::Call {
            continue;
        }
        let Some(target) = op.inputs.first().filter(|t| t.space == Space::Const) else { continue };
        if found.binary_search(&target.offset).is_err() {
            continue;
        }
        let purge = stack_purge(db, img, Function::new(db, target.offset)).unwrap_or(0);
        if purge != 0 {
            purges.insert(low.ir.addr_of(id), purge);
        }
    }
    purges
}

/// SSA функции `f` как её построил построитель — до проходов. `Err` —
/// законный результат запроса: функция, поднятая не целиком, не имеет SSA,
/// и это факт о ней, а не сбой.
///
/// Отдельный запрос, а не шаг внутри [`vir_ssa`]: переписи SSA нужны версии
/// на выходах блоков до проходов (рулинг R11), а `vectre ssa --raw`
/// печатает именно это.
///
/// Строится с таблицей [`call_purges`]: за вызовом stdcall-вызываемого SP
/// двигается на адрес возврата и его аргументы, и всё, что функция читает
/// из кадра после вызова, читается с верным смещением.
///
/// Слой L2, `lru` спит до рабочего набора — как у [`vir_low`].
#[salsa::tracked(returns(ref), lru = 0)]
pub fn vir_ssa_raw<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Result<SsaFunc, SsaBuildError> {
    let _prof = prof_core::profile_scope!("db::vir_ssa_raw", "{:#x}", f.entry(db));
    let layout = X86Lifter::new(img.parsed(db).bits()).layout();
    build_ssa_with_purges(vir_low(db, img, f), cfg(db, img, f), &layout, call_purges(db, img, f))
}

/// SSA функции `f` после проходов (§6): копия [`vir_ssa_raw`] с прогнанными
/// проходами. Карта переименования из `run_passes` здесь никому не нужна.
///
/// Слой L2, `lru` спит до рабочего набора — как у [`vir_low`].
#[salsa::tracked(returns(ref), lru = 0)]
pub fn vir_ssa<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Result<SsaFunc, SsaBuildError> {
    let _prof = prof_core::profile_scope!("db::vir_ssa", "{:#x}", f.entry(db));
    let mut ssa = vir_ssa_raw(db, img, f).clone()?;
    run_passes(&mut ssa);
    Ok(ssa)
}

/// Рабочий набор L2 ([`crate::Database::set_decomp_working_set`]) для
/// запросов этого модуля: `set_lru_capacity` salsa видна только здесь.
pub(crate) fn set_l2_capacity(db: &mut dyn Db, functions: usize) {
    vir_low::set_lru_capacity(db, functions);
    vir_ssa_raw::set_lru_capacity(db, functions);
    vir_ssa::set_lru_capacity(db, functions);
}

#[cfg(test)]
mod tests {
    use super::pdata_start;

    /// Таблица случаев rdex (`function_map` тест задачи PAD): запись
    /// `(RVA, байты)` → начало кода. `code` — все байты записи.
    fn start(rva: u64, code: &[u8]) -> Option<u64> {
        pdata_start(code, rva, code.len() as u64, 64)
    }

    #[test]
    fn a_pdata_begin_in_int3_filler_moves_to_the_code_after_it() {
        // Chromium x64: четыре `int3` до границы 16, затем `call rel32; ret`.
        assert_eq!(start(0x101c, &[0xCC, 0xCC, 0xCC, 0xCC, 0xE8, 0x5B, 0, 0, 0, 0xC3]), Some(4));
        // Не с `int3` — как в таблице.
        assert_eq!(start(0x1000, &[0x48, 0x83, 0xEC, 0x28, 0xC3]), Some(0));
    }

    #[test]
    fn an_entry_of_filler_alone_is_not_a_function() {
        assert_eq!(start(0x1040, &[0xCC; 8]), None);
        // Пять `int3`, `nop`, `66 90` — от начала до конца заполнитель.
        assert_eq!(start(0x10ac, &[0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0x90, 0x66, 0x90]), None);
    }

    #[test]
    fn a_real_int3_first_instruction_stays() {
        // ntdll `DbgBreakPoint`: `int3; ret` по границе 16 — серия кончается
        // на `…1`, выровненном хуже начала.
        assert_eq!(start(0x1090, &[0xCC, 0xC3]), Some(0));
        // `int3; ret` по нечётному адресу: серия кончается не на границе 16.
        assert_eq!(start(0x10c1, &[0xCC, 0xC3]), Some(0));
        // Четыре `int3`, затем код по 8-байтной, но не 16-байтной границе.
        assert_eq!(
            start(
                0x10d4,
                &[0xCC, 0xCC, 0xCC, 0xCC, 0x48, 0x83, 0xEC, 0x28, 0xC3, 0xCC, 0xCC, 0xCC]
            ),
            Some(0)
        );
        // Серия длиннее потолка — не заполнитель.
        let mut long = vec![0xCC; 80];
        long.push(0xC3);
        assert_eq!(start(0x1000, &long), Some(0));
    }
}
