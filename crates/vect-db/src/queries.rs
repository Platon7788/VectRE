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
//! зависит от `ret imm` её прямых вызываемых — через [`call_purges`] →
//! [`stack_purge`] (L1; Low цели он строит транзитно, MEM-1a). Цикла нет и
//! при рекурсии: Low функции не зависит ни от кого, кроме её собственных
//! страниц и CFG.

use rdex::facts::{MAX_PDATA_FILLER_RUN, PdataStart, pdata_start};
use vect_analysis::oracle2::ImageMap;
use vect_analysis::{
    CallExits, ExitSummary, Extent, FunctionChunks, LiftedFunc, NoReturnTargets, SsaBuildError,
    SummaryOf, build_ssa_with_keeps, direct_callee, discover_functions_cancellable,
    discover_functions_late, is_noreturn_import, lift_function, recover_cfg_in, run_passes,
    slot_of, solve_noreturn_until, stack_purge as purge_of, summarize_in,
};
use vect_disasm::{Disassembler, Flow, Insn};
use vect_ir::{CallKeeps, Cfg, ImageHashMap, OpCode, Space, SsaFunc};
use vect_lift::x86::X86Lifter;

use crate::cache::products::{CallPurges, CfgOf, Functions, HoleFunctions, NoReturn, StackPurge};
use crate::{Db, ImageInput, PageSource, SymbolClass, export_names_data, symbol_class};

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

/// Куски функций (записи `.pdata` с `UNW_FLAG_CHAININFO`) по началу
/// первичной записи, к которой ведёт их цепочка, — с концами, усечёнными
/// как в [`function_bounds`]. CFG, сводка выходов и обнаружение идут по
/// функции и в её куски ([`Extent`]): MSVC `/O2` выносит туда эпилог и
/// холодные пути, и без кусков спуск обрывался на первом переходе в них. За
/// прямым переходом на начало чужой записи `.pdata` спуск не идёт — это
/// хвостовой вызов.
#[salsa::tracked(returns(ref))]
pub fn function_chunks(db: &dyn Db, img: ImageInput) -> FunctionChunks {
    let declared = img.parsed(db).function_bounds_slice();
    let parent: ImageHashMap<u64, u64> =
        declared.iter().filter_map(|b| b.parent.map(|p| (b.start, p))).collect();
    // Цепочка длиннее числа записей — петля: владелец — где обход встал.
    let root = |mut at: u64| {
        for _ in 0..=parent.len() {
            match parent.get(&at) {
                Some(&p) if p != at => at = p,
                _ => break,
            }
        }
        at
    };
    let clamped = function_bounds(db, img);
    FunctionChunks::new(
        declared
            .iter()
            .zip(clamped)
            .filter(|(b, _)| b.parent.is_some())
            .map(|(b, &(start, end))| (root(b.start), start, end)),
    )
    .with_entries(declared.iter().map(|b| b.start))
}

/// Пределы спуска по функции с началом `entry`: конец её записи `.pdata`
/// ([`limit_of`]) и её куски ([`function_chunks`]).
fn extent_of(db: &dyn Db, img: ImageInput, entry: u64) -> Extent<'_> {
    function_chunks(db, img).extent(entry, limit_of(db, img, entry))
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
///
/// CAS-1: продукт кэша производного анализа (`cache::serve`).
#[salsa::tracked(returns(ref))]
pub fn functions(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    crate::cache::serve::<Functions>(db, img, 0, || {
        // Пара в кэш сразу: тёплое открытие спросит раскладку по источникам,
        // и промах `hole_functions` стоил бы обхода целиком.
        let _ = hole_functions(db, img);
        discovery_split(db, img).0.clone()
    })
}

/// Функции, найденные только с затравок `hole_prologue` (F24): сами
/// затравки, до которых обход не дошёл, и то, что видно лишь из них.
/// Подмножество [`functions`]; провенанс `hole_prologue` в
/// [`crate::function_sources`]. Продукт кэша рядом с [`functions`]: тёплое
/// открытие не пересчитывает обход ради раскладки по источникам.
#[salsa::tracked(returns(ref))]
pub fn hole_functions(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    crate::cache::serve::<HoleFunctions>(db, img, 0, || discovery_split(db, img).1.clone())
}

/// Обход один на оба продукта ([`functions`], [`hole_functions`]): холодное
/// открытие считает его раз, мемо держит оба списка.
#[salsa::tracked(returns(ref))]
fn discovery_split(db: &dyn Db, img: ImageInput) -> (Vec<u64>, Vec<u64>) {
    discovery_split_compute(db, img)
}

/// Тело [`functions`] — без кэша (самопроверка зовёт его напрямую).
pub(crate) fn functions_compute(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    discovery_split_compute(db, img).0
}

/// Тело [`hole_functions`] — без кэша.
pub(crate) fn hole_functions_compute(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    discovery_split_compute(db, img).1
}

fn discovery_split_compute(db: &dyn Db, img: ImageInput) -> (Vec<u64>, Vec<u64>) {
    let _prof = prof_core::profile_scope!("db::functions", category = "db");
    // LOG-1: замер исполнения — на поток, для `functions_measured`.
    let meter = vect_perf::PhaseMeter::start(vect_perf::CpuSource::Thread);
    let image = img.parsed(db);
    let sets = seed_sets(db, img);
    let seeds = sets.trusted();
    let dis = disassembler(image.bits());
    let code = PageSource::new(db, img);
    let regions: Vec<u64> = image
        .seed_entries_with(&db.rdex_cancel())
        .unwrap_or_else(|_| crate::cancel::unwind(db))
        .iter()
        .filter(|s| s.kind == vect_image::SeedKind::RegionStart)
        .map(|s| s.addr)
        .collect();
    let found = if regions.is_empty() {
        discover_functions_late(
            &code,
            &dis,
            &seeds,
            &sets.checked,
            &sets.holes,
            function_bounds(db, img),
            function_chunks(db, img),
        )
    } else {
        // RGN-2: модули — без кода регионов, регионы — следом
        // ([`crate::region_code`]).
        let modules = crate::region_code::ModulesOnly::new(&code);
        discover_functions_late(
            &modules,
            &dis,
            &seeds,
            &sets.checked,
            &sets.holes,
            function_bounds(db, img),
            function_chunks(db, img),
        )
        .and_then(|(mut found, holes)| {
            let mut asked = modules.asked();
            asked.extend(regions);
            asked.sort_unstable();
            asked.dedup();
            let more = discover_functions_cancellable(
                &code,
                &dis,
                &asked,
                &asked,
                function_bounds(db, img),
                function_chunks(db, img),
            )?;
            found.extend(
                more.into_iter()
                    .filter(|&f| image.is_executable(f) && image.module_at(f).is_none()),
            );
            found.sort_unstable();
            found.dedup();
            Ok((found, holes))
        })
    };
    match found {
        Ok(found) => {
            DISCOVERY_RUN.with(|r| *r.borrow_mut() = Some(meter.finish()));
            found
        }
        // UI-C-14: отмена обнаружения — отмена запроса в понятиях salsa.
        // Раскрутка с `salsa::Cancelled` в грузе: memo не пишется (следующий
        // вызов посчитает заново и целиком), а `catch_cancelled` у
        // вызывающего ловит ровно её — как отмену ревизии.
        Err(vect_analysis::DiscoveryCancelled) => {
            std::panic::resume_unwind(Box::new(salsa::Cancelled::Local))
        }
    }
}

thread_local! {
    /// Замер последнего исполнения [`functions`] на этом потоке (LOG-1).
    static DISCOVERY_RUN: std::cell::RefCell<Option<vect_perf::Measured>> =
        const { std::cell::RefCell::new(None) };
}

/// [`functions`] и замер поиска, если он исполнился **в этом вызове** на
/// этом потоке (не взят из мемо и не посчитан другим потоком, пока этот
/// ждал): стена, CPU потока, пик памяти процесса. Так отчёт о поиске
/// функций (LOG-1) пишет тот, кто его вызвал, — один раз на исполнение, а
/// не на каждый вопрос к списку.
pub fn functions_measured(
    db: &dyn Db,
    img: ImageInput,
) -> (&Vec<u64>, Option<vect_perf::Measured>) {
    // Замер, оставленный на потоке чужим вызовом (запрос, спросивший список
    // изнутри), к этому не относится.
    DISCOVERY_RUN.with(|r| r.borrow_mut().take());
    let found = functions(db, img);
    (found, DISCOVERY_RUN.with(|r| r.borrow_mut().take()))
}

/// Семена обнаружения [`functions`] по источникам. Доверенные — в порядке,
/// в каком они идут в `discover_functions` ([`Self::trusted`]); `checked` —
/// семена-эвристики, которые обход пропускает только через проверку кода.
/// Раскладка найденных функций по источникам в отчёте LOG-1
/// ([`crate::discovery_sources`]) берёт те же списки.
pub(crate) struct SeedSets {
    pub(crate) exports: Vec<u64>,
    pub(crate) entry: Option<u64>,
    /// Таблицы загрузчика, начинающие функцию (в том числе эвристики — они
    /// и в `checked`).
    pub(crate) loader: Vec<u64>,
    /// Эвристики среди `loader` (слоты таблиц указателей).
    pub(crate) pointers: Vec<u64>,
    pub(crate) pdata: Vec<u64>,
    pub(crate) pdb: Vec<u64>,
    /// Тела помощников CRT, сертифицированные rdex (`crt_query`, F30c).
    pub(crate) crt: Vec<u64>,
    /// Начала, которые доказывает карта rdex и не выводит наш обход
    /// (`facts_query::map_seeds`: цели переходников, обработчики `UNWIND_INFO`).
    pub(crate) map: Vec<u64>,
    pub(crate) user: Vec<u64>,
    /// Начала по прологу в исполняемых секциях без единой доверенной
    /// затравки (DUMP-SEED); все — и в `checked`.
    pub(crate) scan: Vec<u64>,
    /// Начала по строгому прологу в секциях с затравками (F24,
    /// `hole_prologue`), по возрастанию: поздние затравки с проверкой кода —
    /// обход берёт их после всех прочих ([`vect_analysis::discover_functions_late`]),
    /// в [`Self::trusted`] и `checked` их нет.
    pub(crate) holes: Vec<u64>,
    pub(crate) checked: Vec<u64>,
}

impl SeedSets {
    /// Доверенные семена одним списком — экспорты, вход, загрузчик, `.pdata`,
    /// пользователь.
    pub(crate) fn trusted(&self) -> Vec<u64> {
        let mut seeds = Vec::with_capacity(
            self.exports.len()
                + 1
                + self.loader.len()
                + self.pdata.len()
                + self.pdb.len()
                + self.crt.len()
                + self.map.len()
                + self.user.len()
                + self.scan.len(),
        );
        seeds.extend_from_slice(&self.exports);
        seeds.extend(self.entry);
        seeds.extend_from_slice(&self.loader);
        seeds.extend_from_slice(&self.pdata);
        seeds.extend_from_slice(&self.pdb);
        seeds.extend_from_slice(&self.crt);
        seeds.extend_from_slice(&self.map);
        seeds.extend_from_slice(&self.user);
        seeds.extend_from_slice(&self.scan);
        seeds
    }
}

/// Семена [`functions`] образа (не запрос: читает только входы и
/// [`function_bounds`], дешевле обхода на порядки).
pub(crate) fn seed_sets(db: &dyn Db, img: ImageInput) -> SeedSets {
    let image = img.parsed(db);
    // LST-4: экспорт символа данных (vftable `??_7…@@6B@`, RTTI, переменная
    // `?…@@3…`) — не начало функции, даже в исполняемой секции (у дампа
    // `Engine.dll` — 1 144 ложные функции); имя остаётся меткой данных.
    // Решают все имена слота: хоть одно — код, и слот сеется.
    let exports: Vec<u64> = image
        .exports_slice()
        .iter()
        .filter(|e| !export_names_data(e.names()))
        .map(|e| e.addr)
        .collect();
    // LST-4: экспорт, чьё имя ничего не доказывает (не искажено: `DllMain`,
    // `intUCanvasexecDrawText` UE2 — переменная), — семя с проверкой кода,
    // как слот указателя, если начала не назвал и другой источник. Имя
    // искажённое функции (`?f@@YAXXZ`) — доверенное, как прежде.
    let unproven: Vec<u64> = image
        .exports_slice()
        .iter()
        .filter(|e| e.names().all(|n| symbol_class(n) == SymbolClass::Unknown))
        .map(|e| e.addr)
        .collect();
    let entry = image.entry_point();
    // C3: семена из таблиц загрузчика. `GuardCFFunctionTable` перечисляет
    // все функции с взятым адресом (обычно 600–1000 записей на средний
    // MSVC-бинарь). TLS-callbacks, SafeSEH и __try/__finally funclet-ы
    // читает `rdex::pe_seeds` через `Image::seed_entries()`;
    // discover_functions дедуп берёт на себя. Точки возобновления
    // (EH-continuation, long-jump-targets, отделённые сегменты C++ EH) —
    // не начала функций (R7, расхождения 1–2): не сеются
    // (`SeedKind::starts_a_function`). Код за ними обход находит сам — это
    // продолжение функции, куда управление приходит и обычным путём.
    let seeds = crate::cancel::rdex(db, |c| image.seed_entries_with(c));
    let loader_seeds = || seeds.iter().filter(|s| s.kind.starts_a_function());
    let loader: Vec<u64> = loader_seeds().map(|s| s.addr).collect();
    // C4: начала функций из `.pdata` — но НЕ фрагменты с `UNW_FLAG_CHAININFO`
    // (их семя дало бы отдельную функцию вместо продолжения родителя).
    // `discover_functions` больше не авто-сеет из `bounds`, поэтому этот
    // extend теперь обязателен. R7 расхождение 4: `BeginAddress` внутри
    // `int3`-заполнителя сеется с первого байта после него, запись из одного
    // заполнителя — не сеется вовсе (`pdata_start`, правило rdex); границы
    // остаются как объявлены. RV-B (2): RVA записи — от базы её модуля
    // (`Image::module_at`), не от `image.base()`: у дампа это база первого
    // модуля списка, и записи модулей ниже него прежде молча терялись.
    let pdata: Vec<u64> = image
        .function_bounds_slice()
        .iter()
        .filter(|b| b.parent.is_none())
        .filter_map(|b| pdata_seed(image, b))
        .collect();
    // B9b: пользовательские семена «Make function here». В исполняемых
    // секциях (defense-in-depth: битый `.vectre` не должен уронить
    // discovery на чтении данных); дедуп берёт на себя `discover_functions`.
    let user: Vec<u64> =
        img.user_seeds(db).iter().copied().filter(|&addr| image.is_executable(addr)).collect();
    // ANA-5: семена-эвристики (слоты таблиц указателей) — только через
    // проверку кода в discovery, если адреса нет ни в одном доверенном
    // источнике выше.
    let pointers: Vec<u64> =
        loader_seeds().filter(|s| s.kind.needs_code_check()).map(|s| s.addr).collect();
    let symbols = crate::pdb_function_symbols(db, img);
    let mut pdb: Vec<u64> = symbols.iter().map(|f| f.addr).collect();
    pdb.sort_unstable();
    pdb.dedup();
    let procedures: std::collections::BTreeSet<_> =
        symbols.iter().filter(|f| f.len > 0).map(|f| f.addr).collect();
    let mut sets = SeedSets {
        exports,
        entry,
        loader,
        pointers,
        pdata,
        pdb,
        crt: crate::crt_query::crt_bodies(db, img).to_vec(),
        map: crate::facts_query::map_seeds(db, img),
        user,
        scan: Vec::new(),
        holes: Vec::new(),
        checked: Vec::new(),
    };
    let mut checked = sets.pointers.clone();
    checked.extend(unproven);
    checked.extend(
        symbols.iter().filter(|f| f.len == 0 && !procedures.contains(&f.addr)).map(|f| f.addr),
    );
    if !checked.is_empty() {
        // `seed_entries` без дублей по адресу, так что адрес семени-эвристики
        // встречается в доверенных семенах ещё раз, только если его назвал
        // другой источник (экспорт, вход, `.pdata`, загрузчик, пользователь).
        checked.sort_unstable();
        let mut hits: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
        for a in sets.trusted().iter().filter(|a| checked.binary_search(a).is_ok()) {
            *hits.entry(*a).or_default() += 1;
        }
        checked.retain(|a| hits.get(a).copied().unwrap_or(0) <= 1);
        checked.dedup();
    }
    // Доказательство затравки — семя без проверки кода: слот таблицы
    // указателей или неискажённый экспорт, которых проверка ещё может
    // отвергнуть, секцию затравленной не делают.
    let mut firm: Vec<u64> =
        sets.trusted().into_iter().filter(|a| checked.binary_search(a).is_err()).collect();
    // RGN-2: регион кода папки дампа затравлен своим первым байтом (семя с
    // проверкой кода) и адресами, о которых спросил код модулей; началами
    // по прологу его не прочёсывают — точность важнее полноты, как у одного
    // региона, открытого отдельно (RGN-3).
    firm.extend(
        image
            .seed_entries_with(&db.rdex_cancel())
            .unwrap_or_else(|_| crate::cancel::unwind(db))
            .iter()
            .filter(|s| s.kind == vect_image::SeedKind::RegionStart)
            .map(|s| s.addr),
    );
    sets.scan = seedless_scan(db, img, &firm);
    sets.holes = crate::hole_scan::hole_scan(db, img, &sets);
    checked.extend_from_slice(&sets.scan);
    checked.sort_unstable();
    checked.dedup();
    sets.checked = checked;
    sets
}

/// DUMP-SEED: кандидаты в начала функций в исполняемых секциях, куда не
/// ведёт ни одна доверенная затравка без проверки кода (`trusted`). Так бывает у образа, чей
/// вход затёр протектор (антидамп): 32-битный exe без `.pdata` и экспортов
/// иначе даёт ноль функций. У обычного образа в каждой секции кода есть
/// затравка — список пуст, и обнаружение не меняется. Каждый кандидат идёт
/// через проверку кода (`checked`), с бюджетом спуска
/// `vect_analysis::SANE_INSNS_MAX`.
fn seedless_scan(db: &dyn Db, img: ImageInput, trusted: &[u64]) -> Vec<u64> {
    let image = img.parsed(db);
    let mut trusted = trusted.to_vec();
    trusted.sort_unstable();
    let code = PageSource::new(db, img);
    let mut out = Vec::new();
    for s in image.sections().iter().filter(|s| s.executable && s.start < s.end) {
        let i = trusted.partition_point(|&a| a < s.start);
        if trusted.get(i).is_some_and(|&a| a < s.end) {
            continue;
        }
        out.extend(vect_analysis::seedless_starts(&code, image.bits(), s.start, s.end));
    }
    out
}

/// Сколько байт записи `.pdata` смотрит [`pdata_seed`]: заполнитель у rdex —
/// не длиннее [`MAX_PDATA_FILLER_RUN`] байт, а запись длиннее окна из одного
/// заполнителя не бывает (у rdex самая длинная такая — 8 байт на Chromium
/// x64). Окно ограничивает и цену враждебной `.pdata`: `pdata_start` rdex
/// без окна декодирует `nop` до конца записи.
const PDATA_START_WINDOW: u64 = 256;
const _: () = assert!(PDATA_START_WINDOW > MAX_PDATA_FILLER_RUN as u64);

/// Семя первичной записи `.pdata` `b` (R7, расхождение 4): правило rdex
/// `pdata_start` (фасад, R15) — начало после `int3`-заполнителя, `None` у
/// записи из одного заполнителя. Правилу нужны RVA записи — от базы
/// модуля, которому она принадлежит (RV-B, находка 2). Запись, которую не
/// отнести ни к модулю, ни к 32-битному RVA, или чьих байт нет, сеется как
/// объявлена: не теряется молча.
fn pdata_seed(image: &vect_image::Image, b: &vect_image::FunctionBounds) -> Option<u64> {
    let declared = Some(b.start);
    let Some(base) = image.module_at(b.start).map(|m| m.base) else { return declared };
    let (Ok(begin), Ok(end)) = (u32::try_from(b.start - base), u32::try_from(b.end - base)) else {
        return declared;
    };
    let Ok(len) = usize::try_from((b.end - b.start).min(PDATA_START_WINDOW)) else {
        return declared;
    };
    let Some(code) = image.bytes_at(b.start, len) else { return declared };
    match pdata_start(&code, begin, end, image.bits() == 64) {
        PdataStart::AllFiller => None,
        PdataStart::AfterFiller { start, .. } => base.checked_add(u64::from(start)).or(declared),
        _ => declared,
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
///
/// Вход и спуск опрашивают пробу базы ([`Db::rdex_cancel`], RV-C 7): функция в
/// миллионы инструкций не держит отмену задания секунды; сработала —
/// раскрутка с `salsa::Cancelled`, memo нет.
#[salsa::tracked(returns(ref))]
pub fn cfg<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Cfg {
    let _prof = prof_core::profile_scope!("db::cfg", "{:#x}", f.entry(db));
    let entry = f.entry(db);
    crate::cache::serve::<CfgOf>(db, img, entry, || {
        let extent = extent_of(db, img, entry);
        let dis = disassembler(img.parsed(db).bits());
        let exits = DbExits { db, img, slots: noreturn_slots(db, img) };
        let cancel = crate::cancel::poll(db);
        recover_cfg_in(&PageSource::new(db, img), &dis, entry, extent, &exits, &|| {
            cancel.is_cancelled()
        })
        .unwrap_or_else(|| crate::cancel::unwind(db))
    })
}

/// CFG функции с началом `entry` **без межпроцедурного**: блок режут
/// только вызовы noreturn-импортов ([`noreturn_slots`]), локальные вызовы
/// «возвращаются» — фаза 1 [`noreturn_functions`], тот же CFG, по которому
/// строится сводка выходов. Не запрос и не мемо (MEM-1b, первый экран
/// листинга): [`cfg()`] любой функции ждёт [`noreturn_functions`] всего
/// образа — на L2Reborn `L2.exe` минуты, — а листинг до фактов образа
/// рисует этот CFG (`vect-ui`, `worker::facts`) и перерисовывает чанк,
/// когда факты готовы. От [`cfg()`] отличается только у функций, зовущих
/// свои noreturn-функции: блок за таким вызовом ещё виден как код.
///
/// Отмена — как у [`cfg()`] (проба базы, раскрутка `salsa::Cancelled`).
pub fn local_cfg(db: &dyn Db, img: ImageInput, entry: u64) -> Cfg {
    let _prof = prof_core::profile_scope!("db::local_cfg", "{:#x}", entry);
    let extent = extent_of(db, img, entry);
    let dis = disassembler(img.parsed(db).bits());
    let exits = NoReturnTargets { functions: &[], slots: noreturn_slots(db, img) };
    let cancel = crate::cancel::poll(db);
    recover_cfg_in(&PageSource::new(db, img), &dis, entry, extent, &exits, &|| {
        cancel.is_cancelled()
    })
    .unwrap_or_else(|| crate::cancel::unwind(db))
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
            let d = dis.decode_insn(&bytes, addr);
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
///
/// `stop` сработал посреди спуска — отмена запроса ([`crate::cancel::unwind`]).
fn exit_summary_of(
    db: &dyn Db,
    img: ImageInput,
    entry: u64,
    slots: &[u64],
    stop: &dyn Fn() -> bool,
) -> ExitSummary {
    let extent = extent_of(db, img, entry);
    let dis = disassembler(img.parsed(db).bits());
    let exits = NoReturnTargets { functions: &[], slots };
    summarize_in(&PageSource::new(db, img), &dis, entry, extent, &exits, stop)
        .unwrap_or_else(|| crate::cancel::unwind(db))
}

/// Диапазоны `.pdata` функций с обработчиком исключений
/// (`FunctionBounds::handler`), по возрастанию: первичные записи и
/// фрагменты (`UNW_FLAG_CHAININFO`) родителя с обработчиком — фрагмент
/// исполняется под его кадром.
#[salsa::tracked(returns(ref))]
pub fn handler_ranges(db: &dyn Db, img: ImageInput) -> Vec<(u64, u64)> {
    let bounds = img.parsed(db).function_bounds_slice();
    let with_handler: ImageHashMap<u64, bool> =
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
///
/// **Отмена (RV-C 7).** Сводки всех функций и точка на дампе в 3·10^5
/// функций — минута. Проба базы ([`Db::rdex_cancel`]: флаг задания потока,
/// локальная отмена salsa, ожидающая запись) опрашивается между сводками,
/// спуском внутри сводки и шагами точки; сработала — раскрутка с
/// `salsa::Cancelled`, memo нет. Вернуть недосчитанное нельзя: пустой ответ
/// значит «все возвращаются» и запомнился бы как окончательный.
#[salsa::tracked(returns(ref))]
pub fn noreturn_functions(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    crate::cache::serve::<NoReturn>(db, img, 0, || noreturn_compute(db, img))
}

/// Тело [`noreturn_functions`] — без кэша.
pub(crate) fn noreturn_compute(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let _prof = prof_core::profile_scope!("db::noreturn_functions", category = "db");
    let found = functions(db, img);
    let cancel = db.rdex_cancel();
    let stop = || cancel.is_cancelled();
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
    let summaries: Vec<ExitSummary> = nodes
        .iter()
        .map(|&e| {
            if stop() {
                crate::cancel::unwind(db);
            }
            exit_summary_of(db, img, e, slots, &stop)
        })
        .collect();
    // F30c: отчёт о сбое /GS, чей невозврат rdex наблюдал (`crt_noreturn`),
    // — затравка точки: невозвратный, даже если наша сводка видит у него
    // обычный выход, и его вызывающие решаются уже с этим фактом.
    let known = crate::crt_noreturn(db, img);
    let items: Vec<SummaryOf<'_>> = nodes
        .iter()
        .zip(&summaries)
        .map(|(&entry, summary)| SummaryOf {
            entry,
            summary,
            handler: has_handler(entry),
            known_noreturn: known.binary_search(&entry).is_ok(),
        })
        .collect();
    let mut out = solve_noreturn_until(&items, &stop).unwrap_or_else(|| crate::cancel::unwind(db));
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
///
/// На входе опрашивает пробу отмены базы (`cancel::poll`, RV-C 7).
/// Мемо — `l2_memo::vir_low` (значение освобождает утилизатор, MEM-2).
pub fn vir_low<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> &'db LiftedFunc {
    crate::l2_memo::vir_low(db, img, f)
}

/// Тело [`vir_low`].
pub(crate) fn vir_low_value<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> LiftedFunc {
    let _prof = prof_core::profile_scope!("db::vir_low", "{:#x}", f.entry(db));
    db.note_l2();
    lift_of(db, img, f)
}

/// Подъём функции `f` без мемо — тело [`vir_low`], общее с транзитным
/// конвейером (`decomp_query::transient`, MEM-1a): L1-запросы, которым нужен
/// Low, строят его здесь и не оставляют мемо L2.
///
/// На входе опрашивает пробу отмены базы (`cancel::poll`, RV-C 7).
pub(crate) fn lift_of<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> LiftedFunc {
    crate::cancel::poll(db);
    let bits = img.parsed(db).bits();
    let dis = disassembler(bits);
    let low =
        lift_function(&PageSource::new(db, img), &dis, cfg(db, img, f), &X86Lifter::new(bits));
    // F30c: x86-проба alloca опускает `esp` на `eax` — сдвиг перед вызовом
    // (`crt_query`); на x64 таблица пуста, и Low тот же.
    vect_analysis::apply_call_sp_effects(low, crate::call_sp_effects(db, img))
}

/// `ret imm` функции `f` по её Low: `imm`, если все её `Return` согласны,
/// `Some(0)` у простого `ret`, `None` — нет `Return` или они расходятся
/// ([`vect_analysis::stack_purge`]).
///
/// L1, и Low строит **транзитно** ([`lift_of`], MEM-1a «L1 не читает L2»):
/// его спрашивают о каждом прямом вызываемом, и через мемо `vir_low` это
/// оставляло бы L2 всех вызываемых до вытеснения.
#[salsa::tracked(returns(copy))]
pub fn stack_purge<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Option<u32> {
    crate::cache::serve::<StackPurge>(db, img, f.entry(db), || purge_of(&lift_of(db, img, f)))
}

/// Снятия аргументов вызываемыми по точкам вызова `f`: адрес `Call` с
/// константной целью из `functions` → [`stack_purge`] цели. Нули не
/// хранятся — таблица без записи и означает «только адрес возврата», и
/// у функции, все вызываемые которой `cdecl`, она пуста, как у x64 вообще.
/// Цель, которой нет среди `functions`, пропускается: у неё нет CFG, и
/// спрашивать её Low значило бы поднимать что попало.
///
/// L1, и Low своей функции строит транзитно ([`lift_of`], MEM-1a «L1 не
/// читает L2»). Это мемо — и **заслон**: `vir_ssa_raw` и транзитный конвейер
/// (`signature`, `call_facts`, `local_facts`, перепись SSA) читают таблицу
/// через него, а не через [`purges_of`] напрямую, — иначе каждый из них
/// зависел бы от `functions` сам, и патч, сдвинувший список функций без
/// смены снятий, пересчитывал бы их по всему образу
/// (`census_patch_test`).
#[salsa::tracked(returns(ref))]
pub fn call_purges<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> ImageHashMap<u64, u32> {
    crate::cache::serve::<CallPurges>(db, img, f.entry(db), || {
        purges_of(db, img, &lift_of(db, img, f))
    })
}

/// Таблица [`call_purges`] по готовому Low `low` — общая с транзитным
/// конвейером (MEM-1a), который строит Low сам.
pub(crate) fn purges_of(db: &dyn Db, img: ImageInput, low: &LiftedFunc) -> ImageHashMap<u64, u32> {
    let found = functions(db, img);
    let mut purges = ImageHashMap::default();
    for (id, op) in low.ir.ops() {
        if op.code != OpCode::Call {
            continue;
        }
        let Some(target) = op.inputs.first().filter(|t| t.space == Space::Const) else { continue };
        // Проба alloca: сдвиг уже в Low (`lift_of`), её `ret` — не `ret N`.
        if found.binary_search(&target.offset).is_err()
            || crate::crt_query::is_sp_shift_target(db, img, target.offset)
        {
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
pub fn vir_ssa_raw<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> &'db Result<SsaFunc, SsaBuildError> {
    crate::l2_memo::vir_ssa_raw(db, img, f)
}

/// Тело [`vir_ssa_raw`].
pub(crate) fn vir_ssa_raw_value<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Result<SsaFunc, SsaBuildError> {
    let _prof = prof_core::profile_scope!("db::vir_ssa_raw", "{:#x}", f.entry(db));
    db.note_l2();
    // CS-3: вызов не портит то, что вызываемый доказанно сохраняет.
    crate::decomp_query::ssa_with_keeps(db, img, f, vir_low(db, img, f), call_purges(db, img, f))
}

/// SSA до проходов по готовым Low и таблице снятий — тело [`vir_ssa_raw`],
/// общее с транзитным конвейером (MEM-1a).
pub(crate) fn ssa_raw_of<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    low: &LiftedFunc,
    purges: &ImageHashMap<u64, u32>,
    keeps: &CallKeeps,
) -> Result<SsaFunc, SsaBuildError> {
    // MEM-1b: бюджет SSA (`call_budget::SSA_OPS_MAX`) — до построения, по
    // размеру Low: функция больше — отказ с числами, как у любого отказа
    // построителя (сигнатура — bottom с `Refusal`, декомпиляция — отказ).
    let ops = low.ir.len();
    if ops > crate::SSA_OPS_MAX {
        return Err(SsaBuildError::TooLarge { ops, limit: crate::SSA_OPS_MAX });
    }
    let layout = X86Lifter::new(img.parsed(db).bits()).layout();
    build_ssa_with_keeps(low, cfg(db, img, f), &layout, purges, keeps)
}

/// SSA функции `f` после проходов (§6): копия [`vir_ssa_raw`] с прогнанными
/// проходами. Карта переименования из `run_passes` здесь никому не нужна.
///
/// Слой L2, `lru` спит до рабочего набора — как у [`vir_low`].
pub fn vir_ssa<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> &'db Result<SsaFunc, SsaBuildError> {
    crate::l2_memo::vir_ssa(db, img, f)
}

/// Тело [`vir_ssa`].
pub(crate) fn vir_ssa_value<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Result<SsaFunc, SsaBuildError> {
    let _prof = prof_core::profile_scope!("db::vir_ssa", "{:#x}", f.entry(db));
    db.note_l2();
    let mut ssa = vir_ssa_raw(db, img, f).clone()?;
    run_passes(&mut ssa);
    Ok(ssa)
}
