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

use vect_analysis::oracle2::ImageMap;
use vect_analysis::{
    Extent, FunctionChunks, LiftedFunc, NoReturnTargets, SsaBuildError, build_ssa_with_keeps,
    discover_functions_cancellable, discover_functions_late, lift_function, recover_cfg_in,
    run_passes,
};
use vect_disasm::Disassembler;
use vect_ir::{CallKeeps, Cfg, ImageHashMap, SsaFunc};
use vect_lift::x86::X86Lifter;

mod noreturn;
mod seeds;

pub(crate) use noreturn::noreturn_compute;
use noreturn::{DbExits, self_terminate};
pub use noreturn::{
    handler_ranges, is_noreturn, noreturn_calls, noreturn_functions, noreturn_slots,
    self_terminate_targets,
};
pub(crate) use seeds::{SeedSets, seed_sets};

use crate::cache::products::{CfgOf, Functions, HoleFunctions};
pub use crate::purge_query::{
    PurgeSites, call_purges, neighbour_conflicts, purge_sites, stack_effect, stack_purge,
};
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
/// ([`limit_of`]), её куски ([`function_chunks`]) и стопы хвостовых
/// вызовов — начала известных функций ([`crate::tail_stop_starts`]).
fn extent_of(db: &dyn Db, img: ImageInput, entry: u64) -> Extent<'_> {
    function_chunks(db, img)
        .extent(entry, limit_of(db, img, entry))
        .tail_calls_at(entry, crate::tail_stop_starts(db, img))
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
        let code = PageSource::new(db, img);
        let exits = DbExits::new(db, img, &code);
        let cancel = crate::cancel::poll(db);
        recover_cfg_in(&code, &dis, entry, extent, &exits, &|| cancel.is_cancelled())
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
    let code = PageSource::new(db, img);
    let exits = NoReturnTargets {
        functions: &[],
        slots: noreturn_slots(db, img),
        self_exit: self_terminate(db, img, &code),
    };
    let cancel = crate::cancel::poll(db);
    recover_cfg_in(&code, &dis, entry, extent, &exits, &|| cancel.is_cancelled())
        .unwrap_or_else(|| crate::cancel::unwind(db))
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
    let low = crate::guard_query::without_guard_calls(db, img, f.entry(db), low);
    // F30c: x86-проба alloca опускает `esp` на `eax` — сдвиг перед вызовом
    // (`crt_query`); на x64 таблица пуста, и Low тот же.
    let low = vect_analysis::apply_call_sp_effects(low, crate::call_sp_effects(db, img));
    let low = crate::x87_query::with_x87_calls(db, img, low);
    crate::crt_query::with_frame_calls(db, img, low)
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
