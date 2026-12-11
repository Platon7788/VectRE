//! Фасад над salsa — единственное место в VectRE, где salsa виден.
//!
//! Ядра (`vect-analysis`, `vect-lift`) — чистые функции от явных входов; здесь
//! каждая становится запросом одной строкой: вытянуть вход, позвать ядро.
//! Апгрейд salsa стоит правки этого крейта и ничего больше (спек §5.3).
//!
//! Что где лежит.
//!
//! *Входы* — два. Разобранный образ ([`ImageInput`], `HIGH`: не меняется
//! никогда) и страницы кода ([`Page`], модуль `pages`) — по одной на каждые
//! [`PAGE`] байт каждой исполняемой секции, с нахлёстом в [`HALO`] байт,
//! чтобы ни одна инструкция не рвалась между страницами. Байты страницы —
//! `CHANGING` (`MEDIUM`) с рождения: это единственный вход, который меняется, и меняет его
//! [`patch`]. Сеттер salsa длительность поля сохраняет, а значение, ставшее
//! менее долговечным, по дате не откатывается, — поэтому длительность
//! выставляется один раз в [`open`], и нигде больше.
//!
//! *Ключ* — [`queries::Function`], интернированный адрес входа: два
//! `Function::new` по одному адресу — одна ручка и один кэш.
//!
//! *Запросы* — [`queries`]: `function_bounds`, `functions`, `cfg`,
//! `vir_low`, `vir_ssa_raw`, `vir_ssa` — по строчке на ядро. Байты они
//! читают через [`PageSource`] — `CodeSource` над страницами, — и всякий
//! `bytes_at` записывает зависимость ровно от одной страницы. Переписи —
//! тоже запросы, но по функции: [`function_census`] и [`ssa_verdict`]
//! несут всё дорогое, а [`census`] и [`ssa_census`] лишь складывают их по
//! `functions`. Поэтому после патча пересчитываются только запросы функций
//! с тронутой страницы, и единица инвалидации де-факто — страница ∩
//! функция: мельче, чем «функция» из архитектурного спека §5.2, но это
//! ровно то, что источник байтов умеет записать честно.
//!
//! Стадия F добавила то, о чём спрашивает MCP-сервер: [`listing`] и
//! [`direct_calls`] — по функции, той же формы; [`call_graph`] — свёртка
//! `direct_calls` по `functions`, как `census`; [`imports`] и [`strings`] —
//! по образу, читают только `ImageInput.parsed` и патчей не замечают.
//! [`find_bytes`] — не запрос (его вход — шаблон), но байты берёт из
//! страниц, и патч ему виден. Стадия B0 добавила [`queries::image_map`] —
//! память образа для оракула 2, тоже по образу и только из
//! `ImageInput.parsed`: `ssa_verdict` кладёт её в обе машины, и функция
//! читает глобалы вместо отказа на первом же.
//!
//! Стадия B1 (задача 3) добавила [`frame`] — кадр функции из `vect-decomp`,
//! запросом по функции: читает только `vir_low`/`vir_ssa` и `bits` образа
//! (через [`abi_of`], не запрос — дешевле, чем кэш); отказ лифтера или
//! построителя SSA — честный `Diagnostic { kind: Refusal, .. }` с
//! `Frame::empty()`, не паника. Оракул кадра (`ворота
//! crates/vect-db/tests/frame_gate.rs`) сверяет его с исполнением SSA на
//! состояниях генератора ([`vect_analysis::oracle2`]) по всему корпусу.
//! Задача 3b добавила [`queries::stack_purge`] и [`queries::call_purges`]:
//! `vir_ssa_raw(f)` строится с таблицей снятий по точкам вызова `f`, и это
//! **единственная межпроцедурная зависимость** базы — SSA функции зависит от
//! Low её прямых вызываемых (`call_purges(f)` → `stack_purge(g)` → Low `g`,
//! с MEM-1a — транзитно, без мемо `vir_low(g)`). Цикла нет и при рекурсии:
//! Low никогда не зависит от вызывающих — только от страниц и CFG самой
//! функции. После патча в теле `g` пересчитывается `stack_purge(g)`, и при
//! равном ответе salsa откатывает дату — `vir_ssa` вызывающих не трогается.
//!
//! Стадия B2 (задача 6) добавила [`high`] — VIR-High функции: `build_high`
//! из SSA, кадра и сигнатур, затем `simplify` (egg) и `vect_deobf::deobf` в
//! `Budget::deterministic(Default)`. Запрос **не цикличный**: он читает
//! [`signature`] (цикличный) и сигнатуры прямых вызываемых, но `high`
//! вызываемых не спрашивает. Отказ лифтера или построителя SSA —
//! `HighFunc::empty()` с `Refusal`, как у [`frame`]. Оракул 2′
//! (`crates/vect-db/tests/high_gate.rs`) сверяет `eval_high` с `run_ssa` по
//! тем же live_out, что оракул 2 (GPRs, xmm, страница, оверлеи; не флаги).
//!
//! Стадия B3 (задача 8) добавила [`structure`] — дерево регионов из High:
//! `build_structure` с SSA и [`PageSource`], бюджет
//! `Budget::deterministic(Default)`. Запрос **не цикличный**: читает
//! [`high`]. Отказ Low/SSA — `Structured::empty()` с `Refusal`; диагностики
//! High и дерева сливаются, `done` ложен, если любой из двух частичный.
//!
//! Стадия B4 добавила [`decompile`] — печать C из дерева: [`vect_decomp::emit_c`]
//! из High, `structure` и `signature`. Запрос **не цикличный** и **не** зовёт
//! `vect-print` (цикл `vect-print` → `vect-db`). Отказ Low/SSA —
//! `Decompiled::empty()` с `Refusal`; диагностики дерева и печати сливаются,
//! `done` ложен, если High или дерево частичны.
//!
//! Стадия C добавила [`types`] — арена типов функции: [`vect_decomp::infer`]
//! по High и, если opener положил sidecar PDB в [`ImageInput::pdb`],
//! [`vect_types::TypeStore::from_pdb`] (PDB побеждает вывод). Цикла нет.
//! Нет PDB — выведенные типы, `done: true`, не ошибка. Битый PDB —
//! `DiagnosticKind::PdbTypes`, печать как без PDB. [`decompile`] передаёт
//! эту арену в [`vect_decomp::emit_c`].
//!
//! Задача 5 добавила [`signature`] — **первый цикличный запрос VectRE**.
//! Сигнатура функции зависит от сигнатур её прямых вызываемых, а рекурсия в
//! графе вызовов замыкает эту зависимость в цикл, поэтому запрос объявлен с
//! неподвижной точкой (`cycle_fn`/`cycle_initial` salsa): голова цикла
//! стартует с `Signature::bottom` и итерируется, пока значение не перестанет
//! меняться. Потолок — `Budget::deterministic(Default).iterations` (32,
//! [`Db::fixpoint_cap`]; ниже — только у базы [`open_with_fixpoint_cap`],
//! чтобы тест дошёл до него) в [`cap_cycle`]: он обязан сработать раньше
//! собственного предела salsa (`MAX_ITERATIONS = 200`), потому что тот не
//! оговорка, а паника. От
//! сигнатур **вызывающих** запрос не зависит намеренно: иначе циклом стало
//! бы каждое ребро графа, а одним fixpoint'ом — вся компонента связности;
//! свидетельство вызывающих берётся из их SSA и кадров (`caller_site`),
//! которые от сигнатур не зависят вовсе. Сам потолок — не на глаз:
//! [`Database::take_iterations`] считает события `WillIterateCycle` (тот же
//! счётчик, что `Cycle::iteration()`), и по всему корпусу плюс `notepad.exe`
//! и `kernel32.dll` наибольшая итерация — 2 при потолке 32. Событий нет у
//! цикла, сошедшегося с первого прохода, поэтому счётчик — нижняя граница;
//! для потолка этого и довольно.
//!
//! *Оракул* — [`oracle`]: патчит байт, считает пересчёты по событиям
//! `WillExecute` ([`Database::take_executed`]) и сверяет живую базу с базой
//! без единого мемо. `vectre incremental` печатает это числом; ворота
//! `tests/incremental_gate.rs` требуют нуля расхождений на пяти образах.
//!
//! Правило, на котором всё держится: **ядра базу не видят**. Ядра
//! (`vect-analysis`, `vect-lift`) получают `&dyn CodeSource` и структуры,
//! никогда `&dyn Db`, — и потому `rayon` допустим только внутри листового
//! ядра, которое не зовёт обратно ни один запрос; `rayon` *вокруг* запросов
//! (или запрос изнутри `rayon`) — это взаимная блокировка на замках базы,
//! которая найдётся через полгода на чужой машине (архитектурный спек §5.5).
//! Ни одно ядро сейчас `rayon` не использует; правило записано на будущее.

#![forbid(unsafe_code)]

// Не `census`/`ssa_census`: `#[salsa::tracked]` заводит под именем запроса
// и тип, и модуль с тем же именем рядом с `pub use` не уживается (E0255).
mod c_names_query;
pub mod cache;
mod call_budget;
mod calls_query;
mod cancel;
mod census_query;
mod class_query;
mod class_rows;
mod crt_query;
mod data_map_query;
mod data_query;
mod decomp_query;
mod diag_groups;
mod exception_query;
mod facts_query;
mod find;
mod fingerprint_query;
mod frame_names;
mod guard_query;
mod heaps_query;
mod hole_scan;
mod iat_query;
mod iat_slots;
mod image_query;
mod import_purge;
mod import_sig;
mod l2_memo;
mod layout_query;
mod listing_query;
mod module_pdb_query;
mod name_forms;
mod names_query;
mod objects_query;
pub mod oracle;
mod outside_query;
mod pages;
mod pdb_query;
mod perf_facts;
mod plausibility;
mod purge_query;
pub mod queries;
mod receivers_query;
pub mod reclaim;
mod region_code;
mod search;
pub mod slot;
mod ssa_census_query;
pub(crate) mod strings_query;
mod summary_query;
mod tail_stops;
mod vtable_rows;
mod warm;
mod working_set;
mod x87_query;

pub use c_names_query::c_data_names;
pub use cache::{
    ANALYZER_BUILD, Cache, CacheState, CacheStatus, CasState, CheckReport, PRODUCTS, ProductStats,
    cache_status, default_cache_cap, enable_cache, flush_cache, open_cache, run_deferred_checks,
};
pub use call_budget::{
    CALLERS_MAX, CLOSURE_MAX, DEPTH_BAND, SCC_MAX, SSA_OPS_MAX, SccMap, SccOf, call_sccs,
    depth_band,
};
pub use calls_query::{CallGraph, call_graph, call_sites, direct_calls, jump_callers, jump_sites};
pub use cancel::{QueryStop, job_cancel, job_flag, unwind_cancelled};
pub use census_query::{BlockCensus, Census, FunctionCensus, Tally, census, function_census};
pub use class_query::{
    ModuleTypes, class_key_hex, module_types, module_types_answer, type_diagnostics, types_near,
    virtual_call, virtual_slot,
};
pub use class_rows::{ClassRow, ClassSource, class_rows};
pub use crt_query::{CrtFacts, CrtShift, call_sp_effects, crt_facts, crt_helpers, crt_noreturn};
pub use data_map_query::{
    DataTypeRow, DataTypes, PROOFS_SHOWN, data_map_diagnostics, data_types_near, dump_module_set,
    module_data_types, proof_kind,
};
pub use data_query::{
    DataRef, DataRefKind, DataRefs, STRING_LABEL_MAX, data_refs, demangle, function_data_refs,
    listing_string_labels, sized_prefix, string_label, string_labels,
};
pub use decomp_query::{
    CallFacts, FrameFacts, LocalFacts, REFUSALS_SHOWN, abi_of, call_facts, callee_reads,
    caller_sites, cap_cycle, cycle_capped, decompile, decompile_with_names, frame, frame_facts,
    high, local_facts, local_signature, local_summary, mark_capped, observe_decompiled_types,
    signature, structure, summary, transient_divergence, types,
};
pub use diag_groups::{
    DiagCounts, DiagGroup, DiagLevel, diagnostic_counts, diagnostic_level, group_diagnostics,
    image_diagnostic_groups,
};
pub use exception_query::{
    BookkeepingGap, CatchPartial, CatchVerdict, CleanupRefusal, EhRefusal, EhStates, EhSummary,
    ExitKind, OnUnwind, RecordDisjoint, RecordPlace, RegistrationFault, RegistrationForm, Slot,
    ThrowPoints, UnwindArg, UnwindCallThis, UnwindRefusal, UnwindStep, UnwindTarget, UnwindThis,
    catch_never_returns, cleanup_certificate, eh_states, eh_summary,
};
pub use facts_query::{discovery_facts, function_map, map_seeds};
pub use find::{FindScan, MAX_FIND_HITS, Pattern, PatternError, find_bytes, find_bytes_scan};
pub use fingerprint_query::{FunctionFingerprint, fingerprints};
pub use frame_names::{
    FrameOperand, FrameRefs, FrameVar, FramedKind, FramedTok, StackOperand, frame_named,
    frame_refs, nasm_number,
};
pub use heaps_query::dump_heaps;
pub use iat_query::{
    IatIndex, IatName, IatSource, IatUnnamed, function_slot_names, iat_index, iat_name,
};
pub use iat_slots::{IatRow, IatSites, IatTable, iat_table};
pub use image_query::{Import, imports};
pub use objects_query::{
    CLASSES_SHOWN, CensusClass, CensusSummary, ObjectCensus, census_text, object_census, summarize,
};
pub use receivers_query::{
    Evidence, RECEIVERS_SHOWN, Receiver, Receivers, receivers, receivers_text,
};
// An import's declaration by its name: the static table the analyses read
// (the return-proof oracles read it as their input too).
pub use import_sig::{import_signature, variadic_fixed_words};
pub use layout_query::{
    LayoutItem, LayoutItems, LayoutKind, ModuleBase, SectionSpan, code_relocations,
    data_pointer_refs, image_diagnostics, layout_near, module_base_of, module_layout,
    module_rva_refs, pointer_relocations, rva_refs_near, section_at, section_index,
    seed_diagnostics, unwind_infos,
};
pub use listing_query::{Insn, Listing, ListingBlock, listing, listing_in, listing_in_cfg};
/// SYM-1: скачивание PDB модулей Windows (бинари включают при запуске).
pub use module_pdb_query::attach_dump_symbols;
pub use name_forms::{
    NameDisplay, NameForms, SymbolClass, any_form, c_name, export_names_data, looks_mangled,
    name_forms, shown_name, symbol_class,
};
pub use names_query::{
    FoldedNames, RdexNames, export_names, fold_names, folded_function_name, import_slot_names,
    pdb_names, plain_function_name, plain_function_names, rdex_names,
};
pub use outside_query::{Outside, neighbour_names, outside, outside_noreturn};
pub use pages::{HALO, PAGE, Page, PageBytes, PageMap, PageSource, PatchError, patch};
pub use pdb_query::{
    PdbStatus, open_path_with_sidecar, pdb_function_symbols, pdb_status, sidecar_pdb_for_image,
    validate_pdb,
};
pub use perf_facts::{FunctionSource, discovery_sources, function_sources, open_stats};
pub use plausibility::{
    MID_MIN, RARE_MIN, RegionEvidence, RegionPolicy, RegionVerdict, excluded_function_count,
    excluded_region, region_plausibility,
};
pub use search::{
    HitKind, MAX_HITS, SearchError, SearchHit, SearchMode, SearchOptions, SearchQuery, search,
    search_bounded, search_with,
};
pub use strings_query::{
    FoundString, MIN_LEN, StringKind, all_strings, listing_strings, referenced_strings,
    string_at_reference, strings, strings_with_refs,
};
pub use tail_stops::{is_tail_stop, tail_stop_starts};
/// Версия обнаружения для штампа индекса функций (F10).
pub use vect_analysis::DISCOVERY_ANALYZER;
pub use vect_symsrv::{SERVER_ENV as SYMBOL_SERVER_ENV, set_symbol_download, symbol_download};
pub use vtable_rows::{VtableRow, VtableSlot, VtableSource, rdex_word, vtable_rows};
// Прогресс discovery для UI-heartbeat (`vect-ui`): чтобы `vect-ui` не тянул
// `vect-analysis` напрямую, реэкспортируем через тот же слой, что даёт
// `functions_of` и `PageSource`.
pub use ssa_census_query::{
    Comparison, SsaCensus, SsaVerdict, call_merge_liveness_holds, clamp_states, max_states,
    render_ssa, ssa_census, ssa_verdict,
};
pub use summary_query::{FunctionSummary, function_summary};
pub use vect_analysis::{DiscoveryProgress, clear_progress, discovery_stage, install_progress};
/// CFG функции (`queries::cfg`, `queries::local_cfg`) — потребителям без
/// своей зависимости от `vect-ir`.
pub use vect_ir::Cfg;
pub use warm::{ANALYSIS_STACK, WarmStep, warm_closure, warm_signatures, warm_step};
pub use working_set::INTERACTIVE_WORKING_SET;

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use vect_image::Image;

/// Длительность входов, которые меняются за сеанс: байты страниц
/// ([`patch`]) и [`ImageInput::user_seeds`]. Выставляется при создании и
/// больше не трогается (сеттер salsa длительность поля сохраняет).
///
/// **`MEDIUM`, а не `LOW` (RV-C 5).** salsa открывает ревизию не только на
/// записи: счётчик отмен у неё `u8`, и каждое 256-е исключительное обращение
/// к базе — вытеснение L2 ([`Database::try_evict_l2`]) в том числе —
/// открывает новую, поднимая дату только `LOW`. Будь меняющиеся входы `LOW`,
/// после такой ревизии каждое мемо, читавшее страницы или семена
/// (`functions`, `cfg`, `data_refs`, …), проверялось бы глубоко, по всем
/// зависимостям, — периодическая остановка прокрутки большого образа
/// (combase: чанк 175 мс при медиане 10 мс). `LOW` в базе не остаётся ни у
/// одного входа, поэтому такая ревизия ничего не меняет: мемо проверяются за
/// O(1) по длительности. Настоящая запись (патч, семя) поднимает и `LOW`, и
/// `MEDIUM` — для неё разницы нет.
pub(crate) const CHANGING: salsa::Durability = salsa::Durability::MEDIUM;

/// Разобранный образ — вход, а не запрос: он не меняется, и хранить его
/// как `Arc` в поле входа дешевле, чем как результат запроса (спек §4.2).
/// Длительность `HIGH` — выставляется в [`open`].
///
/// [`Self::pdb`] — байты sidecar `{path}.pdb`, если opener их нашёл; нет
/// файла — `None`, и [`types`] выводит по High. Битый PDB — не здесь:
/// разбор TPI в запросе, диагностика `PdbTypes`.
#[salsa::input]
pub struct ImageInput {
    #[returns(ref)]
    pub parsed: Arc<Image>,
    #[returns(ref)]
    pub pdb: Option<Arc<[u8]>>,
    /// B9b: пользовательские семена «Make function here» (P в IDA).
    /// Дополнительные адреса, которые дискавер обязан считать началами
    /// функций — даже если ни одна автосемя (`entry`, экспорты, C3
    /// таблицы загрузчика, `.pdata`) на них не указывает.
    ///
    /// Длительность `CHANGING`: единственный вход, который меняется во время
    /// сессии (кроме `Page::bytes`). Пустой `Arc<[u64]>` — умолчание для
    /// свежего PE без открытого `.vectre`. При открытии проекта воркер
    /// заполняет из `Project::user_functions_of_image`; при клике «Make
    /// function» — расширяет.
    #[returns(ref)]
    pub user_seeds: Arc<[u64]>,
    /// MEM-1b: решения пользователя об областях кода (`auto | include |
    /// exclude` по началу области, [`plausibility`]) — длительность
    /// `CHANGING`, как у семян; UI хранит их в проекте.
    #[returns(ref)]
    pub region_policy: Arc<[(u64, RegionPolicy)]>,
    /// CAS-1: эпоха кэша производного анализа (`cache`) — хеш всего, от
    /// чего зависят ответы продуктов; `None` — кэш не служит (не включён,
    /// байты пропатчены). Длительность `CHANGING`; ставит только фасад
    /// (`enable_cache`, сеттеры семян и областей, `patch`).
    #[returns(copy)]
    pub cache_epoch: Option<[u8; 32]>,
    /// The code has diverged from the immutable PE used by rdex certificates.
    #[returns(copy)]
    pub(crate) code_patched: bool,
}

/// База, какой её видят запросы: salsa плюс карта страниц.
#[salsa::db]
pub trait Db: salsa::Database {
    /// Карта `start → Page`. Поле базы, а не запрос: страницы не меняют
    /// адресов, меняются только их байты.
    ///
    /// Карта — на базу, то есть на один образ; ключом по [`ImageInput`] она
    /// станет в стадии D. Сегодня [`PageSource`] берёт `img` только ради
    /// `is_executable`, а байты — отсюда, какой бы `img` ни был передан.
    fn pages(&self) -> &PageMap;

    /// Проба отмены для долгой двери rdex из запроса (R8, модуль `cancel`):
    /// флаг задания потока, локальная отмена salsa, ожидающая запись.
    /// Раскручивает запрос сразу, если ревизия уже отменена.
    fn rdex_cancel(&self) -> vect_image::Cancel;

    /// Запрос слоя L2 конвейера декомпиляции исполняется (BD-11,
    /// `working_set`): его значение займёт память до следующего вытеснения.
    /// Счётчик — [`Database::l2_pending`]; вытеснять, когда L2 не
    /// исполнялся, нечего (RV-C 5).
    fn note_l2(&self);

    /// CAS-1: состояние кэша производного анализа базы (общее у клонов).
    fn cas(&self) -> &cache::CasState;

    /// Потолок итераций неподвижной точки по графу вызовов — его сравнивает
    /// [`cap_cycle`] в `signature` и `summary`: [`default_fixpoint_cap`] у
    /// каждой базы, кроме открытой [`open_with_fixpoint_cap`].
    fn fixpoint_cap(&self) -> u32;
}

/// Потолок итераций неподвижной точки по умолчанию —
/// `Budget::deterministic(Default).iterations` (32).
#[must_use]
pub fn default_fixpoint_cap() -> u32 {
    vect_decomp::Budget::deterministic(vect_decomp::Profile::Default).iterations
}

/// Единственная реализация [`Db`]. `Clone` — снимок для другого потока:
/// salsa делит хранилище между клонами.
///
/// Правило, которого тип не выражает: [`patch`] требует `&mut Database`, а
/// под ним — `zalsa_mut` salsa, который **блокируется, пока жив хоть один
/// другой клон**, отменяя его запросы; клон, удержанный в том же потоке через
/// `patch`, — взаимная блокировка, и компилируется она без единого замечания.
/// Снимок живёт в своём потоке и отпускается до патча.
#[salsa::db]
#[derive(Clone)]
pub struct Database {
    storage: salsa::Storage<Self>,
    pages: Arc<PageMap>,
    /// Телеметрия исполнений — общая для всех клонов (см. [`Telemetry`]).
    telemetry: Arc<Telemetry>,
    /// Счётчик записей, ждущих отмены клонов (R8, [`cancel::Writes`]) —
    /// общий для всех клонов; его видит проба дверей rdex.
    writes: Arc<cancel::Writes>,
    /// Ручка на каждый клон (BD-11): `strong_count` — сколько клонов базы
    /// живо, [`Database::handles`]. Без него «можно ли вытеснять, не ожидая
    /// и не отменяя чужих» не спросить: счётчик клонов salsa закрыт.
    handles: Arc<()>,
    /// Сколько исполнений запросов L2 было с последнего вытеснения —
    /// общее у всех клонов ([`Database::l2_pending`]).
    l2_pending: Arc<AtomicUsize>,
    /// CAS-1: кэш производного анализа образа — общий у всех клонов.
    cas: Arc<cache::CasState>,
    /// [`Db::fixpoint_cap`]: задан при создании базы и не меняется — salsa
    /// не следит за полями базы, и смена после первого запроса оставила бы
    /// мемо, посчитанные под прежним потолком.
    fixpoint_cap: u32,
}

/// Сколько записей держит каждый буфер телеметрии, пока его не забрали.
/// Оракул и ворота забирают буфер перед каждым замером, MCP — после каждого
/// чтения; тот, кто не забирает никогда (UI, CLI), упирается в предел, а не
/// растит память весь сеанс. Переполнение считается ([`Database::telemetry_dropped`]).
pub const TELEMETRY_CAP: usize = 1 << 18;

/// Телеметрия исполнений.
///
/// `executed` — имена запросов, которые исполнялись (событие `WillExecute`),
/// — счётчик пересчётов для оракула кэша: то, что делает инкрементальность
/// числом, а не впечатлением. `iterations` — итерации неподвижной точки
/// (событие `WillIterateCycle`): `(имя головы цикла, номер итерации)`, тот же
/// счётчик, что salsa отдаёт `Cycle::iteration()` в `cycle_fn`, — ровно то
/// число, с которым [`cap_cycle`] сравнивает потолок.
///
/// Включена по умолчанию (ворота и оракул на неё опираются); кому она не
/// нужна — [`Database::set_telemetry`]`(false)`: тогда событие не стоит ни
/// замка, ни аллокации. Включённая — ограничена [`TELEMETRY_CAP`].
#[derive(Default)]
struct Telemetry {
    disabled: AtomicBool,
    dropped: AtomicUsize,
    executed: Mutex<Vec<String>>,
    iterations: Mutex<Vec<(String, u32)>>,
    /// Сколько мемо salsa признала годными (`DidValidateMemoizedValue`) —
    /// и по быстрой проверке длительности, и по глубокой, по зависимостям.
    validated: AtomicUsize,
}

impl Telemetry {
    fn push<T>(&self, buf: &Mutex<Vec<T>>, make: impl FnOnce() -> T) {
        if self.disabled.load(Ordering::Relaxed) {
            return;
        }
        let mut g = buf.lock().unwrap_or_else(PoisonError::into_inner);
        if g.len() >= TELEMETRY_CAP {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        g.push(make());
    }
}

#[salsa::db]
impl salsa::Database for Database {}

#[salsa::db]
impl Db for Database {
    fn pages(&self) -> &PageMap {
        &self.pages
    }

    fn rdex_cancel(&self) -> vect_image::Cancel {
        cancel::probe_for(self, &self.writes)
    }

    fn note_l2(&self) {
        self.l2_pending.fetch_add(1, Ordering::Relaxed);
    }

    fn cas(&self) -> &cache::CasState {
        &self.cas
    }

    fn fixpoint_cap(&self) -> u32 {
        self.fixpoint_cap
    }
}

impl Database {
    /// Отдать и очистить имена исполнявшихся запросов — в порядке исполнения,
    /// в виде `имя(Id(n))`, как их печатает `salsa::DatabaseKeyIndex`.
    pub fn take_executed(&self) -> Vec<String> {
        std::mem::take(&mut *self.telemetry.executed.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Включить / выключить сбор телеметрии ([`Self::take_executed`],
    /// [`Self::take_iterations`]) — для всех клонов этой базы. Выключение
    /// очищает буферы.
    pub fn set_telemetry(&self, enabled: bool) {
        self.telemetry.disabled.store(!enabled, Ordering::Relaxed);
        if !enabled {
            self.take_executed();
            self.take_iterations();
            self.take_validated();
        }
    }

    /// Сколько событий телеметрии не записано: буфер был полон
    /// ([`TELEMETRY_CAP`]).
    pub fn telemetry_dropped(&self) -> usize {
        self.telemetry.dropped.load(Ordering::Relaxed)
    }

    /// Отдать и очистить итерации неподвижной точки — `(имя головы цикла,
    /// номер итерации)` в порядке событий.
    ///
    /// **Это нижняя граница, а не перепись циклов.** salsa шлёт
    /// `WillIterateCycle` перед тем, как крутить цикл ещё раз; цикл,
    /// сошедшийся с первого прохода (новое значение равно начальному), не
    /// даёт ни одного события. Поэтому пустой ответ значит «ни один цикл не
    /// потребовал второго прохода», а не «циклов не было», и число разных
    /// имён — это «сколько голов крутилось повторно», а не «сколько их
    /// всего». Для потолка важна ровно нижняя граница сверху: наибольший
    /// номер, которого достигала итерация.
    pub fn take_iterations(&self) -> Vec<(String, u32)> {
        std::mem::take(
            &mut *self.telemetry.iterations.lock().unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Отдать и обнулить число мемо, которые salsa признала годными без
    /// пересчёта, — по быстрой проверке длительности (одно мемо на вызов) или
    /// глубокой, по всем зависимостям (каждое проверенное мемо). После
    /// ревизии, не тронувшей входов, вызов, глубоко перепроверяющий
    /// discovery, даёт тысячи, быстрый — единицы.
    pub fn take_validated(&self) -> usize {
        self.telemetry.validated.swap(0, Ordering::Relaxed)
    }

    /// Сколько раз salsa брала исключительный доступ к базе (запись,
    /// вытеснение, смена ёмкости `lru`) — событие `DidSetCancellationFlag`.
    /// Каждое 256-е открывает новую ревизию (счётчик отмен salsa — `u8`),
    /// поэтому «обращений нет» значит и «ревизий нет».
    #[must_use]
    pub fn exclusive_accesses(&self) -> u64 {
        self.writes.seen()
    }
}

/// Выполнить `f`; если salsa отменила запрос (снимок пережил [`patch`] в
/// другом клоне базы), вернуть `None` — вызывающий берёт новый снимок и
/// повторяет. Настоящая паника проходит насквозь.
///
/// Единственное место, знающее, что отмена salsa — это `resume_unwind` с
/// `salsa::Cancelled` в грузе: `Cancelled::catch` ловит ровно её и
/// перебрасывает всё остальное. `AssertUnwindSafe` честен: после отмены
/// ничего из захваченного не читается, а после настоящей паники `catch`
/// разматывает стек дальше.
///
/// `PropagatedPanic` — тоже `None`, и это не упущение: salsa отдаёт его
/// ждущему потоку, когда поток-владелец запроса размотался, **в том числе
/// по отмене патчем** (отмена — это `resume_unwind`). Отличить «владельца
/// отменили» от «владелец упал» здесь нельзя, а повтор различает сам: на
/// следующей попытке мемо нет, запрос исполняет уже этот поток, и настоящая
/// паника приходит настоящей паникой (у сервера — `ReadError::Panicked`),
/// а не отменой. Ворота конкуренции MCP (`workspace_test`) держатся на
/// этом: считать `PropagatedPanic` паникой значило бы ронять читателей,
/// чей сосед просто был отменён патчем.
pub fn catch_cancelled<T>(f: impl FnOnce() -> T) -> Option<T> {
    salsa::Cancelled::catch(std::panic::AssertUnwindSafe(f)).ok()
}

/// Ждёт ли запись (патч, seed'ы) снимок `db`: флаг ревизии salsa поднят, и
/// первый же запрос на этом снимке раскрутится отменой. Не блокирует и не
/// раскручивает сам.
pub fn write_pending(db: &Database) -> bool {
    use salsa::Database as _;
    catch_cancelled(|| db.unwind_if_revision_cancelled()).is_none()
}

/// Ошибка открытия. `transparent`: текст — ровно текст `vect_image::ImageError`
/// («not a usable PE image: …»), как печатал `vectre` до базы; своего
/// префикса у этого слоя нет — он бы удвоил чужой.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error(transparent)]
    NotAPe(#[from] vect_image::ImageError),
    /// Исполняемая секция объявлена за пределами данных образа: страницы
    /// кода из неё не нарезать. Битый образ — ошибка, не паника.
    #[error("not a usable image: executable section at {0:#x} lies outside the image data")]
    SectionOutsideImage(u64),
}

impl OpenError {
    /// Открытие остановила проба отмены ([`open_path_with`]), а не образ.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        matches!(self, OpenError::NotAPe(vect_image::ImageError::Cancelled))
    }
}

/// Байты sidecar `{path}.pdb`, если файл читается. Нет файла — `None`,
/// не ошибка: [`types`] тогда выводит по High.
pub fn sidecar_pdb(path: impl AsRef<Path>) -> Option<Vec<u8>> {
    let pdb = path.as_ref().with_extension("pdb");
    vect_perf::recorded_path::read_own(&pdb).ok()
}

/// Открыть образ: разобрать PE, завести базу, нарезать исполняемые секции на
/// страницы. PDB нет — [`types`] выведет по High.
///
/// Длительности — при создании и навсегда, потому что сеттер salsa
/// длительность поля сохраняет: `ImageInput.parsed` — `HIGH` (образ не
/// меняется; `function_bounds` зависит только от него и после патча даже не
/// проверяется по зависимостям); `Page::start`/`end` — `HIGH` (адреса
/// страниц не меняются); `Page::bytes` — `CHANGING`: это единственный вход, который
/// меняется ([`patch`]), и начни он как `HIGH`, первый патч страницы понизил
/// бы его, а значение, ставшее менее долговечным, salsa по дате не
/// откатывает — все читатели страницы пересчитали бы всё один раз.
pub fn open(file: &[u8]) -> Result<(Database, ImageInput), OpenError> {
    open_with_pdb(file, None)
}

/// Открыть образ и, если даны, положить байты PDB во вход. Разбор TPI —
/// в [`types`], не здесь: битый файл станет диагностикой, не `OpenError`.
pub fn open_with_pdb(file: &[u8], pdb: Option<&[u8]>) -> Result<(Database, ImageInput), OpenError> {
    build_database(Arc::new(Image::open(file)?), pdb, default_fixpoint_cap())
}

/// [`open`] с потолком неподвижной точки `cap` ([`Db::fixpoint_cap`]) вместо
/// [`default_fixpoint_cap`] — чтобы потолок срабатывал на образе в
/// несколько функций: корпус до него не доходит (наибольшая итерация 2 при
/// 32), и без этого пометку потолка (`mark_capped` в `signature` и
/// `summary`) не проверить ничем, кроме игрушечного кольца запросов.
///
/// Кэш производного анализа у такой базы не служит ([`enable_cache`] —
/// [`CacheState::Unavailable`]): его ответы — ответы потолка по умолчанию,
/// и ответ под другим потолком в него не пишется.
pub fn open_with_fixpoint_cap(file: &[u8], cap: u32) -> Result<(Database, ImageInput), OpenError> {
    build_database(Arc::new(Image::open(file)?), None, cap)
}

/// То же по пути. Дампу путь необходим: rdex отображает файл, а не читает
/// байты (`Image::open_path`); PE через путь — `fs::read` внутри.
pub fn open_path(path: &Path) -> Result<(Database, ImageInput), OpenError> {
    open_path_with_pdb(path, None)
}

pub fn open_path_with_pdb(
    path: &Path,
    pdb: Option<&[u8]>,
) -> Result<(Database, ImageInput), OpenError> {
    open_path_with(path, pdb, &vect_image::Cancel::none())
}

/// [`open_path_with_pdb`], которое можно остановить (R8): разбор образа
/// идёт с пробой `cancel` ([`Image::open_path_with`]; обычно
/// [`job_cancel`] — флаг задания потока). Отмена —
/// [`OpenError::is_cancelled`]; базы нет.
pub fn open_path_with(
    path: &Path,
    pdb: Option<&[u8]>,
    cancel: &vect_image::Cancel,
) -> Result<(Database, ImageInput), OpenError> {
    let _prof = prof_core::profile_scope!("db::open_path", "{}", path.display());
    build_database(Arc::new(Image::open_path_with(path, cancel)?), pdb, default_fixpoint_cap())
}

/// B9b: обновить `user_seeds` образа — обёртка над salsa-сеттером, чтобы
/// вызывающему (vect-ui) не тащить `salsa::Setter` в свои use-декларации.
/// Сеттер сохраняет прежнюю длительность поля (`CHANGING`, см. `build_database`),
/// поэтому патчить её при каждом вызове не нужно. `db: &mut Database` —
/// исключительная ссылка на storage; поднимается через `spawn_blocking` /
/// `opened.lock()`, как обычный salsa-mutation в этом проекте.
pub fn set_user_seeds(db: &mut Database, img: ImageInput, seeds: Arc<[u64]>) {
    use salsa::Setter as _;
    img.set_user_seeds(db).to(seeds);
    // CAS-1: другие семена — другая эпоха.
    cache::refresh_epoch(db, img);
}

/// MEM-1b: решения пользователя об областях кода (`(начало области,
/// решение)`) — во вход базы; то же множество — ничего не пишет.
pub fn set_region_policy(db: &mut Database, img: ImageInput, policy: Arc<[(u64, RegionPolicy)]>) {
    use salsa::Setter as _;
    if img.region_policy(db)[..] != policy[..] {
        img.set_region_policy(db).to(policy);
        // CAS-1: другие решения об областях — другая эпоха.
        cache::refresh_epoch(db, img);
    }
}

fn build_database(
    image: Arc<Image>,
    pdb: Option<&[u8]>,
    fixpoint_cap: u32,
) -> Result<(Database, ImageInput), OpenError> {
    let _prof = prof_core::profile_scope!("db::build_database", category = "db");
    let telemetry: Arc<Telemetry> = Default::default();
    let writes: Arc<cancel::Writes> = Default::default();
    let storage = salsa::Storage::new(Some(Box::new({
        let telemetry = telemetry.clone();
        let writes = writes.clone();
        move |event: salsa::Event| match event.kind {
            // R8: пишущий клон поднял флаг ревизии и ждёт остальных —
            // двери rdex в их запросах должны остановиться (`cancel`).
            salsa::EventKind::DidSetCancellationFlag => writes.bump(),
            // Вход в запрос: поднятая остановка потока не теряется сбросом
            // токена salsa между запросами (`cancel::recheck_current`).
            salsa::EventKind::WillCheckCancellation => cancel::recheck_current(),
            // `Debug` ключа печатает `имя(Id(n))`: salsa подключает базу
            // к потоку на время исполнения запроса, и имя ингредиента
            // доступно. Без подключённой базы печатались бы голые индексы.
            salsa::EventKind::WillExecute { database_key } => {
                telemetry.push(&telemetry.executed, || format!("{database_key:?}"));
            }
            salsa::EventKind::DidValidateMemoizedValue { .. } => {
                if !telemetry.disabled.load(Ordering::Relaxed) {
                    telemetry.validated.fetch_add(1, Ordering::Relaxed);
                }
            }
            salsa::EventKind::WillIterateCycle { database_key, iteration } => {
                telemetry.push(&telemetry.iterations, || {
                    (format!("{database_key:?}"), u32::from(iteration))
                });
            }
            _ => {}
        }
    })));
    let mut db = Database {
        storage,
        pages: Arc::new(PageMap::default()),
        telemetry,
        writes,
        handles: Arc::new(()),
        l2_pending: Arc::default(),
        cas: Arc::default(),
        fixpoint_cap,
    };
    // Одна копия: срез → `Arc<[u8]>` (не `to_vec` и ещё раз в `Arc`).
    let pdb = pdb.map(Arc::<[u8]>::from);
    // B9b: пустой user_seeds на старт — реальные P-семена придут через
    // set_user_seeds после чтения `.vectre` или на клик «Make function».
    let user_seeds: Arc<[u64]> = Arc::new([]);
    let img = ImageInput::builder(image.clone(), pdb, user_seeds, Arc::new([]), None, false)
        .parsed_durability(salsa::Durability::HIGH)
        .pdb_durability(salsa::Durability::HIGH)
        // user_seeds и region_policy — меняющиеся входы ImageInput;
        // CHANGING — так же, как `Page::bytes`, чтобы их запись не понижала
        // долговечность остальных полей.
        .user_seeds_durability(CHANGING)
        .region_policy_durability(CHANGING)
        .cache_epoch_durability(CHANGING)
        .code_patched_durability(CHANGING)
        .new(&db);
    db.cas.set_image(img);
    db.pages = Arc::new(PageMap::build(&db, &image)?);
    Ok((db, img))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Запрос-заглушка: единственное, что здесь проверяется, — имя, под
    /// которым он попадает в `executed`.
    #[salsa::tracked(returns(copy))]
    fn parsed_bits(db: &dyn Db, img: ImageInput) -> u32 {
        img.parsed(db).bits()
    }

    fn any_pe() -> Option<Vec<u8>> {
        let p = r"C:\Windows\System32\notepad.exe";
        vect_image::test_input::present(p).then(|| std::fs::read(p).unwrap())
    }

    #[test]
    fn executed_queries_are_recorded_by_name_and_taken_once() {
        let Some(file) = any_pe() else { return };
        let (db, img) = open(&file).unwrap();
        assert!(db.take_executed().is_empty());
        let bits = parsed_bits(&db, img);
        assert!(bits == 32 || bits == 64);
        let names = db.take_executed();
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(names[0].starts_with("parsed_bits("), "{names:?}");
        // Второй вызов — из кэша: событий нет, и буфер уже пуст.
        parsed_bits(&db, img);
        assert!(db.take_executed().is_empty());
    }
}
