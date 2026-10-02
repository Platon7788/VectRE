//! Рабочий поток: открытие образа и salsa-запросы `functions` / listing /
//! decompile / `call_gaph` / поиск.
//!
//! UI-поток этот модуль не зовёт синхронно — только шлёт `Job` и забирает
//! `Msg`. После каждой `Msg` вызывается `wake`, чтобы поднять
//! `ControlFlow::Wait`. Overlay в salsa не пишется: карта имён — аргумент
//! свёртки, ключ overlay — RVA (`addr - image_base`).

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
#[cfg(test)]
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use vect_db::queries::{Function, cfg as cfg_of, functions as functions_of};
use vect_db::{
    CallGraph, Database, ImageInput, Listing, SearchMode, SearchQuery, StringKind, abi_of,
    call_graph, data_refs, decompile_with_names, frame_facts, listing, search_with as search_db,
    set_user_seeds, signature, strings as strings_of,
};
use vect_decomp::abi::{Abi, Convention};
use vect_decomp::signature::{Confidence, ParamLoc, ValueKind};
use vect_print::decompile_text;
#[cfg(test)]
use vect_project::ImageKind;
use vect_project::Project;

#[cfg(test)]
use egui_listing::LineKind;
use egui_listing::{Line, Xref, XrefKind};
use vect_disasm::Flow;

use crate::analysis::{AnalysisPhase, AnalysisTask};

#[cfg(test)]
mod agent_test;
#[cfg(test)]
mod barrier_test;
#[cfg(test)]
mod exit_tests;
#[cfg(test)]
mod names_parity_test;
mod perf;
mod seeds;
mod slots;
#[cfg(test)]
mod tests;
use crate::chunk_build::{ChunkCtx, OVERFLOW, walk_chunk};
use crate::data_items::DataIndex;
use crate::line_build::{self, NameCtx, hex_bytes};
use crate::listing_doc::{ChunkArrow, DocSection, ListingDoc};
use crate::project_writer::{ProjectWriter, Session, WriterHandle};
use crate::sample_probe::SampleProbe;
#[cfg(test)]
use crate::view::SCRATCH_IMAGE_ID;
use crate::view::{
    CSpan, CfgBlock, ExportRow, FunctionRow, FunctionSnapshot, ImageTab, ImportRow, ListingInsn,
    LocalTypeKind, SearchHit, StrRow, TypeRow, XrefRow, rva_of, scratch_image_id,
};
pub use seeds::SeedsOutcome;
use slots::{L2Upkeep, Slots};

/// Stack of every vect-ui background thread that runs analysis: the pool
/// workers and the project writer.
///
/// Rust's default for spawned threads is 2 MiB (or `RUST_MIN_STACK`). The
/// decompiler, structurer and printer recurse over expression and region
/// nesting; a deep-but-legal function (512 nested levels) takes ~1.3 MB in a
/// debug build, uncomfortably close to that default, and a stack overflow is
/// an abort of the whole app, not a caught panic. 8 MiB matches the Linux
/// main-thread default and gives headroom several times over. It is address
/// space, committed only as touched, so eight idle workers cost nothing.
pub(crate) const WORKER_STACK_SIZE: usize = 8 * 1024 * 1024;

/// `thread::Builder` for an analysis thread: named, [`WORKER_STACK_SIZE`].
pub(crate) fn analysis_thread(name: impl Into<String>) -> thread::Builder {
    thread::Builder::new().name(name.into()).stack_size(WORKER_STACK_SIZE)
}

pub struct Worker {
    jobs: Arc<JobInbox>,
    /// LOG-1: потоки пула — их CPU за время автоанализа образа.
    pool: Arc<vect_perf::ThreadGroup>,
    msgs: Receiver<(u64, Msg)>,
    /// Потоки пула — `shutdown` ждёт их на выходе (UI-C-11 / ENG-7).
    threads: Vec<thread::JoinHandle<()>>,
    /// UI-C-2: единственный владелец `.vectre` — задания проекта идут ему,
    /// не в пул.
    writer: ProjectWriter,
    project: ProjectSink,
    /// Images the pool holds open (`LoadFunctions` … `CloseImage`) — tests
    /// check that a closed tab's slot is really gone; MG-3: чтения агента
    /// берут клон отсюда ([`WorkerPort`]).
    opened: Arc<Slots>,
}

pub enum Job {
    /// Открыть `.vectre` или PE/minidump. I/O только здесь, не в `App::new`.
    Open {
        path: PathBuf,
    },
    /// Persist a PE/minidump into an open `.vectre` and return its tab.
    AddImage {
        project: PathBuf,
        path: PathBuf,
    },
    RemoveImage {
        project: PathBuf,
        image_id: u64,
    },
    /// RV-D 14: перенести образ `image_id` из проекта `from` в `to` вместе
    /// с именами, комментариями, seed'ами и индексом функций (одна
    /// транзакция в `to`, затем удаление из `from`).
    MoveImage {
        from: PathBuf,
        image_id: u64,
        to: PathBuf,
    },
    /// Вкладка закрыта: забыть образ (salsa `Database` + `ImageInput`).
    /// Id теперь на файл, и без этого каждый когда-либо открытый образец
    /// сидел бы в памяти до конца сессии; `LoadFunctions` открывает заново.
    CloseImage {
        image_id: u64,
    },
    /// Fast PE/minidump header probe — no function discovery.
    ProbeSample {
        image_id: u64,
        path: PathBuf,
    },
    LoadFunctions {
        image_id: u64,
        path: PathBuf,
        pdb: Option<PathBuf>,
        overlay: BTreeMap<u64, String>,
        /// When set, try `.vectre` function_index before full discovery.
        project: Option<PathBuf>,
        /// LOG-1: первые 16 цифр SHA-256 файла (`ImageTab::sha256`) для
        /// отчёта о времени; `None` — не посчитан.
        sha: Option<String>,
    },
    /// Persist function index into an open `.vectre` (fire-and-forget).
    PersistFunctionIndex {
        project: PathBuf,
        image_id: u64,
        index: vect_project::FunctionIndex,
        /// Отпечаток файла и seed'ов момента анализа (`Msg::Opened::source`).
        source: vect_project::IndexSource,
    },
    /// Re-read the project overlay (names + comments) from disk without
    /// closing images. Used when a peer writer (MCP tool in another
    /// process) may have added or renamed something. Cheap: it reads two
    /// small tables from the redb file. Result: `Msg::ProjectOverlayReloaded`.
    ReloadProjectOverlay {
        project: PathBuf,
    },
    /// Файловая операция над `.vectre` из хаба (создать / переименовать /
    /// удалить) — на писателе проекта, не на UI-потоке (UI-X-2 / P3).
    ProjectFile {
        op: ProjectFileOp,
    },
    /// UI-X-1 / UI-C-16: список образов `.vectre` для хаба проекта и для
    /// открытия образа из хаба — читается писателем проекта, не UI-потоком
    /// (раньше хаб открывал redb на каждом кадре). Ответ —
    /// `Msg::ProjectImages`.
    PeekProjectImages {
        project: PathBuf,
    },
    Snapshot {
        image_id: u64,
        addr: u64,
        rva: u64,
        /// Карта VA → имя функции для декомпиляции/xrefs. Хранится
        /// `Arc` — 28k-функциональный образ + 28k заданий автоанализа
        /// = 800M строчных клонов, если не разделять. Единственный
        /// владелец на `App::names_arc`; сюда `Arc::clone` (24 байта).
        names: Arc<BTreeMap<u64, String>>,
        /// Optional neighbor function entry VAs for listing context (MVP).
        prev_addr: Option<u64>,
        next_addr: Option<u64>,
        /// Skip decompile/xrefs — used by autoanalyze map fill.
        light: bool,
        /// Light snapshot of a tab the user is not looking at: served after
        /// everything else (see [`job_priority`]). The job carries this
        /// itself, so no shared «current tab» state can lag behind the UI.
        background: bool,
        /// Interactive generation; light/autoanalyze uses 0. An older full job
        /// still queued when a newer one arrives is purged and reported as
        /// `Msg::Superseded`; a completed result is always applied.
        generation: u64,
        /// D2-B3 (аудит 2026-09-23): счётчик открытия образа. Бампается
        /// в App на каждом `Msg::Opened`. `image_id` = SHA-256 файла,
        /// поэтому close+reopen того же файла даёт **тот же** id —
        /// light-снимки первой сессии могли приходить после `Msg::Opened`
        /// второй и бампить `done` чужого прогона автоанализа. Теперь
        /// App отбрасывает ответы со стойким `open_gen != current`.
        open_gen: u64,
        /// RV-H H3 (17): версия имён образа (`ViewState::names_version`), с
        /// которой собрана `names`; ложится в `FunctionSnapshot::names_version`.
        names_version: u64,
    },
    Search {
        image_id: u64,
        seq: u64,
        mode: SearchMode,
        query: String,
        addr: Option<u64>,
        /// Регистр, «целиком», функция-область, предел и флаг отмены —
        /// окно поиска поднимает его, запуская следующий поиск.
        options: vect_db::SearchOptions,
        overlay: BTreeMap<u64, String>,
        /// См. `Job::Snapshot::names`. Overlay остаётся owned — он
        /// уникален на поиск (сохранённые пользователем имена) и
        /// небольшой.
        names: Arc<BTreeMap<u64, String>>,
    },
    /// Imports + exports + Local Types for one image. Independent of salsa.
    LoadCatalog {
        image_id: u64,
        path: PathBuf,
        pdb: Option<PathBuf>,
    },
    /// B6: индекс строк образа. Слот воркера уже держит DB — переиспользуем
    /// его `strings_of` (salsa memo), чтобы кэш пришёлся тому же образу, что
    /// и `build_chunk` (аннотация строк в `.rdata`).
    LoadStrings {
        image_id: u64,
    },
    /// STR-UI: число перекрёстных ссылок на каждую строку образа — в том же
    /// порядке, что строки [`Job::LoadStrings`] (`vect_db::strings`). Ответ
    /// — `Msg::StringXrefs`; пока discovery идёт, счёта нет (`None`).
    StringXrefs {
        image_id: u64,
        /// Версия функций образа, с которой посчитано (эхо в ответе).
        functions_version: u64,
    },
    /// Имена данных образа для `Ctrl+G` листинга: метки строк (`aHello`) и
    /// структуры rdex (`??_7Foo@@6B@`). Ответ — `Msg::DataNames`.
    DataNames {
        image_id: u64,
    },
    /// Имя функции в `.vectre` (overlay + журнал ops). Без проекта не шлётся.
    RenameFunction {
        project: PathBuf,
        image_id: u64,
        rva: u64,
        name: String,
        /// Номер правки у App (RV-H H3): эхо в `Msg::Renamed` снимает
        /// ровно её страж «не подтверждено», а не первую похожую правку
        /// (и не правку другого проекта с тем же `(image_id, rva)`).
        ticket: u64,
    },
    /// B9a: комментарий строки листинга — в `.vectre` (таблица comments +
    /// журнал ops). Пустой `text` (после `trim`) снимает комментарий.
    /// Без проекта не шлётся; UI применяет комментарий in-memory сразу
    /// (оптимистично), затем ждёт `Msg::CommentSet` только для лога.
    SetComment {
        project: PathBuf,
        image_id: u64,
        rva: u64,
        text: String,
        /// См. `RenameFunction::ticket`.
        ticket: u64,
    },
    /// B9b «Make function here» (P в IDA): пометить `rva` образа началом
    /// функции — в `.vectre` (таблица `user_functions` + журнал ops). Живой
    /// salsa-слот получает seed заданием [`Job::ApplySeeds`], которое App
    /// шлёт рядом (MG-1). Без проекта не шлётся; UI сразу
    /// добавляет FunctionRow оптимистично и ждёт `Msg::UserFunctionAdded`
    /// для лога и toast'а на ошибке.
    MakeFunction {
        project: PathBuf,
        image_id: u64,
        rva: u64,
        /// См. `RenameFunction::ticket` (MG-4: ответ агенту — по нему).
        ticket: u64,
    },
    /// MG-1: seed'ы «Сделать функцией» образа — **всё множество** (ключи
    /// проекта, `VA − база`) — во вход базы живого слота, барьером записи
    /// (модуль `seeds`). Discovery идёт — множество ждёт её конца. `rev` —
    /// номер множества у App: старшее побеждает младшее, пришедшее позже.
    /// Ответ — `Msg::SeedsApplied`; после записи пул сам ставит
    /// [`Job::RefreshFunctions`].
    ApplySeeds {
        image_id: u64,
        rev: u64,
        seeds: Arc<[u64]>,
    },
    /// MG-1: список функций слота на ревизии после записи seed'ов — разница
    /// со списком UI в `Msg::FunctionsDelta`. Ставит пул, не App.
    RefreshFunctions {
        image_id: u64,
    },
    /// Чанк непрерывного листинга: строки для адресов чанка `key`
    /// (spec `2026-09-18-continuous-listing-design.md` §2). `comments` —
    /// пользовательские комментарии образа по VA (ложатся на строку адреса).
    ListingChunk {
        image_id: u64,
        key: u64,
        /// См. `Job::Snapshot::names` — общий Arc, чтобы прокрутка
        /// листинга по чанкам не копировала карту имён N раз.
        names: Arc<BTreeMap<u64, String>>,
        /// UI-V-12: общий `Arc` карты комментариев образа.
        comments: Arc<BTreeMap<u64, String>>,
        /// UI-V-3: поколение документа на момент запроса — эхом в ответ.
        generation: u64,
    },
    /// Перекрёстные ссылки адреса для панели `X` листинга: кто ссылается на
    /// `addr` (места вызовов/переходов) и куда ведёт инструкция по `addr`.
    Xrefs {
        image_id: u64,
        addr: u64,
        names: Arc<BTreeMap<u64, String>>,
        /// Версия имён `names` (RV-H H3): эхо в `Msg::Xrefs`; ответ со
        /// старыми именами UI не кладёт в кэш.
        names_version: u64,
    },
    /// D2-B1 (аудит 2026-09-23): SHA-256 семпла считаем на воркере, не на
    /// UI-потоке. Для 300 MB DLL `std::fs::read` + `Sha256::digest` —
    /// сотни мс / секунды заморозки UI на каждом `activate_sample`.
    /// Ответ — `Msg::ChecksumVerified` с готовым текстом toast'а (или
    /// `None` если контрольная сумма совпала).
    VerifySampleChecksum {
        image_id: u64,
        path: PathBuf,
        expected: [u8; 32],
        /// Отображаемое имя семпла для сообщения об изменении.
        name: String,
        /// Первые 4 байта ожидаемого sha256 для короткого форматирования.
        expected_short: String,
    },
    /// MG-3 (спек MG §5.1): чтение агента MCP на клоне слота вкладки
    /// `image_id` той эпохи, с которой задание поставлено. Ответа в канал UI
    /// нет: итог — в самом задании ([`vect_mcp::AgentJob::run`] /
    /// [`vect_mcp::AgentJob::slot_gone`]). Очередь — по `prio`: Agent (между
    /// High и Mid, не больше [`agent_limit`] одновременно) или Bulk
    /// (перепись: перед Low, одна одновременно). Ставит только
    /// [`WorkerPort::run_agent`].
    Agent {
        image_id: u64,
        prio: vect_mcp::AgentPriority,
        job: vect_mcp::AgentJob,
    },
}

/// Файловая операция хаба над `.vectre`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectFileOp {
    Create(PathBuf),
    Rename {
        from: PathBuf,
        to: PathBuf,
    },
    /// Удалить `.vectre`. Писатель сначала читает его список семплов
    /// (RV-H 11) и возвращает его в [`Msg::ProjectFileDone::released`] —
    /// они становятся свободными. Список не прочитан — файл не удаляется,
    /// если только `unreadable_ok` (пользователь подтвердил удаление
    /// проекта, чей список хаб уже не смог прочитать).
    Delete {
        path: PathBuf,
        unreadable_ok: bool,
    },
}

pub enum Msg {
    OpenedProject {
        path: PathBuf,
        images: Vec<ImageTab>,
        overlay: BTreeMap<(u64, u64), String>,
        /// B9a: комментарии проекта, `(image_id, rva) → text`. Пусто, если
        /// таблица `comments` в `.vectre` ещё не заведена (проекты до B9a).
        comments: BTreeMap<(u64, u64), String>,
        /// B9b: пользовательские seed-адреса «Make function here» —
        /// `image_id → Vec<rva>`. Пусто, если таблица `user_functions`
        /// в `.vectre` ещё не заведена (проекты до B9b).
        user_functions: BTreeMap<u64, Vec<u64>>,
    },
    /// Response to [`Job::ReloadProjectOverlay`]. Same shape as the
    /// overlay/comments halves of `OpenedProject`, minus the images
    /// (the UI keeps every open tab intact while it swaps the maps).
    ProjectOverlayReloaded {
        path: PathBuf,
        overlay: BTreeMap<(u64, u64), String>,
        comments: BTreeMap<(u64, u64), String>,
        /// Как в `OpenedProject::user_functions`, но пересчитано после
        /// внешнего писателя (MCP tool в отдельном процессе).
        user_functions: BTreeMap<u64, Vec<u64>>,
    },
    /// The overlay reload failed — carries the disk-side error verbatim
    /// so the UI can surface it in a toast without inventing text.
    ProjectOverlayFailed {
        /// UI-C-22: чей reload упал — ответ прошлого проекта не тостится.
        path: PathBuf,
        err: String,
    },
    /// UI-C-7: задание упало паникой, пойманной воркером, — тост (окно
    /// краха для пойманных паник не показывается).
    WorkerPanicked {
        err: String,
    },
    /// Ответ на [`Job::ProjectFile`].
    ProjectFileDone {
        op: ProjectFileOp,
        result: Result<(), String>,
        /// Удаление: семплы файла, прочитанные писателем прямо перед
        /// удалением (RV-H 11) — свежее, чем проекция хаба на «Принять»:
        /// добавленный за это время (MCP, другой процесс) тоже свободен.
        /// Пусто у прочих операций и при ошибке.
        released: Vec<ImageTab>,
    },
    /// Ответ на [`Job::PeekProjectImages`].
    ProjectImages {
        path: PathBuf,
        result: Result<Vec<ImageTab>, String>,
    },
    /// UI-C-12: seed'ы «Make function here» образа не прочитались —
    /// discovery идёт без них, и её итог нельзя сохранять индексом
    /// функций (кэш тогда навсегда потерял бы пользовательские функции).
    SeedsUnreadable {
        image_id: u64,
        err: String,
    },
    OpenedScratch {
        image: ImageTab,
    },
    OpenFailed {
        err: String,
    },
    AddedImage {
        image: ImageTab,
    },
    RemovedImage {
        image_id: u64,
    },
    /// `Job::MoveImage` done: образ `image_id` проекта `from` теперь
    /// `new_id` в `to`.
    MovedImage {
        from: PathBuf,
        image_id: u64,
        to: PathBuf,
        new_id: u64,
    },
    /// `Job::CloseImage` done: the worker no longer holds the image.
    ImageClosed {
        image_id: u64,
    },
    /// Слот в карте воркера, discovery ещё идёт: UI может просить чанки
    /// листинга — они соберутся линейной развёрткой (D3). `Msg::Functions`
    /// придёт после и переключит документ на построение с заголовками.
    ///
    /// `dump_meta` — снимок [`vect_image::DumpMeta`] для минидампа
    /// (`None` для PE и кэш-пути открытия, у которого нет разобранного
    /// образа под рукой). UI держит его в `App::dump_meta` и рисует из
    /// него окно «Debug context» (exception / threads / handles /
    /// unloaded modules). В `Box` — чтобы вариант не раздувал весь `Msg`.
    Opened {
        image_id: u64,
        bits: u32,
        base: u64,
        entry: Option<u64>,
        dump_meta: Option<Box<vect_image::DumpMeta>>,
        /// P7.4: отпечаток фактов rdex образа (`vect_db::discovery_facts`) —
        /// штамп индекса функций, который App сохранит в `.vectre`.
        facts: String,
        /// RV-D 16: отпечаток файла и seed'ов, снятый **до** чтения образа, —
        /// штамп индекса, который App сохранит (не отпечаток в момент
        /// сохранения). `None` — `stat` не удался: индекс не сохраняется.
        source: Option<vect_project::IndexSource>,
        /// MG-3: разобранный образ слота — тот же `Arc`, что держит база
        /// (памяти не добавляет); GUI-хост MCP отдаёт по нему `image()` /
        /// `bits()` вкладки без задания в пуле. `None` — только в тестах.
        image: Option<Arc<vect_image::Image>>,
        /// MG-3: канонический путь файла ([`vect_project::canonical_path`]) —
        /// ключ `imgN` агента (спек MG §4.3); считается здесь, чтобы UI-поток
        /// не ходил в файловую систему. `None` — путь не разрешился.
        key: Option<PathBuf>,
    },
    Functions {
        image_id: u64,
        bits: u32,
        base: u64,
        entry: Option<u64>,
        rows: Vec<FunctionRow>,
    },
    /// Incremental function list while discovery / naming is still running.
    /// `rows` — только строки, появившиеся после прошлой пачки (UI-C-5).
    FunctionsPartial {
        image_id: u64,
        #[allow(dead_code)]
        bits: u32,
        #[allow(dead_code)]
        base: u64,
        #[allow(dead_code)]
        entry: Option<u64>,
        rows: Vec<FunctionRow>,
    },
    SampleProbed {
        image_id: u64,
        probe: Result<SampleProbe, String>,
    },
    Snapshot {
        image_id: u64,
        rva: u64,
        snap: FunctionSnapshot,
        /// D2-B3: эхо `Job::Snapshot::open_gen`. См. поле в Job.
        open_gen: u64,
    },
    /// Full `Job::Snapshot` for this function was dropped before or during
    /// work because a newer interactive generation arrived. The UI must
    /// clear `Loading` / `full_upgrade_pending` for `(image_id, rva)`, or
    /// `needs_snapshot()` never asks again when the user comes back.
    Superseded {
        image_id: u64,
        rva: u64,
    },
    Search {
        image_id: u64,
        seq: u64,
        hits: Vec<SearchHit>,
    },
    SearchFailed {
        image_id: u64,
        seq: u64,
        err: String,
    },
    Failed {
        image_id: u64,
        rva: Option<u64>,
        err: String,
    },
    /// Intermediate phase while a job is still running.
    Progress {
        task: AnalysisTask,
        phase: AnalysisPhase,
        frac: Option<f32>,
        detail: String,
    },
    /// LOG-1: фаза образа (открытие, поиск функций) кончилась — отчёт уже
    /// опубликован воркером; App копит итог вкладки.
    Perf {
        image_id: u64,
        report: Box<vect_perf::PerfReport>,
    },
    /// `.vectre` function_index write finished (ok or logged failure).
    FunctionIndexSaved {
        image_id: u64,
        /// D3-C1: `Err` — запись индекса на диск не удалась. UI показывает
        /// toast, а не молчит (раньше только `tracing::warn!`).
        result: Result<(), String>,
    },
    Catalog {
        image_id: u64,
        imports: Vec<ImportRow>,
        exports: Vec<ExportRow>,
        types: Result<Vec<TypeRow>, String>,
    },
    CatalogFailed {
        image_id: u64,
        err: String,
    },
    /// B6: строки образа. Считается на слоте воркера (`strings_of` salsa),
    /// поэтому кэш переиспользуется с `build_chunk` (аннотация строк в
    /// `.rdata`).
    Strings {
        image_id: u64,
        rows: Vec<StrRow>,
    },
    StringsFailed {
        image_id: u64,
        err: String,
    },
    /// Ответ на [`Job::StringXrefs`]: `counts[i]` — ссылки на `i`-ю строку
    /// `Msg::Strings`; `None` — не посчитано (discovery идёт, образ закрыт,
    /// паника).
    StringXrefs {
        image_id: u64,
        functions_version: u64,
        counts: Option<Vec<u32>>,
    },
    /// Ответ на [`Job::DataNames`] (образ не открыт или паника — пусто).
    DataNames {
        image_id: u64,
        names: Arc<crate::listing_source::DataNames>,
    },
    /// Чанк непрерывного листинга. Пустой `lines` — чанк вне секций.
    /// `arrows` — переходы инструкций чанка парами адресов; в номера строк
    /// их переводит документ.
    ListingChunk {
        image_id: u64,
        key: u64,
        lines: Vec<Line>,
        arrows: Vec<ChunkArrow>,
        /// Эхо `Job::ListingChunk::generation` (UI-V-3).
        generation: u64,
    },
    /// Имя записано в `.vectre` — или не записано, с причиной.
    Renamed {
        image_id: u64,
        rva: u64,
        result: Result<(), String>,
        /// Эхо `Job::RenameFunction::ticket`.
        ticket: u64,
    },
    /// B9a: комментарий записан в `.vectre` — или не записан, с причиной.
    /// UI уже применил комментарий in-memory, здесь только логирование.
    CommentSet {
        image_id: u64,
        rva: u64,
        result: Result<(), String>,
        /// Эхо `Job::SetComment::ticket`.
        ticket: u64,
    },
    /// B9b: seed «Make function here» записан в `.vectre` (или нет, с
    /// причиной). Ok(true) — новый seed; Ok(false) — уже был (UI не
    /// дублирует строку). Err — toast и откат оптимистичного row.
    UserFunctionAdded {
        image_id: u64,
        rva: u64,
        result: Result<bool, String>,
        /// Эхо `Job::MakeFunction::ticket`.
        ticket: u64,
    },
    /// MG-1: ответ на [`Job::ApplySeeds`].
    SeedsApplied {
        image_id: u64,
        /// MG-4: `rev` задания (у пересчёта, упавшего паникой, — 0): App
        /// ждёт по нему, пока seed агента не окажется во входе слота.
        rev: u64,
        outcome: SeedsOutcome,
    },
    /// MG-1: список функций живого слота после записи seed'ов
    /// ([`Job::RefreshFunctions`]): `added` — новые функции с именем без
    /// overlay (`vect_db::plain_function_names`), `removed` — адреса, которых
    /// обход больше не находит. Разница — со списком, который UI уже получил.
    FunctionsDelta {
        image_id: u64,
        added: Vec<(u64, String)>,
        removed: Vec<u64>,
    },
    /// Чанк не посчитан (образ ещё не открыт у воркера, паника): UI
    /// забывает, что просил, и переспрашивает, когда снова понадобится.
    ListingChunkFailed {
        image_id: u64,
        key: u64,
        err: String,
    },
    /// Ответ на [`Job::Xrefs`]: `to` — кто ссылается на `addr`, `from` —
    /// куда ведёт инструкция по `addr`. Образ не открыт или паника — оба
    /// списка пусты (причина — в журнале).
    Xrefs {
        image_id: u64,
        addr: u64,
        to: Vec<Xref>,
        from: Vec<Xref>,
        /// Эхо `Job::Xrefs::names_version`.
        names_version: u64,
    },
    /// D2-B1: ответ на `Job::VerifySampleChecksum`. `warning = None` —
    /// sha совпал (UI очистит `checksum_warning`). `Some(msg)` — надо
    /// показать toast и сохранить в `checksum_warning`; сообщение уже
    /// собрано на воркере (mismatch или IO-ошибка), UI его не переформатирует.
    ChecksumVerified {
        image_id: u64,
        warning: Option<String>,
        /// Хеш совпал с записью проекта, и размер/mtime файла не менялись,
        /// пока он считался: байты с этим отпечатком — те, что в записи
        /// (RV-D 16, [`vect_project::IndexSource::with_content`]).
        verified: Option<vect_project::FileMeta>,
    },
}

#[derive(Clone)]
struct Opened {
    db: Database,
    img: ImageInput,
    path: String,
    bits: u32,
    /// Discovery завершилась и `functions_of` больше не будет пересчитывать
    /// (D3). Пока `false`, `build_chunk` идёт линейной развёрткой без
    /// `functions_of` — тот блокируется в salsa на весь discovery в другом
    /// потоке — и без заголовков функций (кроме entry).
    functions_final: Arc<AtomicBool>,
    /// SHA-256 файла образа (hex, lowercase) — считаем однажды при первой
    /// сборке баннера документа (B5). `Arc<OnceLock>` — все клоны слота
    /// делят один результат; повторные `build_chunk` первого чанка
    /// (например, после rename → `doc.clear_chunks()`) не пересчитывают.
    digest: Arc<OnceLock<String>>,
    /// Карта VA IAT-слота → `Dll!Name` для аннотации операндов
    /// листинга. `parsed().imports()` возвращал fresh `Vec` при каждом
    /// вызове (метода больше нет — `imports_slice`), а `import_labels` строил из него `BTreeMap` заново на
    /// каждый snapshot — на 28k заданий автоанализа это 63 × 28k =
    /// 1.8M бесполезных String-аллокаций (F3, аудит autoanalyze).
    /// `Arc<OnceLock>` — тот же паттерн, что у `digest`: все клоны
    /// слота делят одну инициализацию.
    imports_map: Arc<OnceLock<BTreeMap<u64, String>>>,
    /// Баннер документа (шапка B5): считается ровно один раз на слот и
    /// делится через `Arc<OnceLock>` со всеми клонами. До кэша `build_chunk`
    /// и `xrefs_of` для чанка с первой секцией каждый раз перечитывали
    /// PE-разбор, диагностики и (что дороже всего) поднимали SHA-256 —
    /// `slot.digest` вычисляется лениво, но SHA-256 в него попадает
    /// именно первым вызовом `banner_lines`, значит первый чанк платил
    /// эту цену снова после каждого `snapshots_version` bump'а. Плюс
    /// сборка `Vec<Line>` с обёрткой `header_meta_wrapped` — сотни
    /// формат-вызовов. Теперь всё это один раз.
    banner: Arc<OnceLock<Vec<Line>>>,
    /// Секции листинга по возрастанию начала — один раз на слот: у дампа
    /// их 10^5, а чанк раньше собирал их (и индекс документа) заново.
    doc_sections: Arc<OnceLock<Vec<DocSection>>>,
    /// UI-C-19 (аудит 2026-09-23): карта имён App, дополненная метками
    /// IAT-слотов, — для декомпиляции full-снимков. Раньше каждый full-снимок
    /// клонировал 28k-записную карту целиком. Держим и исходный `Arc`: пока
    /// он жив, его адрес не переиспользуется, и сравнение по указателю
    /// честно отвечает «та же карта».
    merged_names: NamesMerge,
    /// UI-V-1: эпоха вкладки, чьим `LoadFunctions` слот открыт. Id образов
    /// проекта у разных проектов совпадают, а discovery старого проекта
    /// может ещё идти, пока новый открывает свой образ с тем же id: слот
    /// младшей эпохи не вытесняет старшую, задание чужой эпохи слот не
    /// видит, `CloseImage` снимает только свою (или более раннюю) эпоху.
    /// `0` — задание без эпохи (тесты воркера).
    epoch: u64,
    /// BD-11: обслуживание L2 базы (модуль `slots`; назрело ли — по счётчику
    /// базы `l2_pending`) — общее у всех клонов слота.
    l2: Arc<L2Upkeep>,
    /// MG-1: seed'ы «Сделать функцией» живого слота — записанные, ждущие
    /// конца discovery, список UI для разницы (модуль `seeds`); общее у всех
    /// клонов слота.
    seeds: seeds::SharedSeeds,
}

/// Кэш слияния имён (см. [`Opened::merged_names`]): `(исходная, слитая)`.
type NamesMerge = Arc<Mutex<Option<(Arc<BTreeMap<u64, String>>, Arc<BTreeMap<u64, String>>)>>>;

/// Карта имён для декомпиляции: имена App + метки IAT-слотов (имя App
/// приоритетнее). Собирается один раз на карту имён App, не на снимок.
fn merged_names(slot: &Opened, names: &Arc<BTreeMap<u64, String>>) -> Arc<BTreeMap<u64, String>> {
    let mut cache = slot.merged_names.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((src, merged)) = cache.as_ref()
        && Arc::ptr_eq(src, names)
    {
        return Arc::clone(merged);
    }
    let mut merged = BTreeMap::clone(names);
    for (iat, token) in import_labels(slot) {
        merged.entry(*iat).or_insert_with(|| token.clone());
    }
    let merged = Arc::new(merged);
    *cache = Some((Arc::clone(names), Arc::clone(&merged)));
    merged
}

/// Слот образа для задания эпохи `epoch`: `None`, если слота нет или он
/// открыт другой эпохой (другой вкладкой с тем же id). Эпоха `0` — без
/// проверки.
fn slot_for(opened: &Slots, image_id: u64, epoch: u64) -> Option<Opened> {
    let slot = opened.get(image_id)?;
    let slot = (epoch == 0 || slot.epoch == 0 || slot.epoch == epoch).then_some(slot)?;
    #[cfg(test)]
    read_hook::run(image_id, &slot);
    Some(slot)
}

/// Тесты: крючок на клон слота, выданный заданию (`slot_for`), — по образу,
/// чтобы параллельные тесты с другими образами его не задели. Так тест
/// ставит запись (или отмену) ровно посреди чтения, без гонки по часам.
#[cfg(test)]
mod read_hook {
    use std::sync::{Mutex, PoisonError};

    use super::Opened;

    type Hook = Box<dyn FnMut(&Opened) + Send>;
    static HOOKS: Mutex<Vec<(u64, Hook)>> = Mutex::new(Vec::new());

    pub(in crate::worker) fn set(image_id: u64, hook: impl FnMut(&Opened) + Send + 'static) {
        let mut hooks = HOOKS.lock().unwrap_or_else(PoisonError::into_inner);
        hooks.retain(|(id, _)| *id != image_id);
        hooks.push((image_id, Box::new(hook)));
    }

    pub(in crate::worker) fn clear(image_id: u64) {
        HOOKS.lock().unwrap_or_else(PoisonError::into_inner).retain(|(id, _)| *id != image_id);
    }

    /// Крючок зовётся вне замка списка: он может ждать другого потока,
    /// которому нужен свой крючок.
    pub(super) fn run(image_id: u64, slot: &Opened) {
        let taken = {
            let mut hooks = HOOKS.lock().unwrap_or_else(PoisonError::into_inner);
            let at = hooks.iter().position(|(id, _)| *id == image_id);
            at.map(|i| hooks.swap_remove(i))
        };
        if let Some((id, mut hook)) = taken {
            hook(slot);
            let mut hooks = HOOKS.lock().unwrap_or_else(PoisonError::into_inner);
            if !hooks.iter().any(|(other, _)| *other == id) {
                hooks.push((id, hook));
            }
        }
    }
}

/// Канал ответов задания: каждое `Msg` уходит с эпохой задания, чтобы UI
/// отбросил ответы вкладки, которой уже нет (или которая открыта заново
/// с тем же id — UI-V-1).
#[derive(Clone)]
struct Out {
    tx: Sender<(u64, Msg)>,
    epoch: u64,
}

impl Out {
    /// `Err` — UI закрыл приёмник (приложение выходит).
    fn send(&self, msg: Msg) -> Result<(), UiGone> {
        self.tx.send((self.epoch, msg)).map_err(|_| UiGone)
    }
}

/// Приёмник ответов (UI) уже закрыт.
#[derive(Debug)]
struct UiGone;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JobPriority {
    High = 0,
    /// MG-3 (спек MG §5.2): чтение агента MCP, которого агент ждёт, — после
    /// работы пользователя, раньше поиска и каталога; одновременно не
    /// больше [`agent_limit`] (`max(1, N/2)`), чтобы клик
    /// пользователя всегда находил свободный поток.
    Agent = 1,
    Mid = 2,
    /// MG-3: перепись агента (`census`, `ssa_census`) — одна одновременно,
    /// перед автоанализом текущей вкладки: в FIFO Low она стояла бы за
    /// тысячами light-снимков.
    Bulk = 3,
    Low = 4,
    /// Autoanalyze of a tab the user is not looking at: after everything
    /// else, so the foreground tab's map fills first.
    Background = 5,
}

/// MG-3: переписей агента одновременно (спек MG §5.2).
const BULK_LIMIT: usize = 1;

/// MG-3: доля пула под интерактивные чтения агента — `max(1, N/2)` из `N`
/// потоков (спек MG §5.2; не настраивается, §14).
fn agent_limit(threads: usize) -> usize {
    (threads / 2).max(1)
}

/// Светлые снимки (автоанализ) текущей вкладки идут раньше снимков
/// остальных вкладок (`background`), но по-прежнему после интерактивной
/// работы (High) и поиска / каталога (Mid).
pub fn job_priority(job: &Job) -> JobPriority {
    match job {
        Job::Snapshot { light: true, generation: 0, background, .. } => {
            if *background {
                JobPriority::Background
            } else {
                JobPriority::Low
            }
        }
        Job::PersistFunctionIndex { .. } => JobPriority::Low,
        // MG-1: не Low — там он стоял бы за всей очередью автоанализа
        // текущей вкладки, а следующий seed образа ждёт его (модуль `seeds`).
        Job::RefreshFunctions { .. } => JobPriority::Mid,
        Job::ApplySeeds { .. } => JobPriority::High,
        Job::ReloadProjectOverlay { .. } => JobPriority::High,
        Job::Search { .. }
        | Job::LoadCatalog { .. }
        | Job::LoadStrings { .. }
        | Job::StringXrefs { .. }
        | Job::DataNames { .. }
        | Job::VerifySampleChecksum { .. }
        | Job::ProbeSample { .. } => JobPriority::Mid,
        Job::ListingChunk { .. }
        | Job::Xrefs { .. }
        | Job::RenameFunction { .. }
        | Job::SetComment { .. }
        | Job::MakeFunction { .. } => JobPriority::High,
        Job::Agent { prio: vect_mcp::AgentPriority::Interactive, .. } => JobPriority::Agent,
        Job::Agent { prio: vect_mcp::AgentPriority::Bulk, .. } => JobPriority::Bulk,
        _ => JobPriority::High,
    }
}

/// Задание в очереди вместе с эпохой вкладки, от имени которой оно
/// послано (`0` — не образа / без эпохи). См. [`Opened::epoch`].
type Queued = (u64, Job);

struct PriQueues {
    high: VecDeque<Queued>,
    /// MG-3: чтения агента ([`JobPriority::Agent`]).
    agent: VecDeque<Queued>,
    mid: VecDeque<Queued>,
    /// MG-3: переписи агента ([`JobPriority::Bulk`]).
    bulk: VecDeque<Queued>,
    low: VecDeque<Queued>,
    background: VecDeque<Queued>,
    /// MG-3: заданий Agent / Bulk, выданных потокам и ещё не законченных
    /// ([`JobInbox::agent_finished`]). Под тем же замком, что очереди:
    /// выдача и счёт — одно действие.
    agent_running: usize,
    bulk_running: usize,
    /// Предел одновременных Agent — [`agent_limit`] от числа потоков пула.
    agent_limit: usize,
}

impl PriQueues {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_agent_limit(1)
    }

    fn with_agent_limit(agent_limit: usize) -> Self {
        Self {
            high: VecDeque::new(),
            agent: VecDeque::new(),
            mid: VecDeque::new(),
            bulk: VecDeque::new(),
            low: VecDeque::new(),
            background: VecDeque::new(),
            agent_running: 0,
            bulk_running: 0,
            agent_limit: agent_limit.max(1),
        }
    }

    #[cfg(test)]
    fn push(&mut self, job: Job) {
        self.push_tagged(0, job);
    }

    fn push_tagged(&mut self, epoch: u64, job: Job) {
        let queue = match job_priority(&job) {
            JobPriority::High => &mut self.high,
            JobPriority::Agent => &mut self.agent,
            JobPriority::Mid => &mut self.mid,
            JobPriority::Bulk => &mut self.bulk,
            JobPriority::Low => &mut self.low,
            JobPriority::Background => &mut self.background,
        };
        queue.push_back((epoch, job));
    }

    #[cfg(test)]
    fn pop(&mut self) -> Option<Job> {
        self.pop_tagged().map(|(_, job)| job)
    }

    /// Следующее задание по приоритету. Agent и Bulk — только в пределах
    /// своей доли: на пределе их очередь пропускается (задание ждёт, пока
    /// освободится своё место, а не чужой поток), выданное считается.
    fn pop_tagged(&mut self) -> Option<Queued> {
        if let Some(job) = self.high.pop_front() {
            return Some(job);
        }
        if self.agent_running < self.agent_limit
            && let Some(job) = self.agent.pop_front()
        {
            self.agent_running += 1;
            return Some(job);
        }
        if let Some(job) = self.mid.pop_front() {
            return Some(job);
        }
        if self.bulk_running < BULK_LIMIT
            && let Some(job) = self.bulk.pop_front()
        {
            self.bulk_running += 1;
            return Some(job);
        }
        self.low.pop_front().or_else(|| self.background.pop_front())
    }

    /// Задание агента класса `prio`, выданное [`Self::pop_tagged`], кончилось.
    fn agent_finished(&mut self, prio: vect_mcp::AgentPriority) {
        match prio {
            vect_mcp::AgentPriority::Interactive => {
                self.agent_running = self.agent_running.saturating_sub(1);
            }
            vect_mcp::AgentPriority::Bulk => {
                self.bulk_running = self.bulk_running.saturating_sub(1);
            }
        }
    }

    fn all_mut(&mut self) -> [&mut VecDeque<Queued>; 6] {
        [
            &mut self.high,
            &mut self.agent,
            &mut self.mid,
            &mut self.bulk,
            &mut self.low,
            &mut self.background,
        ]
    }

    fn retain(&mut self, mut keep: impl FnMut(u64, &Job) -> bool) {
        for q in self.all_mut() {
            q.retain(|(epoch, job)| keep(*epoch, job));
        }
    }

    /// Вынуть все задания агента, для которых `pick(эпоха)` — `true`
    /// (закрытая вкладка, остановленный хост): их надо не уронить, а
    /// ответить ([`vect_mcp::AgentJob::slot_gone`]).
    fn take_agent_jobs(&mut self, mut pick: impl FnMut(u64) -> bool) -> Vec<vect_mcp::AgentJob> {
        let mut out = Vec::new();
        for q in [&mut self.agent, &mut self.bulk] {
            let mut keep = VecDeque::with_capacity(q.len());
            for (epoch, job) in q.drain(..) {
                match job {
                    Job::Agent { job, .. } if pick(epoch) => out.push(job),
                    other => keep.push_back((epoch, other)),
                }
            }
            *q = keep;
        }
        out
    }

    fn clear(&mut self) {
        self.retain(|_, _| false);
    }
}

/// Shared prioritized inbox (Phase A: 1 consumer; Phase B: N workers).
///
/// Замки — профилируемые (`prof_core::sync`): очередь делят UI (подача) и
/// все потоки пула (выборка), её конкуренция видна в виде Locks (F11).
struct JobInbox {
    q: prof_core::sync::Mutex<PriQueues>,
    cv: prof_core::sync::Condvar,
    /// UI-C-11 / ENG-7: пул остановлен — `pop_wait` больше не отдаёт
    /// заданий, потоки выходят из цикла.
    closed: AtomicBool,
    /// Highest interactive (full) Snapshot generation enqueued; older ones skip.
    latest_interactive_gen: AtomicU64,
    /// UI-C-14: эпохи закрытых вкладок. Их задания в очереди выпалываются
    /// при `CloseImage`, запущенные — сверяются с картой в точках отмены
    /// (`LoadFunctions`: до discovery, после неё, в цикле именования; слот
    /// закрытой эпохи в карту не попадает). Эпохи уникальны за сессию,
    /// поэтому множество только растёт (u64 на закрытую вкладку).
    cancelled: prof_core::sync::Mutex<HashSet<u64>>,
    /// UI-C-14: флаги отмены discovery живых эпох ([`JobInbox::cancel_flag`]).
    /// `CloseImage` эпохи (и [`JobInbox::close`]) поднимает флаг и снимает
    /// его из карты — бегущий `functions` раскручивается с
    /// `salsa::Cancelled`, не дожидаясь конца обхода. Замок берётся только
    /// под замком `cancelled`: проверка «эпоха закрыта» и выдача флага
    /// атомарны относительно закрытия.
    cancel_flags: prof_core::sync::Mutex<HashMap<u64, Arc<AtomicBool>>>,
    /// MG-3: остановки идущих заданий агента (эпоха вкладки, номер,
    /// остановка): закрытие эпохи и остановка хоста гасят их — запрос salsa
    /// клона раскручивается, агент получает «слота нет» / «GUI закрывается».
    agent_stops: prof_core::sync::Mutex<Vec<(u64, u64, vect_db::QueryStop)>>,
    next_agent: AtomicU64,
    /// Purged jobs are reported here so the UI can drop their `Loading` slot.
    msgs: Sender<(u64, Msg)>,
}

impl JobInbox {
    #[cfg(test)]
    fn new(msgs: Sender<(u64, Msg)>) -> Arc<Self> {
        Self::with_threads(msgs, 2)
    }

    /// Очередь пула из `threads` потоков: доля Agent — [`agent_limit`].
    fn with_threads(msgs: Sender<(u64, Msg)>, threads: usize) -> Arc<Self> {
        Arc::new(Self {
            q: prof_core::sync::Mutex::named(
                "worker.jobs",
                PriQueues::with_agent_limit(agent_limit(threads)),
            ),
            cv: prof_core::sync::Condvar::new(),
            closed: AtomicBool::new(false),
            latest_interactive_gen: AtomicU64::new(0),
            cancelled: prof_core::sync::Mutex::named("worker.cancelled", HashSet::new()),
            cancel_flags: prof_core::sync::Mutex::named("worker.cancel_flags", HashMap::new()),
            agent_stops: prof_core::sync::Mutex::named("worker.agent_stops", Vec::new()),
            next_agent: AtomicU64::new(0),
            msgs,
        })
    }

    /// MG-3: задание агента класса `prio` кончилось — место в доле свободно;
    /// ждущие потоки будятся (их Agent / Bulk мог стоять на пределе).
    fn agent_finished(&self, prio: vect_mcp::AgentPriority) {
        self.q.lock().unwrap_or_else(PoisonError::into_inner).agent_finished(prio);
        self.cv.notify_all();
    }

    /// MG-3: остановка идущего задания агента эпохи `epoch` — до
    /// [`Self::agent_unregister`]. Номер — для снятия.
    fn agent_register(&self, epoch: u64, stop: vect_db::QueryStop) -> u64 {
        let id = self.next_agent.fetch_add(1, Ordering::Relaxed);
        self.agent_stops.lock().unwrap_or_else(PoisonError::into_inner).push((epoch, id, stop));
        id
    }

    fn agent_unregister(&self, id: u64) {
        self.agent_stops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(_, i, _)| *i != id);
    }

    /// MG-3: остановить идущие задания агента эпох, для которых `pick` —
    /// `true`.
    fn stop_agents(&self, mut pick: impl FnMut(u64) -> bool) {
        for (epoch, _, stop) in
            self.agent_stops.lock().unwrap_or_else(PoisonError::into_inner).iter()
        {
            if pick(*epoch) {
                stop.stop();
            }
        }
    }

    /// MG-3 (спек MG §13): хост MCP останавливается — задания агента в
    /// очереди роняются (их вызовы получают «VectRE GUI is closing»),
    /// идущие останавливаются.
    fn drop_agent_work(&self) {
        let dropped =
            self.q.lock().unwrap_or_else(PoisonError::into_inner).take_agent_jobs(|_| true);
        drop(dropped);
        self.stop_agents(|_| true);
    }

    fn is_cancelled(&self, epoch: u64) -> bool {
        epoch != 0
            && (self.closed.load(Ordering::Relaxed)
                || self.cancelled.lock().unwrap_or_else(PoisonError::into_inner).contains(&epoch))
    }

    /// UI-C-14: флаг отмены discovery для заданий эпохи `epoch` — общий у
    /// всех её заданий; уже поднят, если эпоха закрыта. `None` — задание без
    /// эпохи (его не отменяют).
    fn cancel_flag(&self, epoch: u64) -> Option<Arc<AtomicBool>> {
        if epoch == 0 {
            return None;
        }
        let cancelled = self.cancelled.lock().unwrap_or_else(PoisonError::into_inner);
        if self.closed.load(Ordering::Relaxed) || cancelled.contains(&epoch) {
            return Some(Arc::new(AtomicBool::new(true)));
        }
        let mut flags = self.cancel_flags.lock().unwrap_or_else(PoisonError::into_inner);
        Some(Arc::clone(flags.entry(epoch).or_insert_with(|| Arc::new(AtomicBool::new(false)))))
    }

    /// Пометить эпоху закрытой и поднять её флаг отмены discovery.
    fn cancel_epoch(&self, epoch: u64) {
        let mut cancelled = self.cancelled.lock().unwrap_or_else(PoisonError::into_inner);
        cancelled.insert(epoch);
        let flag = self.cancel_flags.lock().unwrap_or_else(PoisonError::into_inner).remove(&epoch);
        if let Some(flag) = flag {
            flag.store(true, Ordering::Relaxed);
        }
        drop(cancelled);
        // MG-3: идущие чтения агента этой вкладки — остановить: повтор
        // стороны MCP получит «слота нет» (`WorkerPort::run_agent`).
        self.stop_agents(|e| e == epoch);
    }

    #[cfg(test)]
    fn push(&self, job: Job) {
        self.push_tagged(0, job);
    }

    fn push_tagged(&self, epoch: u64, job: Job) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        // MG-3: задания агента закрытой вкладки, вынутые из очереди, —
        // ответить «слота нет» вне замка очереди.
        let mut gone = Vec::new();
        {
            let mut q = self.q.lock().unwrap_or_else(PoisonError::into_inner);
            if let Job::Snapshot { light: false, generation, .. } = &job {
                self.latest_interactive_gen.store(*generation, Ordering::Relaxed);
                // Older full Snapshot jobs still waiting in High would only burn
                // CPU; drop them, but tell the UI which slots just lost their job.
                let mut purged = Vec::new();
                q.high.retain(|(e, j)| match j {
                    Job::Snapshot { light: false, generation: g, image_id, rva, .. }
                        if *g < *generation =>
                    {
                        purged.push((*e, *image_id, *rva));
                        false
                    }
                    _ => true,
                });
                for (e, image_id, rva) in purged {
                    let _ = self.msgs.send((e, Msg::Superseded { image_id, rva }));
                }
            }
            // D3-C2 (аудит 2026-09-23): закрытие вкладки — сигнал «стоп»
            // автоанализу этого образа: его light Snapshot в очередях
            // выпалываются. UI-C-14: задание с эпохой закрывает именно эту
            // вкладку — выпалываются **все** её задания (discovery, чанки,
            // каталог, поиск…), а эпоха помечается отменённой для тех, что
            // уже бегут. Без эпохи (тесты воркера, старый контракт) —
            // только light-снимки: финальный `Msg::Functions` без эпохи
            // остаётся триггером `CloseImage` у старых вызывающих.
            if let Job::CloseImage { image_id } = &job {
                let target = *image_id;
                if epoch != 0 {
                    // Только своя эпоха: вкладка с тем же id, открытая
                    // заново, живёт под другой, и её задания остаются.
                    self.cancel_epoch(epoch);
                    gone = q.take_agent_jobs(|e| e == epoch);
                    q.retain(|e, j| e != epoch || matches!(j, Job::CloseImage { .. }));
                } else {
                    q.retain(|_, j| {
                        !matches!(j, Job::Snapshot { light: true, image_id: id, .. } if *id == target)
                    });
                }
            }
            q.push_tagged(epoch, job);
        }
        self.cv.notify_all();
        for job in gone {
            job.slot_gone();
        }
    }

    fn pop_wait(&self) -> Option<Queued> {
        let mut q = self.q.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if self.closed.load(Ordering::Relaxed) {
                return None;
            }
            if let Some(job) = q.pop_tagged() {
                return Some(job);
            }
            q = self.cv.wait(q).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// UI-C-11 / ENG-7: остановить пул — очередь пуста, ждущие потоки
    /// просыпаются и выходят; бегущие задания видят отмену своей эпохи.
    fn close(&self) {
        {
            // Под замком `cancelled`, как в `cancel_flag`: флаг, выданный
            // после этого, уже поднят; бегущие discovery раскручиваются.
            let _cancelled = self.cancelled.lock().unwrap_or_else(PoisonError::into_inner);
            self.closed.store(true, Ordering::Relaxed);
            let mut flags = self.cancel_flags.lock().unwrap_or_else(PoisonError::into_inner);
            for (_, flag) in flags.drain() {
                flag.store(true, Ordering::Relaxed);
            }
        }
        // MG-3: задания агента в очереди роняются вместе с ней — их вызовы
        // получают «VectRE GUI is closing»; идущие останавливаются.
        self.q.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.stop_agents(|_| true);
        self.cv.notify_all();
    }
}

impl Worker {
    pub fn spawn(wake: impl Fn() + Send + 'static) -> Self {
        let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(2, 8);
        Self::spawn_with_threads(n, wake)
    }

    /// Пул ровно из `n` потоков (тесты доли агента задают `n` сами).
    pub(crate) fn spawn_with_threads(n: usize, wake: impl Fn() + Send + 'static) -> Self {
        let (msg_tx, msg_rx) = mpsc::channel();
        let inbox = JobInbox::with_threads(msg_tx.clone(), n);
        let opened: Arc<Slots> = Arc::default();
        // Mutex so wake need not be Sync (pool threads share one callback).
        let wake = Mutex::new(wake);
        let waker: Waker = Arc::new(move || {
            if let Ok(guard) = wake.lock() {
                (guard)();
            }
        });
        let writer = ProjectWriter::spawn();
        let project =
            ProjectSink { writer: writer.handle(), tx: msg_tx.clone(), wake: Arc::clone(&waker) };
        let mut threads = Vec::with_capacity(n);
        let pool = Arc::new(vect_perf::ThreadGroup::new());
        for i in 0..n {
            let group = Arc::clone(&pool);
            let jobs = Arc::clone(&inbox);
            let msgs = msg_tx.clone();
            let opened = Arc::clone(&opened);
            let wake = Arc::clone(&waker);
            let project = project.clone();
            let handle = analysis_thread(format!("vect-ui-worker-{i}"))
                .spawn(move || {
                    group.register_current();
                    run_one(jobs, opened, msgs, project, move || wake())
                })
                .unwrap_or_else(|e| panic!("vect-ui worker thread {i}: {e}"));
            threads.push(handle);
        }
        Self { jobs: inbox, pool, msgs: msg_rx, threads, writer, project, opened }
    }

    /// MG-3: вход пула для GUI-хоста MCP — чтения агента на слотах
    /// ([`WorkerPort::run_agent`]). Клонируемый, живёт в потоках tokio.
    pub(crate) fn port(&self) -> WorkerPort {
        WorkerPort { jobs: Arc::clone(&self.jobs), slots: Arc::clone(&self.opened) }
    }

    /// Потоки пула (LOG-1: CPU пула за время автоанализа).
    pub(crate) fn pool(&self) -> &Arc<vect_perf::ThreadGroup> {
        &self.pool
    }

    /// Задание без эпохи вкладки (открытие файла, проект, тесты).
    pub fn send(&self, job: Job) {
        self.send_tagged(0, job);
    }

    /// Задание от имени вкладки эпохи `epoch` (см. [`Opened::epoch`]).
    /// Задания проекта уходят писателю `.vectre`, остальные — в пул.
    pub fn send_tagged(&self, epoch: u64, job: Job) {
        route(&self.jobs, &self.project, epoch, job);
    }

    /// Клонируемый sender-handle: держит только `Arc<JobInbox>`, без
    /// receiver'а и pool-state. Нужен для потоков, что живут вне UI
    /// (`ProjectWatcher` — file-watcher `.vectre`, из notify-callback'а
    /// шлёт `Job::ReloadProjectOverlay`).
    pub fn sender(&self) -> WorkerSender {
        WorkerSender { jobs: Arc::clone(&self.jobs), project: self.project.clone() }
    }

    /// The pool still holds this image (its database answers snapshots / chunks).
    #[cfg(test)]
    pub fn is_open(&self, image_id: u64) -> bool {
        self.opened.contains(image_id)
    }

    /// Тесты: `f` на базе слота образа; клон уходит до возврата (держать его
    /// дольше — значит задержать барьер записи seed'ов).
    #[cfg(test)]
    pub(crate) fn with_slot<T>(
        &self,
        image_id: u64,
        f: impl FnOnce(&Database, ImageInput) -> T,
    ) -> Option<T> {
        let slot = self.opened.get(image_id)?;
        Some(f(&slot.db, slot.img))
    }

    /// Блокирующее ожидание ответа (тесты): спим на канале, а не опросом
    /// со `sleep` — под нагрузкой опрос с коротким пределом давал ложные
    /// падения. `None` — предел истёк или пул закрыт.
    #[cfg(test)]
    pub fn recv_tagged_within(&self, bound: Duration) -> Option<(u64, Msg)> {
        self.msgs.recv_timeout(bound).ok()
    }

    /// Ответ вместе с эпохой задания, которое его породило.
    pub fn try_recv_tagged(&self) -> Option<(u64, Msg)> {
        self.msgs.try_recv().ok()
    }

    /// UI-C-11 / ENG-7: остановить пул и дождаться потоков не дольше
    /// `timeout`. Discovery заданий с эпохой прерывается флагом отмены
    /// (UI-C-14); прочий долгий запрос прервать нельзя — такой поток
    /// остаётся отсоединённым и умирает с процессом; очередь при этом
    /// уже пуста, новых заданий он не возьмёт. `true` — все потоки вышли.
    ///
    /// Сначала пул закрывается — флаги отмены discovery поднимаются, и
    /// бегущие обходы раскручиваются, пока писатель проекта дописывает всё,
    /// что уже в его очереди (записи не теряются на выходе; ему — весь
    /// `timeout`). Пул ждём не дольше [`POOL_EXIT_WAIT`]: его задания только
    /// читают, терять в них нечего, а неотменяемый долгий запрос не должен
    /// держать окно на экране.
    pub fn shutdown(&mut self, timeout: Duration) -> bool {
        self.jobs.close();
        let flushed = self.writer.shutdown(timeout);
        let deadline = std::time::Instant::now() + timeout.min(POOL_EXIT_WAIT);
        while self.threads.iter().any(|t| !t.is_finished()) {
            if std::time::Instant::now() >= deadline {
                tracing::warn!("worker pool: a job is still running at shutdown — detached");
                self.threads.clear();
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
        for t in self.threads.drain(..) {
            if t.join().is_err() {
                tracing::warn!("worker pool thread ended with a panic");
            }
        }
        flushed
    }
}

/// Сколько выход ждёт потоки пула после писателя проекта: discovery
/// отменяется за миллисекунды (флаг смотрят внутри спуска по CFG), прочее
/// — отсоединяется и умирает с процессом.
const POOL_EXIT_WAIT: Duration = Duration::from_millis(750);

impl Drop for Worker {
    /// Потоки пула не переживают свой `Worker`: очередь закрывается,
    /// ждущие потоки выходят. Не ждём — `shutdown` делает это явно на
    /// выходе из программы.
    fn drop(&mut self) {
        self.jobs.close();
    }
}

/// Sender-only handle к `Worker::jobs`. `Clone` дешёвый (`Arc::clone`),
/// `Send + Sync`, безопасно шлётся в watcher-поток.
#[derive(Clone)]
pub struct WorkerSender {
    jobs: Arc<JobInbox>,
    project: ProjectSink,
}

impl WorkerSender {
    pub fn send(&self, job: Job) {
        route(&self.jobs, &self.project, 0, job);
    }

    /// UI-C-9: файл проекта ровно такой, каким его оставил наш писатель, —
    /// событие watcher'а — эхо нашей же записи.
    pub fn is_own_echo(&self, path: &Path) -> bool {
        self.project.writer.is_own_echo(path)
    }
}

/// MG-3 (спек MG §5.1): вход пула для чтений агента MCP. Держит очередь и
/// карту слотов — не UI: задания агента не проходят через UI-поток и не
/// ждут кадра.
#[derive(Clone)]
pub(crate) struct WorkerPort {
    jobs: Arc<JobInbox>,
    slots: Arc<Slots>,
}

impl WorkerPort {
    /// Поставить чтение агента на слот вкладки `tab` (id образа и эпоха
    /// App). Эпоха закрыта — `Err(SlotGone)`; пул остановлен — задание
    /// уронено (вызов получит «VectRE GUI is closing»). Дальше пул либо
    /// исполнит его на клоне слота, либо ответит «слота нет».
    pub(crate) fn run_agent(
        &self,
        tab: vect_mcp::TabRef,
        prio: vect_mcp::AgentPriority,
        job: vect_mcp::AgentJob,
    ) -> Result<(), vect_mcp::SlotGone> {
        if self.jobs.closed.load(Ordering::Relaxed) {
            drop(job);
            return Ok(());
        }
        if self.jobs.is_cancelled(tab.epoch) {
            return Err(vect_mcp::SlotGone);
        }
        self.jobs.push_tagged(tab.epoch, Job::Agent { image_id: tab.gui_id, prio, job });
        Ok(())
    }

    /// Версия списка функций слота вкладки для курсоров агента (спек MG
    /// §15): эпоха вкладки и число записей seed'ов её слота. Звать из
    /// задания агента, пока клон слота жив.
    pub(crate) fn slot_version(&self, tab: vect_mcp::TabRef) -> u64 {
        (tab.epoch << 32) ^ self.slots.write_generation(tab.gui_id)
    }

    /// Хост MCP останавливается: задания агента в очереди — уронить, идущие
    /// — остановить.
    pub(crate) fn drop_agent_work(&self) {
        self.jobs.drop_agent_work();
    }

    /// Пул остановлен (GUI закрывается).
    pub(crate) fn is_closed(&self) -> bool {
        self.jobs.closed.load(Ordering::Relaxed)
    }
}

/// Задание агента на потоке пула (спек MG §5.1): клон слота своей эпохи,
/// `run` под остановкой (её гасят закрытие эпохи и остановка хоста), место
/// в доле — назад при любом исходе. Паники `run` ловит сам; ответа в канал
/// UI нет.
fn run_agent_job(
    opened: &Slots,
    jobs: &JobInbox,
    epoch: u64,
    image_id: u64,
    prio: vect_mcp::AgentPriority,
    job: vect_mcp::AgentJob,
) {
    struct Finished<'a>(&'a JobInbox, vect_mcp::AgentPriority);
    impl Drop for Finished<'_> {
        fn drop(&mut self) {
            self.0.agent_finished(self.1);
        }
    }
    let _finished = Finished(jobs, prio);
    let _zone = prof_core::profile_scope!("job::agent", category = "job");
    let token = jobs.agent_register(epoch, job.stop_handle().clone());
    // Эпоху закрыли, пока задание стояло: остановка уже не дошла бы до него.
    if jobs.is_cancelled(epoch) {
        job.stop_handle().stop();
    }
    match slot_for(opened, image_id, epoch) {
        Some(slot) if !jobs.is_cancelled(epoch) => job.run(&slot.db, slot.img),
        _ => job.slot_gone(),
    }
    jobs.agent_unregister(token);
}

/// Общий будильник UI (зовётся после каждого ответа).
type Waker = Arc<dyn Fn() + Send + Sync>;

/// Задание читает или пишет `.vectre` — его выполняет писатель проекта.
fn is_project_job(job: &Job) -> bool {
    match job {
        Job::Open { path } => is_vectre_path(path),
        // `AddImage` — на пуле: хеш образа не держит ни файл, ни писателя
        // (RV-D 15); запись — короткий вызов писателя.
        Job::RemoveImage { .. }
        | Job::MoveImage { .. }
        | Job::PersistFunctionIndex { .. }
        | Job::ReloadProjectOverlay { .. }
        | Job::PeekProjectImages { .. }
        | Job::ProjectFile { .. }
        | Job::RenameFunction { .. }
        | Job::SetComment { .. }
        | Job::MakeFunction { .. } => true,
        _ => false,
    }
}

fn is_vectre_path(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some("vectre")
}

fn route(jobs: &JobInbox, project: &ProjectSink, epoch: u64, job: Job) {
    if is_project_job(&job) {
        project.submit(epoch, job);
    } else {
        jobs.push_tagged(epoch, job);
    }
}

/// Выход заданий проекта: писатель `.vectre` + канал ответов UI.
#[derive(Clone)]
struct ProjectSink {
    writer: WriterHandle,
    tx: Sender<(u64, Msg)>,
    wake: Waker,
}

impl ProjectSink {
    /// Поставить задание проекта в очередь писателя; ответ придёт в канал
    /// UI, как у задания пула. Писатель остановлен — ответ-отказ сразу.
    fn submit(&self, epoch: u64, job: Job) {
        let out = Out { tx: self.tx.clone(), epoch };
        let wake = Arc::clone(&self.wake);
        let fail = panic_fallback(&job);
        let queued = self.writer.submit({
            let out = out.clone();
            move |session| {
                let msg = run_project_job(session, job, &out, &*wake);
                let _ = out.send(msg);
                wake();
            }
        });
        if !queued {
            let _ = out.send(fail.into_msg("project writer is stopped".into()));
            (self.wake)();
        }
    }

    /// То же синхронно — для задания проекта, попавшего в пул в обход
    /// маршрута (не бывает, но ответ обязан прийти).
    fn run_sync(&self, job: Job, out: &Out) -> Msg {
        let fail = panic_fallback(&job);
        let out2 = out.clone();
        let wake = Arc::clone(&self.wake);
        let (tx, rx) = mpsc::channel();
        let queued = self.writer.submit(move |session| {
            let _ = tx.send(run_project_job(session, job, &out2, &*wake));
        });
        if !queued {
            return fail.into_msg("project writer is stopped".into());
        }
        rx.recv().unwrap_or_else(|_| fail.into_msg("project writer dropped the job".into()))
    }

    /// Прочитать из проекта на рабочем потоке (ждёт писателя). Только
    /// чтение: файл не меняется, старая схема не мигрирует.
    fn read<T: Send + 'static>(
        &self,
        project: &Path,
        f: impl FnOnce(&Project) -> Result<T, vect_project::Error> + Send + 'static,
    ) -> Result<T, String> {
        self.writer.read(project.to_path_buf(), f)
    }

    /// Записать в проект с рабочего потока (ждёт писателя).
    fn write<T: Send + 'static>(
        &self,
        project: &Path,
        f: impl FnOnce(&Project) -> Result<T, vect_project::Error> + Send + 'static,
    ) -> Result<T, String> {
        self.writer.call(project.to_path_buf(), f)
    }
}

/// Задание проекта на потоке писателя: паника не роняет писателя и даёт
/// честный ответ-отказ.
fn run_project_job(session: &mut Session, job: Job, out: &Out, wake: &dyn Fn()) -> Msg {
    let fail = panic_fallback(&job);
    match catch_unwind(AssertUnwindSafe(|| {
        crate::panic_hook::catching(|| handle_project_job(session, job, out, wake))
    })) {
        Ok(msg) => msg,
        Err(payload) => {
            let err = format!(
                "project writer panicked: {}",
                crate::panic_hook::payload_as_str(&*payload)
            );
            tracing::error!("{err}");
            let _ = out.send(Msg::WorkerPanicked { err: err.clone() });
            fail.into_msg(err)
        }
    }
}

fn run_one(
    jobs: Arc<JobInbox>,
    opened: Arc<Slots>,
    msgs: Sender<(u64, Msg)>,
    project: ProjectSink,
    wake: impl Fn(),
) {
    let upkeep = || {
        // BD-11: ответ ушёл — теперь вытеснить L2 слотов, у которых оно
        // назрело и чью базу никто не держит (модуль `slots`).
        let _upkeep = prof_core::profile_scope!("worker::upkeep", category = "worker");
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| opened.upkeep())) {
            tracing::error!("L2 upkeep panicked: {}", crate::panic_hook::payload_as_str(&*payload));
        }
    };
    while let Some((epoch, job)) = jobs.pop_wait() {
        // MG-3: чтение агента MCP — своим путём: ответа в канал UI нет, итог
        // уходит в задание; вытеснение L2 после него — общее (спек MG §5.3).
        let job = match job {
            Job::Agent { image_id, prio, job } => {
                if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                    run_agent_job(&opened, &jobs, epoch, image_id, prio, job);
                })) {
                    tracing::error!(
                        "agent job panicked: {}",
                        crate::panic_hook::payload_as_str(&*payload)
                    );
                }
                upkeep();
                continue;
            }
            other => other,
        };
        let fail = panic_fallback(&job);
        let out = Out { tx: msgs.clone(), epoch };
        let zone = job_zone(&job);
        // MG-1: ждущее конец discovery множество seed'ов ставится после того,
        // как список функций ушёл в UI (модуль `seeds`).
        let kick = match &job {
            Job::LoadFunctions { image_id, .. } => Some(*image_id),
            _ => None,
        };
        // MG-1: лёгкое чтение, отменённое записью seed'ов своего образа,
        // повторяется один раз (модуль `slots`, барьер записи). Число записей
        // образа снимается до того, как задание возьмёт слот.
        let spare = retry_copy(&job).map(|(id, again)| (id, opened.write_generation(id), again));
        let attempt = |job: Job| {
            catch_unwind(AssertUnwindSafe(|| {
                crate::panic_hook::catching(|| {
                    try_cancellable(&jobs, epoch, &fail, || {
                        handle_job(&opened, &jobs, &project, job, &out, &wake)
                    })
                })
            }))
        };
        let mut ran = attempt(job);
        if let Ok(None) = &ran
            && let Some((image_id, before, again)) = spare
            && opened.write_generation(image_id) != before
        {
            tracing::debug!(image_id, "a read cancelled by a seed write — retried once");
            ran = attempt(again);
        }
        let msg = match ran {
            Ok(Some(msg)) => msg,
            Ok(None) => fail.clone().into_msg("query cancelled".into()),
            Err(payload) => {
                let err =
                    format!("worker panicked: {}", crate::panic_hook::payload_as_str(&*payload));
                tracing::error!("{err}");
                // UI-C-7: пойманная паника — тост, не модальное окно.
                let _ = out.send(Msg::WorkerPanicked { err: err.clone() });
                fail.into_msg(err)
            }
        };
        drop(zone);
        if out.send(msg).is_err() {
            break;
        }
        wake();
        if let Some(image_id) = kick
            && let Err(payload) =
                catch_unwind(AssertUnwindSafe(|| seeds::kick(&opened, &jobs, epoch, image_id)))
        {
            tracing::error!("seed kick panicked: {}", crate::panic_hook::payload_as_str(&*payload));
        }
        upkeep();
    }
}

/// MG-1: копия лёгкого чтения для повтора после отмены записью seed'ов
/// (`Slots::write`) — с образом, чьи записи сверяются. Чтения безопасно
/// повторять: они ничего не пишут. Остальные задания — `None`: запись
/// проекта, открытие, discovery (её запись не отменяет — seed'ы ждут её
/// конца), свои задания seed'ов.
fn retry_copy(job: &Job) -> Option<(u64, Job)> {
    let again = match job {
        Job::Snapshot {
            image_id,
            addr,
            rva,
            names,
            prev_addr,
            next_addr,
            light,
            background,
            generation,
            open_gen,
            names_version,
        } => Job::Snapshot {
            image_id: *image_id,
            addr: *addr,
            rva: *rva,
            names: Arc::clone(names),
            prev_addr: *prev_addr,
            next_addr: *next_addr,
            light: *light,
            background: *background,
            generation: *generation,
            open_gen: *open_gen,
            names_version: *names_version,
        },
        Job::ListingChunk { image_id, key, names, comments, generation } => Job::ListingChunk {
            image_id: *image_id,
            key: *key,
            names: Arc::clone(names),
            comments: Arc::clone(comments),
            generation: *generation,
        },
        Job::Xrefs { image_id, addr, names, names_version } => Job::Xrefs {
            image_id: *image_id,
            addr: *addr,
            names: Arc::clone(names),
            names_version: *names_version,
        },
        Job::Search { image_id, seq, mode, query, addr, options, overlay, names } => Job::Search {
            image_id: *image_id,
            seq: *seq,
            mode: *mode,
            query: query.clone(),
            addr: *addr,
            options: options.clone(),
            overlay: overlay.clone(),
            names: Arc::clone(names),
        },
        Job::DataNames { image_id } => Job::DataNames { image_id: *image_id },
        Job::LoadStrings { image_id } => Job::LoadStrings { image_id: *image_id },
        Job::StringXrefs { image_id, functions_version } => {
            Job::StringXrefs { image_id: *image_id, functions_version: *functions_version }
        }
        _ => return None,
    };
    let image_id = match &again {
        Job::Snapshot { image_id, .. }
        | Job::ListingChunk { image_id, .. }
        | Job::Xrefs { image_id, .. }
        | Job::Search { image_id, .. }
        | Job::DataNames { image_id }
        | Job::LoadStrings { image_id }
        | Job::StringXrefs { image_id, .. } => *image_id,
        _ => return None,
    };
    Some((image_id, again))
}

/// Зона профайлера на задание пула — по виду задания, чтобы статистика и
/// «найти зону» делили автоанализ, клики, чанки листинга и поиск.
/// Выключенная запись — одна загрузка флага на задание.
fn job_zone(job: &Job) -> prof_core::Guard<'static> {
    use prof_core::profile_scope as zone;
    match job {
        Job::Open { .. } => zone!("job::open", category = "job"),
        Job::AddImage { .. } => zone!("job::add_image", category = "job"),
        Job::RemoveImage { .. } => zone!("job::remove_image", category = "job"),
        Job::MoveImage { .. } => zone!("job::move_image", category = "job"),
        Job::CloseImage { .. } => zone!("job::close_image", category = "job"),
        Job::ProbeSample { .. } => zone!("job::probe_sample", category = "job"),
        Job::LoadFunctions { .. } => zone!("job::load_functions", category = "job"),
        Job::PersistFunctionIndex { .. } => zone!("job::persist_index", category = "job"),
        Job::ReloadProjectOverlay { .. } => zone!("job::reload_overlay", category = "job"),
        Job::ProjectFile { .. } => zone!("job::project_file", category = "job"),
        Job::PeekProjectImages { .. } => zone!("job::peek_project", category = "job"),
        Job::Snapshot { light: true, .. } => zone!("job::snapshot_light", category = "job"),
        Job::Snapshot { .. } => zone!("job::snapshot", category = "job"),
        Job::Search { .. } => zone!("job::search", category = "job"),
        Job::LoadCatalog { .. } => zone!("job::load_catalog", category = "job"),
        Job::LoadStrings { .. } => zone!("job::load_strings", category = "job"),
        Job::StringXrefs { .. } => zone!("job::string_xrefs", category = "job"),
        Job::DataNames { .. } => zone!("job::data_names", category = "job"),
        Job::RenameFunction { .. } => zone!("job::rename", category = "job"),
        Job::SetComment { .. } => zone!("job::comment", category = "job"),
        Job::MakeFunction { .. } => zone!("job::make_function", category = "job"),
        Job::ApplySeeds { .. } => zone!("job::apply_seeds", category = "job"),
        Job::RefreshFunctions { .. } => zone!("job::refresh_functions", category = "job"),
        Job::ListingChunk { .. } => zone!("job::listing_chunk", category = "job"),
        Job::Xrefs { .. } => zone!("job::xrefs", category = "job"),
        Job::VerifySampleChecksum { .. } => zone!("job::verify_checksum", category = "job"),
        Job::Agent { .. } => zone!("job::agent", category = "job"),
    }
}

/// UI-C-14: задание эпохи идёт с её флагом отмены discovery на потоке —
/// закрытие вкладки прерывает `functions` (и всё, что его ждёт) раскруткой
/// с `salsa::Cancelled`: memo не пишется, следующий вызов считает заново.
/// Отмена — не паника: ответ-отказ задания (UI отбросит его по эпохе), без
/// тоста. У задания без эпохи флага нет, но отмену salsa оно ловит так же.
#[cfg(test)]
fn run_cancellable(
    jobs: &JobInbox,
    epoch: u64,
    fail: &PanicFallback,
    body: impl FnOnce() -> Msg,
) -> Msg {
    try_cancellable(jobs, epoch, fail, body)
        .unwrap_or_else(|| fail.clone().into_msg("query cancelled".into()))
}

/// `run_cancellable` без ответа на отмену, которая пришла не закрытием
/// эпохи: `None` — запрос отменила salsa (запись seed'ов в другом клоне,
/// `Slots::write`), решать вызывающему — повторить или отказать.
fn try_cancellable(
    jobs: &JobInbox,
    epoch: u64,
    fail: &PanicFallback,
    body: impl FnOnce() -> Msg,
) -> Option<Msg> {
    // Задание без эпохи флага не получает, но отмена salsa (патч в другом
    // клоне, ожидающая запись) доходит и до него — ловить её надо всегда,
    // иначе она всплывает тостом «worker panicked» (RV-C 19).
    let caught = match jobs.cancel_flag(epoch) {
        Some(flag) => {
            vect_db::catch_cancelled(|| vect_db::queries::with_discovery_cancel(flag, body))
        }
        None => vect_db::catch_cancelled(body),
    };
    match caught {
        Some(msg) => Some(msg),
        None if jobs.is_cancelled(epoch) => {
            tracing::debug!(epoch, "job of a closed tab cancelled");
            Some(fail.clone().into_msg("image closed while loading".into()))
        }
        None => None,
    }
}

fn handle_job(
    opened: &Slots,
    jobs: &JobInbox,
    project: &ProjectSink,
    job: Job,
    msgs: &Out,
    wake: &impl Fn(),
) -> Msg {
    if is_project_job(&job) {
        return project.run_sync(job, msgs);
    }
    match job {
        Job::Open { path } => {
            let _ = emit_progress(
                msgs,
                &wake,
                AnalysisTask::Open,
                AnalysisPhase::Reading,
                Some(0.1),
                path.display().to_string(),
            );
            match open_scratch(&path) {
                Ok(image) => Msg::OpenedScratch { image },
                Err(err) => Msg::OpenFailed { err },
            }
        }
        Job::AddImage { project: project_path, path } => {
            let _ = emit_progress(
                msgs,
                &wake,
                AnalysisTask::Open,
                AnalysisPhase::Reading,
                Some(0.2),
                path.display().to_string(),
            );
            match add_image_to_project(project, &project_path, &path) {
                Ok(image) => Msg::AddedImage { image },
                Err(err) => Msg::OpenFailed { err },
            }
        }
        Job::RemoveImage { .. }
        | Job::MoveImage { .. }
        | Job::PersistFunctionIndex { .. }
        | Job::ReloadProjectOverlay { .. }
        | Job::PeekProjectImages { .. }
        | Job::ProjectFile { .. }
        | Job::RenameFunction { .. }
        | Job::SetComment { .. }
        | Job::MakeFunction { .. } => project.run_sync(job, msgs),
        Job::CloseImage { image_id } => {
            // Drop outside the lock: the database may be large. С эпохой —
            // только слот этой или более ранней эпохи: вкладка с тем же id,
            // открытая заново, держит свой (UI-V-1).
            opened.remove(image_id, msgs.epoch, false);
            Msg::ImageClosed { image_id }
        }
        Job::ProbeSample { image_id, path } => {
            let _ = emit_progress(
                msgs,
                &wake,
                AnalysisTask::Open,
                AnalysisPhase::Parsing,
                Some(0.15),
                path.display().to_string(),
            );
            Msg::SampleProbed { image_id, probe: SampleProbe::probe(&path) }
        }
        Job::LoadFunctions { image_id, path, pdb, overlay, project: project_path, sha } => {
            let project_io = project;
            let project = project_path;
            let perf = perf::Sink::new(image_id, &path, sha, msgs, jobs, wake);
            let task = AnalysisTask::Functions { image_id };
            let epoch = msgs.epoch;
            // UI-C-14: вкладку закрыли, пока задание шло — дальше не
            // считаем и слот в карту не кладём. Ответ всё равно уйдёт, но
            // UI его отбросит по эпохе.
            let cancelled = || jobs.is_cancelled(epoch);
            let closed_msg =
                || Msg::Failed { image_id, rva: None, err: "image closed while loading".into() };
            if cancelled() {
                return closed_msg();
            }
            let mut report = |phase: AnalysisPhase, frac: Option<f32>, detail: String| {
                let _ = emit_progress(msgs, &wake, task, phase, frac, detail);
            };
            // B9b: пользовательские seed'ы из `.vectre`, чтобы discovery
            // сразу включила их в `functions_of`. Проекта нет — пустой
            // список. Ошибка чтения таблицы — пусто с warn'ом; не
            // роняем LoadFunctions из-за отсутствующей / битой таблицы.
            //
            // UI-C-12: отказ чтения — не «seed'ов нет»: UI узнаёт об этом
            // и не сохраняет индекс, посчитанный без них.
            let user_seeds: Arc<[u64]> = match project.as_deref() {
                Some(p) => match load_user_seeds(project_io, p, image_id) {
                    Ok(seeds) => seeds,
                    Err(err) => {
                        tracing::warn!(image_id, %err, "user_functions read failed");
                        let _ = msgs.send(Msg::SeedsUnreadable { image_id, err });
                        wake();
                        Arc::from(Vec::<u64>::new())
                    }
                },
                None => Arc::from(Vec::<u64>::new()),
            };
            // RV-D 16: из чего посчитан список — снимается до чтения образа:
            // файл, пересобранный во время или после анализа, с этим
            // отпечатком уже не совпадёт, и сохранённый индекс устареет.
            let source = vect_project::IndexSource::capture(&path, &user_seeds).ok();
            // MG-3: ключ `imgN` агента — здесь, не на UI-потоке.
            let key = vect_project::canonical_path(&path).ok();
            let slot_refused = std::cell::Cell::new(false);
            let on_slot_open = |slot: &Opened, base: u64, entry: Option<u64>| {
                // D3: слот вставляем в карту сразу, до discovery, и тут же
                // шлём `Msg::Opened`. `request_chunks` в UI снимает свои
                // ворота по этому сообщению — линейная развёртка листинга
                // видна через ~1 с после открытия, а не через минуты.
                let bits = slot.bits;
                // Единственный клон DumpMeta за открытие: UI держит его
                // в `App::dump_meta`, воркер после `Msg::Opened` его
                // больше не читает. Для PE-образа возвращается None.
                let dump_meta = slot.img.parsed(&slot.db).dump_meta().cloned().map(Box::new);
                let facts = vect_db::discovery_facts(&slot.db, slot.img);
                let image = Arc::clone(slot.img.parsed(&slot.db));
                let mut slot = slot.clone();
                slot.epoch = epoch;
                if !opened.insert(jobs, image_id, slot) {
                    slot_refused.set(true);
                    return;
                }
                let _ = msgs.send(Msg::Opened {
                    image_id,
                    bits,
                    base,
                    entry,
                    dump_meta,
                    facts,
                    source: source.clone(),
                    image: Some(image),
                    key: key.clone(),
                });
                wake();
            };
            // UI-C-5 (аудит 2026-09-23): только новые строки с прошлой
            // пачки — раньше каждые 64 строки уходил весь накопленный список
            // (O(n²) копий на 50k функций).
            let sent = std::cell::Cell::new(0usize);
            let on_partial = |partial: &[FunctionRow]| {
                let from = sent.get().min(partial.len());
                sent.set(partial.len());
                let _ = msgs.send(Msg::FunctionsPartial {
                    image_id,
                    bits: 0,
                    base: 0,
                    entry: None,
                    rows: partial[from..].to_vec(),
                });
                wake();
            };
            let should_stop = || cancelled() || slot_refused.get();
            // LOG-1: «поиск» из индекса проекта — чтение индекса и строк,
            // открытие слота внутри не считается (у него свой отчёт).
            let mut index_phase = Some(perf.begin(vect_perf::Phase::Discovery));
            let cached = match project.as_ref() {
                Some(project_path) => try_load_function_index(project_io, project_path, image_id),
                None => Ok(None),
            };
            // Кэш экономит discovery, но не открытие: без `Opened` у
            // воркера каждый снимок/чанк/поиск отвечал бы «image is not
            // loaded» (8a9bb21). P7.4: индекс годен, только если факты rdex
            // свежеоткрытого образа — те, из которых он посчитан
            // (`discovery_facts`); иначе (обновление rdex при том же файле,
            // индекс до P7.4) — полное обнаружение на том же слоте (образ
            // второй раз не разбирается).
            enum Cached {
                Fresh(vect_project::FunctionIndex, Opened, String),
                Stale(Opened),
                Absent,
            }
            let cached = match cached {
                Ok(Some(cached)) => {
                    if let Some(g) = &mut index_phase {
                        g.pause();
                    }
                    let slot = perf
                        .open(&path, || open_slot(&path, pdb.as_deref(), Arc::clone(&user_seeds)));
                    if let Some(g) = &mut index_phase {
                        g.resume();
                    }
                    let slot = match slot {
                        Ok(s) => s,
                        Err(err) => {
                            if let Some(g) = index_phase.take() {
                                g.discard();
                            }
                            return Msg::Failed { image_id, rva: None, err };
                        }
                    };
                    let facts = vect_db::discovery_facts(&slot.db, slot.img);
                    if cached.facts == facts {
                        Cached::Fresh(cached, slot, facts)
                    } else {
                        tracing::info!(
                            image_id,
                            "saved function index is stale (rdex facts changed)"
                        );
                        Cached::Stale(slot)
                    }
                }
                _ => Cached::Absent,
            };
            let (cached, reopened) = match cached {
                Cached::Fresh(index, slot, facts) => (Some((index, slot, facts)), None),
                Cached::Stale(slot) => (None, Some(slot)),
                Cached::Absent => (None, None),
            };
            if cached.is_none()
                && let Some(g) = index_phase.take()
            {
                g.discard();
            }
            let out = if let Some((cached, mut slot, facts)) = cached {
                slot.epoch = epoch;
                // Кэш = список функций уже финальный: клон в карте и
                // локальный клон делят Arc<AtomicBool>; поднимаем один
                // раз до вставки — build_chunk сразу пойдёт по полному
                // пути. Адреса индекса — список UI для разницы живых
                // seed'ов (модуль `seeds`).
                let mut addrs: Vec<u64> = cached.rows.iter().map(|r| r.addr).collect();
                addrs.sort_unstable();
                addrs.dedup();
                seeds::finish_discovery(&slot, &addrs);
                // RV-H H3: из индекса берутся только адреса. Ключ — заново
                // по адресу (индекс прежних сборок держал у функций ниже
                // базы дампа RVA 0), имя — заново из overlay проекта сейчас,
                // экспорта и PDB: имя в индексе — снимок на момент
                // сохранения, а переименование (UI, MCP) индекс не пишет —
                // иначе после перезапуска вернулось бы старое имя.
                let rows = cached_rows(&slot, &cached, &overlay);
                let image = Arc::clone(slot.img.parsed(&slot.db));
                if !opened.insert(jobs, image_id, slot) {
                    if let Some(g) = index_phase.take() {
                        g.finish(perf.stopped(), vect_perf::Detail::Discovery(stopped_discovery()));
                    }
                    return closed_msg();
                }
                let _ = msgs.send(Msg::Opened {
                    image_id,
                    bits: cached.bits,
                    base: cached.base,
                    entry: cached.entry,
                    // Кэш-путь только для PE (у минидампа
                    // `try_load_function_index` возвращает Ok(None)):
                    // DumpMeta прилетит следующим `Msg::Opened`, если
                    // образ на самом деле минидамп, — но кэш
                    // отрабатывает только для .exe/.dll.
                    dump_meta: None,
                    facts,
                    source: source.clone(),
                    image: Some(image),
                    key: key.clone(),
                });
                let _ = emit_progress(
                    msgs,
                    &wake,
                    task,
                    AnalysisPhase::Symbols,
                    Some(1.0),
                    format!("{} cached functions", cached.rows.len()),
                );
                if let Some(g) = index_phase.take() {
                    g.finish(
                        vect_perf::Outcome::Completed,
                        vect_perf::Detail::Discovery(vect_perf::DiscoveryStats {
                            functions: rows.len(),
                            cached: true,
                            sources: None,
                        }),
                    );
                }
                Ok(Loaded { rows, bits: cached.bits, base: cached.base, entry: cached.entry })
            } else {
                load_functions(
                    &path,
                    pdb.as_deref(),
                    &overlay,
                    Arc::clone(&user_seeds),
                    reopened,
                    task,
                    msgs,
                    &perf,
                    &mut report,
                    on_slot_open,
                    on_partial,
                    &should_stop,
                )
            };
            if should_stop() {
                // Слот мог успеть попасть в карту до отмены: снимаем свою
                // эпоху, чужую (более позднюю) не трогаем.
                opened.remove(image_id, epoch, true);
                return closed_msg();
            }
            match out {
                Ok(loaded) => Msg::Functions {
                    image_id,
                    bits: loaded.bits,
                    base: loaded.base,
                    entry: loaded.entry,
                    rows: loaded.rows,
                },
                Err(err) => Msg::Failed { image_id, rva: None, err },
            }
        }

        Job::Snapshot {
            image_id,
            addr,
            rva,
            names,
            prev_addr,
            next_addr,
            light,
            background: _,
            generation,
            open_gen,
            names_version,
        } => {
            if !light && generation < jobs.latest_interactive_gen.load(Ordering::Relaxed) {
                return Msg::Superseded { image_id, rva };
            }
            let task = AnalysisTask::Snapshot { image_id };
            // Interactive (full) snapshots must not drive the IDA progress strip -
            // that made the bar restart on every address click after autoanalyze.
            let mut report = |phase: AnalysisPhase, frac: Option<f32>, detail: String| {
                if light {
                    let _ = emit_progress(msgs, &wake, task, phase, frac, detail);
                }
            };
            // BD-11: автоанализ уступает назревшему вытеснению L2 (`slots`).
            if light {
                opened.yield_to_upkeep(image_id);
            }
            let out = match slot_for(opened, image_id, msgs.epoch) {
                Some(slot) => {
                    snapshot_of(&slot, addr, prev_addr, next_addr, light, &names, &mut report)
                }
                None => Err("image is not loaded".into()),
            };
            match out {
                // RV-H H3 (17): снимок помнит версию имён, с которой
                // напечатан, — UI перезапросит его, когда имена сменятся.
                Ok(snap) => Msg::Snapshot {
                    image_id,
                    rva,
                    snap: FunctionSnapshot { names_version, ..snap },
                    open_gen,
                },
                Err(err) => Msg::Failed { image_id, rva: Some(rva), err },
            }
        }
        Job::LoadCatalog { image_id, path, pdb } => match load_catalog(&path, pdb.as_deref()) {
            Ok(cat) => Msg::Catalog {
                image_id,
                imports: cat.imports,
                exports: cat.exports,
                types: cat.types,
            },
            Err(err) => Msg::CatalogFailed { image_id, err },
        },
        Job::LoadStrings { image_id } => match slot_for(opened, image_id, msgs.epoch) {
            Some(slot) => {
                let parsed = slot.img.parsed(&slot.db);
                let ss = strings_of(&slot.db, slot.img);
                let seg_of = |addr: u64| {
                    parsed
                        .sections()
                        .iter()
                        .find(|s| (s.start..s.end).contains(&addr))
                        .map(|s| s.name.clone())
                        .unwrap_or_default()
                };
                let rows: Vec<StrRow> = ss
                    .iter()
                    .map(|s| {
                        let unit = if matches!(s.kind, StringKind::Utf16) { 2 } else { 1 };
                        let len = (s.text.chars().count() as u64) * unit as u64;
                        StrRow {
                            addr: s.addr,
                            segment: seg_of(s.addr),
                            len,
                            kind: s.kind,
                            text: s.text.clone(),
                        }
                    })
                    .collect();
                Msg::Strings { image_id, rows }
            }
            None => Msg::StringsFailed { image_id, err: "image is not loaded".into() },
        },
        Job::StringXrefs { image_id, functions_version } => {
            let counts = match slot_for(opened, image_id, msgs.epoch) {
                // Как у `Job::Xrefs` (UI-C-13): до конца discovery
                // `functions_of` занял бы поток пула на минуты.
                Some(slot) if slot.functions_final.load(Ordering::Relaxed) => {
                    Some(string_xref_counts(&slot))
                }
                _ => None,
            };
            Msg::StringXrefs { image_id, functions_version, counts }
        }
        Job::ApplySeeds { image_id, rev, seeds } => {
            seeds::apply(opened, jobs, msgs.epoch, image_id, rev, &seeds)
        }
        Job::RefreshFunctions { image_id } => seeds::refresh(opened, jobs, msgs.epoch, image_id),
        Job::DataNames { image_id } => {
            let names = slot_for(opened, image_id, msgs.epoch)
                .map(|slot| data_names(&slot))
                .unwrap_or_default();
            Msg::DataNames { image_id, names: Arc::new(names) }
        }
        Job::ListingChunk { image_id, key, names, comments, generation } => {
            match slot_for(opened, image_id, msgs.epoch) {
                Some(slot) => {
                    let (lines, arrows) = build_chunk(&slot, key, &names, &comments);
                    Msg::ListingChunk { image_id, key, lines, arrows, generation }
                }
                None => {
                    Msg::ListingChunkFailed { image_id, key, err: "image is not loaded".into() }
                }
            }
        }
        Job::Xrefs { image_id, addr, names, names_version } => {
            let (to, from) = match slot_for(opened, image_id, msgs.epoch) {
                // UI-C-13: до конца discovery `functions_of` блокировал бы
                // поток пула на минуты — отвечаем сразу пустым.
                Some(slot) if !slot.functions_final.load(Ordering::Relaxed) => {
                    tracing::debug!(image_id, addr, "xrefs: discovery still running");
                    (Vec::new(), Vec::new())
                }
                Some(slot) => xrefs_of(&slot, addr, &names),
                None => {
                    tracing::debug!(image_id, addr, "xrefs: image is not loaded");
                    (Vec::new(), Vec::new())
                }
            };
            Msg::Xrefs { image_id, addr, to, from, names_version }
        }
        Job::Search { image_id, seq, mode, query, addr, options, overlay, names } => {
            let task = AnalysisTask::Search { image_id };
            let _ =
                emit_progress(msgs, &wake, task, AnalysisPhase::Search, Some(0.3), query.clone());
            let out = match slot_for(opened, image_id, msgs.epoch) {
                Some(slot) => search_of(&slot, mode, &query, addr, &options, &overlay, &names),
                None => Err("image is not loaded".into()),
            };
            match out {
                Ok(hits) => Msg::Search { image_id, seq, hits },
                Err(err) => Msg::SearchFailed { image_id, seq, err },
            }
        }
        Job::VerifySampleChecksum { image_id, path, expected, name, expected_short } => {
            // D2-B1: I/O + sha256 на воркере, не на UI-потоке. Для 300 MB
            // DLL это сотни мс — секунды, ранее замораживало UI на
            // каждом `activate_sample`.
            // Потоково: многогигабайтный дамп целиком в память не читается.
            let before = vect_project::FileMeta::of(&path).ok();
            let (warning, verified) = match vect_project::hash_file(&path) {
                Ok(now) if now != expected => {
                    let seen_short: String = now[..4].iter().map(|b| format!("{b:02x}")).collect();
                    let warning =
                        format!("семпл изменился: {name} (sha {expected_short} → {seen_short})");
                    (Some(warning), None)
                }
                Ok(_) => {
                    // Файл не менялся, пока считался хеш: отпечаток до —
                    // отпечаток байтов, чей хеш совпал.
                    let after = vect_project::FileMeta::of(&path).ok();
                    (None, before.filter(|b| after.as_ref() == Some(b)))
                }
                Err(e) => (Some(format!("не удалось прочитать семпл {name}: {e}")), None),
            };
            Msg::ChecksumVerified { image_id, warning, verified }
        }
        // MG-3: `run_one` исполняет задания агента своим путём
        // (`run_agent_job`) до этого разбора; сюда задание агента попадает
        // только по ошибке маршрута — агенту «слота нет», в журнал — ошибка.
        Job::Agent { job, .. } => {
            job.slot_gone();
            let err = "an agent job took the pool path of the UI".to_owned();
            tracing::error!("{err}");
            Msg::WorkerPanicked { err }
        }
    }
}

#[derive(Clone)]
enum PanicFallback {
    ImageClosed { image_id: u64 },
    DataNames { image_id: u64 },
    ListingChunkFailed { image_id: u64, key: u64 },
    Xrefs { image_id: u64, addr: u64, names_version: u64 },
    Renamed { image_id: u64, rva: u64, ticket: u64 },
    CommentSet { image_id: u64, rva: u64, ticket: u64 },
    UserFunctionAdded { image_id: u64, rva: u64, ticket: u64 },
    Seeds { image_id: u64, rev: u64 },
    OpenFailed,
    SampleProbed(u64),
    Failed { image_id: u64, rva: Option<u64> },
    SearchFailed { image_id: u64, seq: u64 },
    CatalogFailed { image_id: u64 },
    StringsFailed { image_id: u64 },
    StringXrefs { image_id: u64, functions_version: u64 },
    FunctionIndexSaved { image_id: u64 },
    OverlayReloadFailed(PathBuf),
    ProjectImages(PathBuf),
    ProjectFile(ProjectFileOp),
    ChecksumVerified { image_id: u64 },
    Agent,
}

/// Баннер документа (B5): шапка из `Comment`-строк над первой секцией —
/// имя файла, SHA-256, формат/разрядность, imagebase, entry, число секций,
/// краткий список секций, PDB, диагностики загрузчика. Все строки идут
/// как `LineKind::Comment` с адресом `first_section.start` (клик по любой
/// строке ведёт на начало кода), без байтов.
///
/// SHA-256 считается лениво через `Arc<OnceLock>` в `Opened.digest`:
/// первый вызов читает файл целиком, повторные — lookup.
///
/// D1-F5 (2026-09-23): собранный `Vec<Line>` кэшируется в
/// `slot.banner: Arc<OnceLock<Vec<Line>>>`. Баннер зависит только от
/// свойств файла (SHA-256, imagebase, entry, секции, PDB, диагностики
/// PE-парсера) — а всё это фиксировано на время жизни слота, — поэтому
/// одного вычисления на весь прогон достаточно. Каллер получает клон;
/// клон `Vec<Line>` (Line — короткая тегированная запись без больших
/// String'ов внутри) кратно дешевле повторной сборки, где SHA-256
/// потенциально снова читает файл, а `header_meta_wrapped` крутит
/// десятки строк.
fn banner_lines(slot: &Opened) -> Vec<Line> {
    slot.banner.get_or_init(|| build_banner_lines(slot)).clone()
}

fn build_banner_lines(slot: &Opened) -> Vec<Line> {
    use std::fmt::Write as _;

    let parsed = slot.img.parsed(&slot.db);
    let sections = parsed.sections();
    let Some(first) = sections.iter().map(|s| s.start).min() else {
        return Vec::new();
    };
    let seg = sections.iter().find(|s| s.start == first).map(|s| s.name.as_str()).unwrap_or("");

    let sha = slot.digest.get_or_init(|| {
        // Потоком — файл образа целиком в память не читается.
        vect_project::hash_file(Path::new(&slot.path))
            .map(|digest| {
                digest.iter().fold(String::with_capacity(64), |mut s, b| {
                    let _ = write!(s, "{b:02x}");
                    s
                })
            })
            .unwrap_or_else(|_| "?".to_string())
    });

    let bits = slot.bits;
    let base = parsed.base();
    let arch = if bits == 64 { "AMD64" } else { "80386" };
    let entry_text =
        parsed.entry_point().map(|e| format!("{e:X}h")).unwrap_or_else(|| "none".to_string());
    let has_pdb = slot.img.pdb(&slot.db).is_some();
    let pdb_text = if has_pdb { "loaded".to_string() } else { "not found".to_string() };

    let mut texts: Vec<String> = Vec::new();
    // Фирменная подпись — как IDA пишет `Auto-analysis by IDA Pro …`.
    // Три строки в начале, отдельно от машинной метаданной образа.
    texts.push("Analyzed by     : VectRE".to_string());
    texts.push("Author          : ︻┻┳══━一 Pl∀tonシ".to_string());
    texts.push("Built with      : Claude & Grok".to_string());
    texts.push(String::new());
    texts.push(format!("File Name       : {}", slot.path));
    // SHA256 — 64 hex-цифры. Одна строка шире типового окна листинга.
    // Общий hard-wrap `header_meta_wrapped` разрезал бы её посередине
    // по границе слова (пробелов нет — принудительный разрез в
    // случайной позиции). Здесь свой семантический split: две половины
    // по 32 hex-а — первая с ключом, вторая с 18-пробельной паддинг-
    // строкой, ровно под колонкой значения. Читается как в WinDbg
    // `dumpbin /headers`.
    if sha.len() == 64 {
        texts.push(format!("SHA256          : {}", &sha[..32]));
        texts.push(format!("                  {}", &sha[32..]));
    } else {
        texts.push(format!("SHA256          : {sha}"));
    }
    texts.push(format!("Format          : Portable executable for {arch} (PE)"));
    texts.push(format!("Imagebase       : {base:X}h"));
    texts.push(format!("Entry point     : {entry_text}"));
    texts.push(format!("Sections        : {}", sections.len()));
    for s in sections.iter().take(16) {
        let kind = if s.executable { "code" } else { "data" };
        let mut line = String::new();
        let _ = write!(line, "  {:<10} {:X}h-{:X}h  {kind}", s.name, s.start, s.end);
        texts.push(line);
    }
    if sections.len() > 16 {
        texts.push(format!("  … {} more sections", sections.len() - 16));
    }
    texts.push(format!("PDB             : {pdb_text}"));
    // T8 (rdex 4a6cc98): что писатель дампа оставил в потоках
    // Comment* / MiscInfo. Для PE `dump_meta()` возвращает None и
    // блок целиком пропускается.
    if let Some(meta) = parsed.dump_meta() {
        push_dump_meta(&mut texts, meta);
    }
    // F26: у дампа — и заметки обхода релокаций его модулей (лениво, в
    // `pointer_relocations`, который чанк уже спросил раньше баннера). При
    // открытии их ещё нет, и тост открытия их не видел — в консоль здесь.
    let diags = vect_db::image_diagnostics(&slot.db, slot.img);
    for d in &diags[parsed.diagnostics().len().min(diags.len())..] {
        tracing::warn!(image = %slot.path, "{d}");
    }
    if diags.is_empty() {
        texts.push("Diagnostics     : (none)".to_string());
    } else {
        texts.push(format!("Diagnostics     : {} entries", diags.len()));
        // Длинные диагностики режет `header_meta_wrapped` на этапе
        // сборки (widget-wrap выключен, см. `listing_pane::config`):
        // каждый кусок — своя `LineKind::Comment` с общим адресом,
        // продолжения — с двухпробельным hanging-indent под `  · `.
        for d in diags.iter().take(8) {
            texts.push(format!("  · {}", d.trim_end()));
        }
        if diags.len() > 8 {
            texts.push(format!("  · … {} more", diags.len() - 8));
        }
    }
    texts.push(String::new());

    texts.into_iter().flat_map(|t| line_build::header_meta_wrapped(first, seg, &t)).collect()
}

/// Строки баннера для минидампа поверх PE-полей: `CommentStreamA` /
/// `CommentStreamW` (10, 11) и `MiscInfoStream` (15) — что писатель
/// дампа зафиксировал о процессе. Пропускаем пустые поля, чтобы блок
/// не расплывался у дампов, где писатель включил только заголовки.
fn push_dump_meta(texts: &mut Vec<String>, meta: &vect_image::DumpMeta) {
    // EXT-1: модули без страниц в дампе — сколько пришло с диска.
    if !meta.headerless_modules.is_empty() {
        let disk = meta.headerless_modules.iter().filter(|m| m.from_disk).count();
        let missing = meta.headerless_modules.len() - disk;
        texts.push(format!(
            "Module images   : {disk} read from disk, {missing} not found (no page in the dump)"
        ));
    }
    let has_extras = meta.exception.is_some()
        || !meta.thread_ids.is_empty()
        || !meta.handles.is_empty()
        || !meta.unloaded_modules.is_empty();
    if meta.comment_a.is_none()
        && meta.comment_w.is_none()
        && meta.misc_info.is_none()
        && !has_extras
    {
        return;
    }
    if let Some(c) = &meta.comment_a {
        let one = c.lines().next().unwrap_or("").trim();
        if !one.is_empty() {
            texts.push(format!("Comment (A)     : {one}"));
        }
    }
    if let Some(c) = &meta.comment_w {
        let one = c.lines().next().unwrap_or("").trim();
        if !one.is_empty() {
            texts.push(format!("Comment (W)     : {one}"));
        }
    }
    let Some(mi) = &meta.misc_info else {
        return;
    };
    if let Some(pid) = mi.process_id {
        texts.push(format!("Process ID      : {pid}"));
    }
    if let Some(t) = mi.create_time {
        texts.push(format!("Process created : {}", fmt_unix_time(t)));
    }
    if let (Some(u), Some(k)) = (mi.user_time, mi.kernel_time) {
        texts.push(format!("CPU time        : user {u}s / kernel {k}s"));
    } else if let Some(u) = mi.user_time {
        texts.push(format!("CPU time (user) : {u}s"));
    } else if let Some(k) = mi.kernel_time {
        texts.push(format!("CPU time (krnl) : {k}s"));
    }
    if let Some(cur) = mi.processor_current_mhz {
        let max = mi.processor_max_mhz.map(|m| format!("/{m} max")).unwrap_or_default();
        texts.push(format!("Processor MHz   : {cur}{max}"));
    }
    if let Some(il) = mi.process_integrity_level {
        let name = match il {
            0x0000 => "untrusted",
            0x1000 => "low",
            0x2000 => "medium",
            0x3000 => "high",
            0x4000 => "system",
            _ => "custom",
        };
        texts.push(format!("Integrity       : {name} (0x{il:04X})"));
    }
    if let Some(prot) = mi.protected_process
        && prot
    {
        texts.push("Protected proc  : yes".to_string());
    }
    push_debug_context(texts, meta);
}

/// Debug-context блок для минидампа: exception, счётчики нитей/handles/
/// unloaded. Показывается только когда хотя бы одно поле непустое, —
/// у running-process дампов exception=None и блок сжимается. Полная
/// панель с per-thread stacks / handles list — WIP (см. `docs/grok-
/// report-2026-09-22.md` D-раздел, топ-3 gap).
fn push_debug_context(texts: &mut Vec<String>, meta: &vect_image::DumpMeta) {
    if let Some(ex) = &meta.exception {
        // Имя нити, если writer его знал.
        let name = meta
            .thread_names
            .iter()
            .find(|(tid, _)| *tid == ex.thread_id)
            .map(|(_, n)| format!(" \"{n}\""))
            .unwrap_or_default();
        texts.push(format!(
            "Exception       : {} at {:#x} on thread {}{}",
            exception_code_label(ex.code),
            ex.address,
            ex.thread_id,
            name,
        ));
        if ex.flags != 0 {
            let cont = if ex.flags & 0x1 != 0 { "noncontinuable" } else { "continuable" };
            texts.push(format!("Exception flags : 0x{:X} ({cont})", ex.flags));
        }
    }
    if !meta.thread_ids.is_empty() {
        let named = meta.thread_names.len();
        let extra = if named != 0 { format!(" ({named} named)") } else { String::new() };
        texts.push(format!("Threads         : {}{extra}", meta.thread_ids.len()));
    }
    if !meta.handles.is_empty() {
        texts.push(format!("Handles         : {}", meta.handles.len()));
    }
    if !meta.unloaded_modules.is_empty() {
        texts.push(format!("Unloaded modules: {}", meta.unloaded_modules.len()));
    }
}

/// Имя NTSTATUS для типичных exception-кодов, `0x…` — иначе. Список
/// ограничен: то, что реально попадает в crash-dump'ы Windows —
/// AV/BP/illegal/stack-overflow и семейство C++ EH / CLR / .NET.
/// `pub(crate)` — переиспользуется `debug_pane::exception_section`.
pub(crate) fn exception_code_label(code: u32) -> String {
    let name = match code {
        0x8000_0003 => "BREAKPOINT",
        0x8000_0004 => "SINGLE_STEP",
        0xC000_0005 => "ACCESS_VIOLATION",
        0xC000_001D => "ILLEGAL_INSTRUCTION",
        0xC000_0025 => "NONCONTINUABLE_EXCEPTION",
        0xC000_0026 => "INVALID_DISPOSITION",
        0xC000_008C => "ARRAY_BOUNDS_EXCEEDED",
        0xC000_008D => "FLT_DENORMAL_OPERAND",
        0xC000_008E => "FLT_DIVIDE_BY_ZERO",
        0xC000_008F => "FLT_INEXACT_RESULT",
        0xC000_0090 => "FLT_INVALID_OPERATION",
        0xC000_0091 => "FLT_OVERFLOW",
        0xC000_0092 => "FLT_STACK_CHECK",
        0xC000_0093 => "FLT_UNDERFLOW",
        0xC000_0094 => "INT_DIVIDE_BY_ZERO",
        0xC000_0095 => "INT_OVERFLOW",
        0xC000_0096 => "PRIV_INSTRUCTION",
        0xC000_00FD => "STACK_OVERFLOW",
        0xC000_0135 => "DLL_NOT_FOUND",
        0xC000_0142 => "DLL_INIT_FAILED",
        0xC000_013A => "CONTROL_C_EXIT",
        0xE064_0000..=0xE064_00FF => "CLR",
        0xE06D_7363 => "CXX_EH",
        _ => "",
    };
    if name.is_empty() { format!("0x{code:08X}") } else { format!("{name} (0x{code:08X})") }
}

/// `time_t` → UTC-строка в ISO-8601. Без chrono: свой минимальный
/// перевод, того же типа, что использует rdex host oracle.
fn fmt_unix_time(secs: u32) -> String {
    let secs = u64::from(secs);
    let (year, month, day, h, m, s) = unix_to_ymd_hms(secs);
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02} UTC")
}

/// Пропускаем 1970-01-01, суточную арифметику и високосность считаем
/// сами: `time_t` u32 достаточен до 2038, а весь диапазон дампов
/// Windows укладывается в него. Проверено ручным сравнением на
/// `date -u -d @<secs>` в тестах ниже.
#[allow(clippy::many_single_char_names)]
fn unix_to_ymd_hms(secs: u64) -> (u32, u32, u32, u32, u32, u32) {
    let days = secs / 86400;
    let s_of_day = secs % 86400;
    let h = (s_of_day / 3600) as u32;
    let m = ((s_of_day / 60) % 60) as u32;
    let s = (s_of_day % 60) as u32;

    // Алгоритм из Howard Hinnant, days.rs (public domain).
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m_out = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y_out = (y + i64::from(m_out <= 2)) as u32;
    (y_out, m_out, d, h, m, s)
}

/// Слово по соглашению — совпадает с CLI `vect_print::signature`.
fn convention_word(c: Convention) -> &'static str {
    match c {
        Convention::Win64 => "win64",
        Convention::Cdecl => "cdecl",
        Convention::Stdcall => "stdcall",
        Convention::Fastcall => "fastcall",
        Convention::Unknown => "unknown",
    }
}

fn confidence_word(c: Confidence) -> &'static str {
    match c {
        Confidence::Confirmed => "confirmed",
        Confidence::Hypothesis => "hypothesis",
        Confidence::Unknown => "unknown",
    }
}

fn type_word(kind: ValueKind, size: u16) -> String {
    // Простой C-like тип по kind+size. Уточнить сможет типовой вывод
    // (`vect_types`) — здесь ровно то, что уже знает сигнатура.
    match kind {
        ValueKind::Int => match size {
            1 => "int8_t".into(),
            2 => "int16_t".into(),
            4 => "int32_t".into(),
            8 => "int64_t".into(),
            _ => format!("int{}_t", size * 8),
        },
        ValueKind::Float => match size {
            4 => "float".into(),
            8 => "double".into(),
            _ => format!("float{}", size * 8),
        },
    }
}

fn param_name(loc: ParamLoc, abi: &Abi, index: usize) -> String {
    // Регистровому параметру даём имя регистра из ABI (rcx/rdx/…), стековому —
    // `arg_XX` по смещению; так же, как IDA.
    match loc {
        ParamLoc::Reg(vn) => abi.name(vn).map_or_else(|| format!("a{}", index + 1), str::to_owned),
        ParamLoc::Stack { offset } => format!("arg_{offset:X}"),
    }
}

/// Заголовок функции для листинга (B2) — блок строк над `FunctionHeader`:
///
/// 1. `Comment` с сигнатурой в C-стиле: `int fastcall parse(int rcx, int rdx)   ; confirmed`.
/// 2. `Comment` с preserved/frame/returns: `preserved: rbx rbp · frame: balanced · returns: 3 · tails: 0`.
/// 3. По одной `Comment` на caller (до 8): `CODE XREF: main+10h ↑p`.
/// 4. Обычная строка `FunctionHeader` (`name proc near`, у entry — «entry point»).
///
/// Всё считается через salsa (`signature`/`frame`/`call_graph`/`abi_of`) —
/// memoized. Вызывается из [`build_chunk`] только по полному пути
/// (`functions_final=true`): линейная развёртка (D3) заголовков не рисует.
#[allow(clippy::too_many_arguments)]
fn function_header_lines(
    slot: &Opened,
    addr: u64,
    name: &str,
    segment: &str,
    is_entry: bool,
    funcs: &[u64],
    names: &BTreeMap<u64, String>,
    graph: &CallGraph,
) -> Vec<Line> {
    let f = Function::new(&slot.db, addr);
    let sig = signature(&slot.db, slot.img, f);
    // L1-итог кадра, не сам кадр (L2): заголовков в чанке бывает больше
    // рабочего набора, и кадры вытеснялись бы на каждом показе (RV-C 5).
    let fr = frame_facts(&slot.db, slot.img, f);
    let abi = abi_of(&slot.db, slot.img);

    let mut out = Vec::with_capacity(4);

    // 1. Signature line: `ret conv name(params)   ; confidence`
    let s = &sig.value;
    let ret_text =
        s.ret.as_ref().map(|r| type_word(r.kind, r.size)).unwrap_or_else(|| "void".to_string());
    let params_text: Vec<String> = s
        .params
        .iter()
        .map(|p| format!("{} {}", type_word(p.kind, p.size), param_name(p.loc, &abi, p.index)))
        .collect();
    let sig_text = format!(
        "{ret_text} {} {name}({})   ; {}{}",
        convention_word(s.convention),
        params_text.join(", "),
        confidence_word(s.confidence),
        if s.noreturn { " · noreturn" } else { "" }
    );
    out.extend(line_build::header_meta_wrapped(addr, segment, &sig_text));

    // 2. Preserved / frame / returns / tails
    let preserved_text: Vec<String> = s
        .preserved
        .iter()
        .map(|vn| abi.name(*vn).map_or_else(|| format!("{vn}"), str::to_owned))
        .collect();
    // `done` у Partial: `true` — кадр сошёлся целиком; `false` — что-то не
    // добралось (бюджет, обфускация — подробности в CLI `frame`).
    let frame_word = if fr.balanced { "balanced" } else { "not balanced" };
    let meta_text = format!(
        "preserved: {} · frame: {frame_word} · returns: {} · tails: {}",
        if preserved_text.is_empty() { "none".to_string() } else { preserved_text.join(" ") },
        fr.returns,
        fr.tails,
    );
    out.extend(line_build::header_meta_wrapped(addr, segment, &meta_text));

    // 3a. CODE XREF: до 8 caller'ов (кто вызывает эту функцию), стрелка по
    // знаку разности адресов, суффикс `p` — «procedure» в IDA-нотации.
    if let Some(callers) = graph.callers.get(&addr) {
        for &caller in callers.iter().take(8) {
            let (fname, off) = enclosing_function(funcs, names, caller);
            let dir = if caller < addr { '\u{2191}' } else { '\u{2193}' };
            let text = format!("CODE XREF: {fname}+{off:X}h {dir}p");
            out.push(line_build::xref_meta(
                addr,
                segment,
                "CODE XREF: ",
                &format!("{fname}+{off:X}h"),
                caller,
                dir,
                'p',
                &text,
            ));
        }
    }
    // 3b. CALL: до 8 callee'ев (кого вызывает эта функция); суффикс `o` —
    // «out», такой же формат, что XREF-TO, но направлен наружу.
    if let Some(callees) = graph.callees.get(&addr) {
        for &callee in callees.iter().take(8) {
            let (fname, _) = enclosing_function(funcs, names, callee);
            let dir = if callee < addr { '\u{2191}' } else { '\u{2193}' };
            let text = format!("CALL:      {fname} {dir}o");
            out.push(line_build::xref_meta(
                addr,
                segment,
                "CALL:      ",
                &fname,
                callee,
                dir,
                'o',
                &text,
            ));
        }
    }

    // 4. Собственно `name proc near`.
    out.push(line_build::function_header(addr, name, segment, is_entry));
    out
}

/// Функция, в которой лежит `addr`: последняя из `funcs` с началом ≤ addr.
/// Возвращает имя (из `names` или `sub_XXXX`) и смещение внутри функции.
fn enclosing_function(funcs: &[u64], names: &BTreeMap<u64, String>, addr: u64) -> (String, u64) {
    let idx = funcs.partition_point(|&a| a <= addr).saturating_sub(1);
    if idx >= funcs.len() {
        return (format!("sub_{addr:X}"), 0);
    }
    let start = funcs[idx];
    let name = names.get(&start).cloned().unwrap_or_else(|| format!("sub_{start:X}"));
    (name, addr.saturating_sub(start))
}

/// Имена данных образа для `Ctrl+G`: метки строк — те же, что рисует
/// листинг (`vect_db::string_labels`), и имена структур rdex образа PE
/// (у дампа структуры считаются по модулю лениво — в имена не входят), и
/// имена экспортов — все имена слота (F14).
fn data_names(slot: &Opened) -> crate::listing_source::DataNames {
    let strings = strings_of(&slot.db, slot.img);
    let labels = vect_db::string_labels(&slot.db, slot.img);
    let mut pairs: Vec<(Box<str>, u64)> =
        labels.iter().zip(strings.iter()).map(|(l, s)| (l.as_str().into(), s.addr)).collect();
    let parsed = slot.img.parsed(&slot.db);
    if parsed.modules().len() == 1
        && let Some(layout) = vect_db::layout_near(&slot.db, slot.img, parsed.base())
    {
        pairs.extend(layout.all().iter().map(|x| (x.symbol.as_str().into(), x.start)));
    }
    // F14: все имена каждого слота экспорта (главное и псевдонимы).
    let exports: Vec<(Box<str>, u64)> = parsed
        .exports_slice()
        .iter()
        .flat_map(|e| e.names().map(move |n| (n.into(), e.addr)))
        .collect();
    crate::listing_source::DataNames::new(pairs, exports)
}

/// Секции образа как их видит непрерывный листинг — по возрастанию начала
/// (у дампа `Image::sections` держит модули впереди, а поиск секции по
/// адресу везде двоичный); регионы модулей дампа — по таблице секций модуля
/// (`Image::listing_sections`: права страниц дампа бывают угаданы).
pub(crate) fn doc_sections(image: &vect_image::Image) -> Vec<DocSection> {
    let mut out: Vec<DocSection> = image
        .listing_sections()
        .iter()
        .filter(|s| s.end > s.start)
        .map(|s| DocSection {
            name: s.name.clone(),
            start: s.start,
            end: s.end,
            executable: s.executable,
        })
        .collect();
    out.sort_by_key(|s| s.start);
    out
}

/// [`doc_sections`] слота — один раз на слот.
fn slot_sections(slot: &Opened) -> &[DocSection] {
    slot.doc_sections.get_or_init(|| doc_sections(slot.img.parsed(&slot.db)))
}

/// Сколько байт до чанка смотрит окно инструкций функций.
const LOOKBACK: u64 = 2 * crate::listing_doc::CHUNK;

/// Инструкции CFG функции `f` в адресах `range` — для сборки чанка.
///
/// Листинг не мемоизируется базой (`vect_db::listing` — вычисление по
/// запросу, модель памяти `docs/architecture/2026-09-25-memory-model.md`):
/// сборке нужны инструкции у границы чанка и в его окне, а не вся функция —
/// в обфусцированном коде одна функция покрывает десятки тысяч инструкций.
/// `listing_in` разбирает только блоки, задевающие `range`.
fn listing_near(slot: &Opened, f: u64, range: std::ops::Range<u64>) -> vect_db::Listing {
    vect_db::listing_in(&slot.db, slot.img, Function::new(&slot.db, f), range)
}

/// Инструкция CFG, пересекающая границу чанков `boundary` (начало строго
/// раньше, конец строго позже), — `(начало, конец)`. Функции — последняя
/// с началом раньше `boundary - LOOKBACK` и все с началом в
/// `[boundary - LOOKBACK, boundary)`: набор зависит только от границы, и
/// оба чанка по её сторонам получают один ответ (без этого функции,
/// перемешанные с чужими, давали чанку-соседу инструкцию, которой другой
/// не видел, — байты рисовались дважды). Из нескольких — с меньшим адресом.
fn crossing_insn(slot: &Opened, funcs: &[u64], boundary: u64) -> Option<(u64, u64)> {
    let from = boundary.saturating_sub(LOOKBACK);
    let first = funcs.partition_point(|&a| a < from);
    let last = funcs.partition_point(|&a| a < boundary);
    // Инструкции у границы: самая длинная x86 — 15 байт, так что всё, что
    // может перекрыть последние байты до границы, начинается не раньше 32.
    let near = boundary.saturating_sub(32);
    let mut insns: Vec<(u64, u64)> = Vec::new();
    for &f in &funcs[first.saturating_sub(1)..last] {
        let l = listing_near(slot, f, near..boundary);
        for b in &l.blocks {
            let i = b.insns.partition_point(|i| i.addr < near);
            insns.extend(
                b.insns[i..]
                    .iter()
                    .take_while(|i| i.addr < boundary)
                    .map(|i| (i.addr, i.addr.saturating_add((i.bytes.len() as u64).max(1)))),
            );
        }
    }
    insns.sort_unstable();
    insns.dedup_by_key(|x| x.0);
    // Как обход чанка: инструкция, начатая внутри предыдущей, не рисуется.
    let mut reached_end = 0u64;
    let mut crossing = None;
    for (a, e) in insns {
        if a < reached_end {
            continue;
        }
        reached_end = e;
        crossing = (e > boundary).then_some((a, e));
    }
    crossing
}

/// Начало инструкции CFG функции, в которой по правилу «ближайшая функция
/// с началом не выше» лежит `addr`. Правило глобальное, не от чанка: имя
/// `loc_X` у ссылки и метка у цели в чужом чанке сходятся.
fn is_code_insn(slot: &Opened, funcs: &[u64], addr: u64) -> bool {
    let Some(f) = funcs.partition_point(|&a| a <= addr).checked_sub(1).map(|i| funcs[i]) else {
        return false;
    };
    let l = listing_near(slot, f, addr..addr.saturating_add(1));
    l.blocks.iter().any(|b| b.insns.binary_search_by_key(&addr, |i| i.addr).is_ok())
}

/// Строки чанка `key` (spec §2) и его переходы (стрелки) парами адресов.
/// Обход и классификация байтов — [`crate::chunk_build::walk_chunk`]; здесь
/// — что знает анализ.
///
/// **До конца discovery** (D3, `functions_final = false`) `functions_of`
/// заблокировался бы в salsa на всё её время: функций, заголовков (кроме
/// точки входа), меток и ссылок кода нет — только факты о байтах (строки,
/// импорты, релокации, структуры rdex, набивка) и линейная развёртка кода.
///
/// **После** — инструкции CFG функций окна `[start - CHUNK, end + CHUNK)`
/// (края чанка решаются по соседям, см. `chunk_build::lead_in`), заголовки
/// функций, метки `loc_X:` целей переходов и таблиц `switch` внутри своей
/// функции, ссылки кода на данные (`data_refs`).
/// Инструкции известных функций декодируются заново по байтам из запроса
/// `listing` (тот же декодер, те же байты — тот же текст): нужны токены.
fn build_chunk(
    slot: &Opened,
    key: u64,
    names: &BTreeMap<u64, String>,
    comments: &BTreeMap<u64, String>,
) -> (Vec<Line>, Vec<ChunkArrow>) {
    let _prof = prof_core::profile_scope!("worker::build_chunk", "{:#x}", key);
    let parsed = slot.img.parsed(&slot.db);
    let sections = slot_sections(slot);
    let Some((start, end)) = ListingDoc::range_of_chunk(sections, key) else {
        return (Vec::new(), Vec::new());
    };
    let dis = vect_db::queries::disassembler(slot.bits);
    let full = slot.functions_final.load(Ordering::Relaxed);

    // D1-F1 (аудит 2026-09-23): `functions_of` — `#[tracked(returns(ref))]`,
    // уже отсортированный `Vec<u64>`: срез, без клона и сортировки.
    let funcs: &[u64] = if full { functions_of(&slot.db, slot.img).as_slice() } else { &[] };
    debug_assert!(
        funcs.windows(2).all(|w| w[0] < w[1]),
        "functions_of должен возвращать отсортированный уникальный Vec"
    );
    // Окно инструкций: чанк, `LOOKBACK` до него и `OVERFLOW` после (края
    // строк и структур, см. `chunk_build::lead_in`).
    let window = (start.saturating_sub(LOOKBACK), end.saturating_add(OVERFLOW));
    // Инструкция на общей границе с соседом — одним правилом с обеих сторон.
    let lead_insn = crossing_insn(slot, funcs, start);
    let tail_insn = crossing_insn(slot, funcs, end);
    let (owned, code_labels) = owned_and_labels(slot, funcs, names, window.0, window.1, &dis);
    let labels: std::collections::BTreeSet<u64> = code_labels.range(start..end).copied().collect();

    let refs = full.then(|| data_refs(&slot.db, slot.img));
    let code_at = |addr: u64| full && is_code_insn(slot, funcs, addr);
    let data = DataIndex {
        image: parsed,
        sections,
        strings: strings_of(&slot.db, slot.img),
        string_labels: vect_db::string_labels(&slot.db, slot.img),
        imports: import_labels(slot),
        refs,
        ptr_refs: vect_db::data_pointer_refs(&slot.db, slot.img),
        relocs: &vect_db::pointer_relocations(&slot.db, slot.img).sites,
        layout: vect_db::layout_near(&slot.db, slot.img, start),
        rva_refs: vect_db::rva_refs_near(&slot.db, slot.img, start),
        unwind: vect_db::unwind_infos(&slot.db, slot.img),
        funcs,
        names,
        code_labels: &code_labels,
        code_at: &code_at,
        ptr: (slot.bits / 8) as usize,
    };
    let ctx = ChunkCtx {
        image: parsed,
        sections,
        dis: &dis,
        names: data.names,
        funcs,
        owned: &owned,
        labels: &labels,
        data: &data,
        comments,
        dim_gaps: full,
        lead_insn,
        tail_insn,
    };
    // B5: баннер документа — над первой строкой первого чанка первой
    // секции; читается из разобранного образа, доступен и до discovery.
    let prefix = if sections.first().is_some_and(|s| ListingDoc::chunk_key(s.start) == key) {
        banner_lines(slot)
    } else {
        Vec::new()
    };
    let graph = full.then(|| call_graph(&slot.db, slot.img));
    let mut headers = |at: u64, segment: &str, is_entry: bool| -> Vec<Line> {
        match graph {
            Some(graph) if funcs.binary_search(&at).is_ok() => {
                let name = names.get(&at).cloned().unwrap_or_else(|| format!("sub_{at:X}"));
                function_header_lines(slot, at, &name, segment, is_entry, funcs, names, graph)
            }
            _ if is_entry => vec![line_build::function_header(at, "start", segment, true)],
            _ => Vec::new(),
        }
    };
    walk_chunk(&ctx, start, end, prefix, &mut headers)
}

/// Инструкции CFG функций, лежащие в `[start, end)` (по адресу, без
/// повторов), и метки внутри этих функций: цели прямых переходов и
/// преемники косвенного `jmp` (таблица `switch`), кроме начал функций и
/// именованных адресов. Функции — начинающиеся в чанке и последняя перед
/// ним.
fn owned_and_labels(
    slot: &Opened,
    funcs: &[u64],
    names: &BTreeMap<u64, String>,
    start: u64,
    end: u64,
    dis: &vect_disasm::Disassembler,
) -> (Vec<(u64, Vec<u8>)>, std::collections::BTreeSet<u64>) {
    let mut owned: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut labels = std::collections::BTreeSet::new();
    if funcs.is_empty() {
        return (owned, labels);
    }
    let parsed = slot.img.parsed(&slot.db);
    let first = funcs.partition_point(|&a| a < start);
    let mut consider: Vec<u64> = Vec::new();
    if first > 0 {
        consider.push(funcs[first - 1]);
    }
    consider.extend(funcs[first..].iter().take_while(|&&a| a < end).copied());
    // Функция, в которой стоит адрес: от её начала до начала следующей или
    // конца секции; функция из другой секции адресом не владеет.
    let function_of = |addr: u64| -> Option<std::ops::Range<u64>> {
        let i = funcs.partition_point(|&a| a <= addr).checked_sub(1)?;
        let f_start = funcs[i];
        let sec = parsed.sections().iter().find(|s| (s.start..s.end).contains(&f_start))?;
        if !(sec.start..sec.end).contains(&addr) {
            return None;
        }
        let f_end = funcs.get(i + 1).copied().unwrap_or(sec.end).min(sec.end);
        Some(f_start..f_end)
    };
    let labelable = |t: u64, from: u64, range: &Option<std::ops::Range<u64>>| {
        !names.contains_key(&t)
            && funcs.binary_search(&t).is_err()
            && range.as_ref().is_some_and(|r| r.contains(&t) && r.contains(&from))
    };
    for &f in &consider {
        let range = function_of(f);
        // Нужны инструкции окна (`owned`) и своей области функции (метки:
        // `from` и цель — в ней); остальное тело функции не разбираем.
        // Переход, кончающий блок вне этих адресов, меток не даёт и так:
        // его `from` не в области.
        let need = match &range {
            Some(r) => start.min(r.start)..end.max(r.end),
            None => start..end,
        };
        let l = listing_near(slot, f, need);
        for b in &l.blocks {
            let mut last_flow = None;
            for i in &b.insns {
                if i.addr >= start && i.addr < end {
                    owned.push((i.addr, i.bytes.clone()));
                }
                let d = dis.decode_insn(&i.bytes, i.addr);
                if let Some(t) = d.target
                    && matches!(d.flow, Flow::Jump | Flow::CondJump)
                    && labelable(t, i.addr, &range)
                {
                    labels.insert(t);
                }
                last_flow = Some((d.flow, i.addr));
            }
            // Таблица `switch`: преемники косвенного перехода — метки,
            // на них указывают слоты `dd offset loc_X`.
            if let Some((Flow::IndirectJump, from)) = last_flow {
                for &s in &b.succs {
                    if labelable(s, from, &range) {
                        labels.insert(s);
                    }
                }
            }
        }
    }
    owned.sort_by_key(|o| o.0);
    owned.dedup_by_key(|o| o.0);
    (owned, labels)
}

/// Перекрёстные ссылки адреса для панели `X`: «на адрес» — места вызовов
/// из функций-вызывающих (по графу вызовов, с точным адресом `call` и
/// подписью `имя+смещение`) для начала функции, а для адреса внутри функции
/// — переходы на него из той же функции; «из строки» — цель инструкции по
/// `addr` (`call`/`jmp`/`jcc`).
/// Ссылки на адрес как на данные — три набора, которые смотрит и панель
/// `X` ([`xrefs_of`]), и счёт окна «Строки» ([`string_xref_counts`]):
/// инструкции (`push offset`, `mov eax,[g]`), слоты данных (`dd offset g`)
/// и поля-RVA модуля (`dd rva g`). Один источник — счёт в окне не
/// расходится со списком панели.
fn data_ref_sets(slot: &Opened, addr: u64) -> [Option<&vect_db::DataRefs>; 3] {
    [
        Some(data_refs(&slot.db, slot.img)),
        Some(vect_db::data_pointer_refs(&slot.db, slot.img)),
        vect_db::rva_refs_near(&slot.db, slot.img, addr),
    ]
}

/// STR-UI: число мест, ссылающихся на каждую строку образа как на данные
/// (различные `from` из [`data_ref_sets`]) — в порядке `vect_db::strings`.
/// Все три набора — memo salsa, на строку — три двоичных поиска: mshtml.dll
/// (275 тыс. строк) — 74 мс в release. Если `data_refs` образа ещё никто не
/// строил (листинг данных, панель `X`), первое задание строит его — у
/// mshtml 6,5 с на потоке пула, UI не ждёт. Переходов на строку
/// (цель `jmp`/`call`) не считаем: у данных их нет, а панель `X` ищет их
/// разбором функции — это уже не «дёшево на все строки».
fn string_xref_counts(slot: &Opened) -> Vec<u32> {
    let _prof = prof_core::profile_scope!("worker::string_xref_counts", category = "job");
    let mut froms: Vec<u64> = Vec::new();
    strings_of(&slot.db, slot.img)
        .iter()
        .map(|s| {
            froms.clear();
            for refs in data_ref_sets(slot, s.addr).into_iter().flatten() {
                froms.extend(refs.to(s.addr).iter().map(|r| r.from));
            }
            froms.sort_unstable();
            froms.dedup();
            u32::try_from(froms.len()).unwrap_or(u32::MAX)
        })
        .collect()
}

fn xrefs_of(slot: &Opened, addr: u64, names: &BTreeMap<u64, String>) -> (Vec<Xref>, Vec<Xref>) {
    let dis = vect_db::queries::disassembler(slot.bits);
    // D1-F1 (аудит 2026-09-23): срез вместо clone + sort_unstable.
    let funcs: &[u64] = functions_of(&slot.db, slot.img).as_slice();
    let name_of = |f: u64| names.get(&f).cloned().unwrap_or_else(|| format!("sub_{f:X}"));
    let label_at = |site: u64| -> String {
        let i = funcs.partition_point(|&a| a <= site).checked_sub(1);
        match i.map(|i| funcs[i]) {
            Some(f) if f == site => name_of(f),
            Some(f) => format!("{}+{:X}", name_of(f), site - f),
            None => format!("{site:X}"),
        }
    };
    let kind_of = |flow: Flow| match flow {
        Flow::Call => XrefKind::Call,
        Flow::Jump | Flow::CondJump => XrefKind::Jump,
        _ => XrefKind::Read,
    };
    // Инструкции функции `f`, ссылающиеся ровно на `addr`.
    let sites_in = |f: u64, to: &mut Vec<Xref>| {
        let l = listing(&slot.db, slot.img, Function::new(&slot.db, f));
        for b in &l.blocks {
            for i in &b.insns {
                let d = dis.decode_at(&i.bytes, i.addr);
                if d.target == Some(addr) && i.addr != addr {
                    to.push(Xref {
                        addr: i.addr,
                        kind: kind_of(d.flow),
                        label: label_at(i.addr).into(),
                    });
                }
            }
        }
    };

    let mut to = Vec::new();
    if funcs.binary_search(&addr).is_ok() {
        let graph = call_graph(&slot.db, slot.img);
        for &caller in graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]) {
            let before = to.len();
            sites_in(caller, &mut to);
            if to.len() == before {
                // Вызов есть по графу, а места не нашли (косвенный): хотя бы
                // начало вызывающей функции.
                to.push(Xref { addr: caller, kind: XrefKind::Call, label: name_of(caller).into() });
            }
        }
    } else if let Some(i) = funcs.partition_point(|&a| a <= addr).checked_sub(1) {
        sites_in(funcs[i], &mut to);
    }
    // Ссылки на адрес как на данные: инструкции (`push offset`, `mov
    // eax,[g]`), слоты данных (`dd offset g`) и поля-RVA (`dd rva g`).
    for r in data_ref_sets(slot, addr).into_iter().flatten().flat_map(|refs| refs.to(addr)) {
        let (kind, label) = match r.kind {
            vect_db::DataRefKind::Access => (XrefKind::Read, label_at(r.from)),
            vect_db::DataRefKind::Offset => (XrefKind::Offset, label_at(r.from)),
            vect_db::DataRefKind::Pointer | vect_db::DataRefKind::Rva => {
                (XrefKind::Offset, format!("{:X}", r.from))
            }
        };
        to.push(Xref { addr: r.from, kind, label: label.into() });
    }
    to.sort_by_key(|x| x.addr);
    to.dedup_by_key(|x| x.addr);

    let mut from = Vec::new();
    if let Some(i) = funcs.partition_point(|&a| a <= addr).checked_sub(1) {
        let l = listing(&slot.db, slot.img, Function::new(&slot.db, funcs[i]));
        if let Some(insn) = l.blocks.iter().flat_map(|b| b.insns.iter()).find(|i| i.addr == addr) {
            let d = dis.decode_at(&insn.bytes, insn.addr);
            if let Some(t) = d.target
                && t != addr
            {
                from.push(Xref { addr: t, kind: kind_of(d.flow), label: label_at(t).into() });
            }
        }
    }
    (to, from)
}

fn panic_fallback(job: &Job) -> PanicFallback {
    match job {
        Job::Open { .. }
        | Job::AddImage { .. }
        | Job::RemoveImage { .. }
        | Job::MoveImage { .. } => PanicFallback::OpenFailed,
        Job::CloseImage { image_id } => PanicFallback::ImageClosed { image_id: *image_id },
        Job::ProbeSample { image_id, .. } => PanicFallback::SampleProbed(*image_id),
        Job::LoadFunctions { image_id, .. } => {
            PanicFallback::Failed { image_id: *image_id, rva: None }
        }
        Job::PersistFunctionIndex { image_id, .. } => {
            PanicFallback::FunctionIndexSaved { image_id: *image_id }
        }
        Job::ReloadProjectOverlay { project } => {
            PanicFallback::OverlayReloadFailed(project.clone())
        }
        Job::PeekProjectImages { project } => PanicFallback::ProjectImages(project.clone()),
        Job::ProjectFile { op } => PanicFallback::ProjectFile(op.clone()),
        Job::Snapshot { image_id, rva, .. } => {
            PanicFallback::Failed { image_id: *image_id, rva: Some(*rva) }
        }
        Job::Search { image_id, seq, .. } => {
            PanicFallback::SearchFailed { image_id: *image_id, seq: *seq }
        }
        Job::LoadCatalog { image_id, .. } => PanicFallback::CatalogFailed { image_id: *image_id },
        Job::LoadStrings { image_id } => PanicFallback::StringsFailed { image_id: *image_id },
        Job::StringXrefs { image_id, functions_version } => PanicFallback::StringXrefs {
            image_id: *image_id,
            functions_version: *functions_version,
        },
        Job::DataNames { image_id } => PanicFallback::DataNames { image_id: *image_id },
        Job::ListingChunk { image_id, key, .. } => {
            PanicFallback::ListingChunkFailed { image_id: *image_id, key: *key }
        }
        Job::Xrefs { image_id, addr, names_version, .. } => {
            PanicFallback::Xrefs { image_id: *image_id, addr: *addr, names_version: *names_version }
        }
        Job::RenameFunction { image_id, rva, ticket, .. } => {
            PanicFallback::Renamed { image_id: *image_id, rva: *rva, ticket: *ticket }
        }
        Job::SetComment { image_id, rva, ticket, .. } => {
            PanicFallback::CommentSet { image_id: *image_id, rva: *rva, ticket: *ticket }
        }
        Job::MakeFunction { image_id, rva, ticket, .. } => {
            PanicFallback::UserFunctionAdded { image_id: *image_id, rva: *rva, ticket: *ticket }
        }
        Job::ApplySeeds { image_id, rev, .. } => {
            PanicFallback::Seeds { image_id: *image_id, rev: *rev }
        }
        Job::RefreshFunctions { image_id } => PanicFallback::Seeds { image_id: *image_id, rev: 0 },
        Job::VerifySampleChecksum { image_id, .. } => {
            PanicFallback::ChecksumVerified { image_id: *image_id }
        }
        // Задание агента отвечает само (`AgentJob::run` ловит панику).
        Job::Agent { .. } => PanicFallback::Agent,
    }
}

impl PanicFallback {
    fn into_msg(self, err: String) -> Msg {
        match self {
            Self::ImageClosed { image_id } => Msg::ImageClosed { image_id },
            Self::DataNames { image_id } => {
                tracing::warn!(image_id, %err, "data names not computed");
                Msg::DataNames { image_id, names: Arc::default() }
            }
            Self::ListingChunkFailed { image_id, key } => {
                Msg::ListingChunkFailed { image_id, key, err }
            }
            Self::Xrefs { image_id, addr, names_version } => {
                tracing::warn!(image_id, addr, %err, "xrefs not computed");
                Msg::Xrefs { image_id, addr, to: Vec::new(), from: Vec::new(), names_version }
            }
            Self::Renamed { image_id, rva, ticket } => {
                Msg::Renamed { image_id, rva, result: Err(err), ticket }
            }
            Self::CommentSet { image_id, rva, ticket } => {
                Msg::CommentSet { image_id, rva, result: Err(err), ticket }
            }
            Self::UserFunctionAdded { image_id, rva, ticket } => {
                Msg::UserFunctionAdded { image_id, rva, result: Err(err), ticket }
            }
            Self::Seeds { image_id, rev } => {
                Msg::SeedsApplied { image_id, rev, outcome: SeedsOutcome::Failed(err) }
            }
            Self::OpenFailed => Msg::OpenFailed { err },
            Self::Agent => Msg::WorkerPanicked { err },
            Self::SampleProbed(image_id) => Msg::SampleProbed { image_id, probe: Err(err) },
            Self::Failed { image_id, rva } => Msg::Failed { image_id, rva, err },
            Self::SearchFailed { image_id, seq } => Msg::SearchFailed { image_id, seq, err },
            Self::CatalogFailed { image_id } => Msg::CatalogFailed { image_id, err },
            Self::StringsFailed { image_id } => Msg::StringsFailed { image_id, err },
            Self::StringXrefs { image_id, functions_version } => {
                tracing::warn!(image_id, %err, "string xref counts not computed");
                Msg::StringXrefs { image_id, functions_version, counts: None }
            }
            Self::FunctionIndexSaved { image_id } => {
                Msg::FunctionIndexSaved { image_id, result: Err(err) }
            }
            Self::OverlayReloadFailed(path) => Msg::ProjectOverlayFailed { path, err },
            Self::ProjectImages(path) => Msg::ProjectImages { path, result: Err(err) },
            Self::ProjectFile(op) => {
                Msg::ProjectFileDone { op, result: Err(err), released: Vec::new() }
            }
            Self::ChecksumVerified { image_id } => {
                tracing::warn!(image_id, %err, "sample checksum verify panicked");
                Msg::ChecksumVerified {
                    image_id,
                    warning: Some(format!("не удалось проверить контрольную сумму: {err}")),
                    verified: None,
                }
            }
        }
    }
}

fn emit_progress(
    msgs: &Out,
    wake: &impl Fn(),
    task: AnalysisTask,
    phase: AnalysisPhase,
    frac: Option<f32>,
    detail: String,
) -> bool {
    if msgs.send(Msg::Progress { task, phase, frac, detail }).is_err() {
        return false;
    }
    wake();
    true
}

fn try_load_function_index(
    io: &ProjectSink,
    project: &Path,
    image_id: u64,
) -> Result<Option<vect_project::FunctionIndex>, String> {
    // RV-D 15: хеш образа (если размер/mtime сдвинулись) — на этом потоке,
    // без открытого проекта: писатель UI и MCP в это время пишут.
    let out =
        io.read(project, move |p| p.function_index_candidate(image_id)).and_then(|candidate| {
            match candidate.and_then(vect_project::IndexCandidate::check_file) {
                Some(checked) => io.read(project, move |p| p.confirm_function_index(checked)),
                None => Ok(None),
            }
        });
    if let Err(err) = &out {
        tracing::warn!(image_id, %err, "function index not read — full discovery");
    }
    out
}

/// Задание проекта на потоке писателя `.vectre` (UI-C-2): все чтения и
/// записи проекта — здесь, по одному, через одну открытую сессию.
fn handle_project_job(session: &mut Session, job: Job, msgs: &Out, wake: &dyn Fn()) -> Msg {
    match job {
        Job::Open { path } => {
            let _ = emit_progress(
                msgs,
                &wake,
                AnalysisTask::Open,
                AnalysisPhase::Reading,
                Some(0.1),
                path.display().to_string(),
            );
            match open_project_msg(session, &path) {
                Ok(msg) => {
                    session.mark_synced();
                    msg
                }
                Err(err) => Msg::OpenFailed { err },
            }
        }
        Job::ProjectFile { op } => {
            // RV-H 11: семплы удаляемого проекта — читаются здесь, на
            // писателе, прямо перед удалением: план хаба мог устареть.
            let mut released = Vec::new();
            let checked = match &op {
                ProjectFileOp::Delete { path, unreadable_ok } => {
                    match session.read(path, |p| p.images()) {
                        Ok(records) => {
                            released = records
                                .iter()
                                .map(|r| {
                                    ImageTab::from_path_with_hash(r.id, &r.path, r.kind, r.sha256)
                                })
                                .collect();
                            Ok(())
                        }
                        Err(err) if *unreadable_ok => {
                            tracing::warn!(path = %path.display(), %err,
                                "deleting a project whose sample list is unreadable");
                            Ok(())
                        }
                        Err(err) => Err(format!(
                            "{}: sample list not read ({err}) — not deleted",
                            path.display()
                        )),
                    }
                }
                ProjectFileOp::Create(_) | ProjectFileOp::Rename { .. } => Ok(()),
            };
            // Файл не должен быть открыт нами на время переименования /
            // удаления (Windows не даст).
            session.close();
            let result = checked.and_then(|()| project_file_op(&op));
            if result.is_err() {
                released.clear();
            }
            Msg::ProjectFileDone { op, result, released }
        }
        Job::PeekProjectImages { project } => {
            let result = session.read(&project, |p| p.images()).map(|records| {
                records
                    .iter()
                    .map(|r| ImageTab::from_path_with_hash(r.id, &r.path, r.kind, r.sha256))
                    .collect()
            });
            Msg::ProjectImages { path: project, result }
        }
        Job::RemoveImage { project, image_id } => {
            match remove_image_from_project(session, &project, image_id) {
                Ok(()) => Msg::RemovedImage { image_id },
                Err(err) => Msg::OpenFailed { err },
            }
        }
        Job::MoveImage { from, image_id, to } => match move_image(session, &from, image_id, &to) {
            Ok(new_id) => Msg::MovedImage { from, image_id, to, new_id },
            Err(err) => Msg::OpenFailed { err },
        },
        Job::PersistFunctionIndex { project, image_id, index, source } => {
            // D3-C1 / D4-D3 (аудит 2026-09-23): раньше только `warn!` в
            // журнал — ошибка сохранения индекса функций терялась. Теперь
            // `Result` едет в `Msg::FunctionIndexSaved`, App показывает
            // toast (`Msg::FunctionIndexSaved` handler + Key::IndexNotSaved).
            let result =
                session.with(&project, |p| p.set_function_index(image_id, &index, &source));
            if let Err(err) = &result {
                tracing::warn!(image_id, error = %err, "function index save failed");
            } else {
                tracing::info!(image_id, path = %project.display(), "function index saved");
            }
            Msg::FunctionIndexSaved { image_id, result }
        }
        Job::ReloadProjectOverlay { project } => match reload_project_overlay(session, &project) {
            Ok((overlay, comments, user_functions)) => {
                session.mark_synced();
                Msg::ProjectOverlayReloaded { path: project, overlay, comments, user_functions }
            }
            Err(err) => Msg::ProjectOverlayFailed { path: project, err },
        },
        Job::RenameFunction { project, image_id, rva, name, ticket } => {
            let result = session.with(&project, |p| p.rename_function(image_id, rva, &name));
            Msg::Renamed { image_id, rva, result, ticket }
        }
        Job::SetComment { project, image_id, rva, text, ticket } => {
            let result = session.with(&project, |p| p.set_comment(image_id, rva, &text));
            Msg::CommentSet { image_id, rva, result, ticket }
        }
        Job::MakeFunction { project, image_id, rva, ticket } => {
            // Только файл: живой слот получает seed своим заданием пула
            // (`Job::ApplySeeds`, барьер записи — модуль `seeds`), которое App
            // шлёт вместе с этим (MG-1).
            let result = session.with(&project, |p| p.add_user_function(image_id, rva));
            Msg::UserFunctionAdded { image_id, rva, result, ticket }
        }
        other => {
            // `is_project_job` и этот match описывают один список.
            let fail = panic_fallback(&other);
            fail.into_msg("not a project job".into())
        }
    }
}

/// One (image_id, rva) → text map, keyed by the same tuple both the
/// overlay (names) and the comments journal use.
type OverlayMap = BTreeMap<(u64, u64), String>;
/// B9b: `image_id → RVA-list` пользовательских seed'ов проекта.
type UserFunctionsMap = BTreeMap<u64, Vec<u64>>;
/// Тройка, которую отдаёт `reload_project_overlay` — вынесено в alias
/// ради читаемости (clippy пожаловался на «very complex type»).
type OverlayReload = (OverlayMap, OverlayMap, UserFunctionsMap);

/// Read just the overlay tables (`names`, `comments`) of an open project
/// so the UI can refresh what an external writer (an MCP tool in another
/// process, a hand-edit) changed since the tab was opened. Cheap: two
/// redb reads and no image parsing.
fn reload_project_overlay(session: &mut Session, path: &Path) -> Result<OverlayReload, String> {
    session.read(path, |project| {
        let overlay = project.names()?;
        let comments = project.comments()?;
        let user_functions = project.user_functions()?;
        Ok((overlay, comments, user_functions))
    })
}

/// B9b: пользовательские seed'ы образа из `.vectre` (RVA; в VA их
/// переводит загрузка по свежей `base`). UI-C-12: ошибка чтения — `Err`, не
/// пустой список: вызывающий сообщает UI, что индекс функций без seed'ов
/// сохранять нельзя.
fn load_user_seeds(
    io: &ProjectSink,
    project_path: &Path,
    image_id: u64,
) -> Result<Arc<[u64]>, String> {
    io.read(project_path, move |p| p.user_functions_of_image(image_id)).map(Arc::from)
}

fn project_file_op(op: &ProjectFileOp) -> Result<(), String> {
    match op {
        ProjectFileOp::Create(path) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("creating {}: {e}", parent.display()))?;
            }
            Project::create(path).map(drop).map_err(|e| e.to_string())
        }
        // RV-H 12: хаб проверяет `to` при постановке в план, но файл мог
        // появиться до «Принять» — проверка здесь, в той же операции ФС,
        // что и переименование (`std::fs::rename` молча заменил бы его).
        ProjectFileOp::Rename { from, to } => crate::project_writer::rename_no_clobber(from, to)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    format!("{} already exists — not replaced, nothing renamed", to.display())
                } else {
                    format!("rename: {e}")
                }
            }),
        ProjectFileOp::Delete { path, .. } => {
            std::fs::remove_file(path).map_err(|e| format!("delete: {e}"))
        }
    }
}

fn open_project_msg(session: &mut Session, path: &Path) -> Result<Msg, String> {
    // Только чтение: открыть проект старой схемы — не повод его мигрировать
    // (это сделает первая запись, с копией `.v<N>.bak`).
    let (records, overlay, comments, user_functions) = session.read(path, |project| {
        let records = project.images()?;
        let overlay = project.names()?;
        // B9a: комментарии проекта — сразу в состояние UI при открытии.
        let comments = project.comments()?;
        // B9b: пользовательские seed-адреса. Empty для проектов до B9b:
        // `user_functions()` не паникует, если таблицы нет.
        let user_functions = project.user_functions()?;
        Ok((records, overlay, comments, user_functions))
    })?;
    let images = records
        .iter()
        .map(|r| ImageTab::from_path_with_hash(r.id, &r.path, r.kind, r.sha256))
        .collect();
    Ok(Msg::OpenedProject { path: path.to_path_buf(), images, overlay, comments, user_functions })
}

fn open_scratch(path: &Path) -> Result<ImageTab, String> {
    // Хеш потоком: многогигабайтный дамп ради id вкладки в память не читается.
    let prepared = vect_project::prepare_image(path, None).map_err(|e| e.to_string())?;
    let digest = prepared.sha256();
    // Id по содержимому: тот же файл — та же вкладка, другой — своя.
    Ok(ImageTab::from_path_with_hash(scratch_image_id(&digest), path, prepared.kind(), digest))
}

fn remove_image_from_project(
    session: &mut Session,
    project_path: &Path,
    image_id: u64,
) -> Result<(), String> {
    session.with(project_path, |p| p.remove_image(image_id))
}

/// RV-D 14: перенос образа между проектами без потери аннотаций. Порядок
/// безопасен при сбое на любом шаге: сначала образ со всеми аннотациями
/// одной транзакцией ложится в `to`, и только потом уходит из `from`. Не
/// удалось удалить из `from` — образ есть в обоих (ошибка это говорит),
/// но ничего не потеряно.
fn move_image(session: &mut Session, from: &Path, image_id: u64, to: &Path) -> Result<u64, String> {
    let bundle = session.read(from, |p| p.export_image(image_id))?;
    let new_id = session.with(to, |p| p.import_image(&bundle))?;
    session.with(from, |p| p.remove_image(image_id)).map_err(|e| {
        format!(
            "{} copied to {} (#{new_id}) but not removed from {}: {e}",
            bundle.path().display(),
            to.display(),
            from.display()
        )
    })?;
    Ok(new_id)
}

/// Добавить образ в проект: хеш — на этом (рабочем) потоке, без открытого
/// проекта; в писателя уходит только короткая запись.
fn add_image_to_project(
    io: &ProjectSink,
    project_path: &Path,
    image_path: &Path,
) -> Result<ImageTab, String> {
    let prepared = vect_project::prepare_image(image_path, None).map_err(|e| e.to_string())?;
    let (id, records) = io.write(project_path, move |project| {
        let id = project.add_prepared(&prepared)?;
        Ok((id, project.images()?))
    })?;
    let rec = records
        .iter()
        .find(|r| r.id == id)
        .ok_or_else(|| format!("image {id} missing after add"))?;
    tracing::info!(
        image_id = id,
        path = %rec.path.display(),
        kind = rec.kind.as_str(),
        "sample added to project (metadata only; analysis locked)"
    );
    Ok(ImageTab::from_path_with_hash(id, &rec.path, rec.kind, rec.sha256))
}

/// Только magic (до 4 байт). Не `std::fs::read` всего файла.
#[cfg(test)]
fn sniff_magic(file: &mut std::fs::File) -> Option<ImageKind> {
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic).ok()?;
    let head = &magic[..n];
    if head.starts_with(b"MDMP") {
        Some(ImageKind::Minidump)
    } else if head.starts_with(b"MZ") {
        Some(ImageKind::Pe)
    } else {
        None
    }
}

/// Итог discovery: слот уже лежит в карте воркера (вставили в
/// `on_slot_open`), здесь только то, что нужно для финального
/// `Msg::Functions`.
struct Loaded {
    rows: Vec<FunctionRow>,
    bits: u32,
    base: u64,
    entry: Option<u64>,
}

/// Компактный формат размера файла: «12 MB» / «256 KB» / «7 B». Отдельный
/// helper, чтобы полоса «Чтение · 12 MB» осталась короткой и не сдвигала
/// подпись за границу узкой полосы.
fn format_bytes_short(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.0} MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.0} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

/// Запустить `body` (обычно долгий `functions_of`) с heartbeat-потоком,
/// который раз в 500 мс шлёт `Msg::Progress { phase: Functions, .. }` c
/// текущей стадией и числом найденных функций из
/// [`vect_db::DiscoveryProgress`]. Устанавливает прогресс на текущий
/// поток `install_progress`; heartbeat-поток читает те же атомики через
/// клон `Arc`. Плохой канал (UI закрылся) — просто прекращаем.
///
/// UI-C-4 (аудит 2026-09-23): остановка — в `Drop` охранника, поэтому
/// паника внутри `body` (её ловит `catch_unwind` в `run_one`) больше не
/// оставляет heartbeat-поток слать `Progress` каждые 500 мс до конца
/// сессии, а `install_progress` не остаётся на потоке пула.
fn with_discovery_heartbeat<T>(msgs: Out, task: AnalysisTask, body: impl FnOnce() -> T) -> T {
    let progress = Arc::new(vect_db::DiscoveryProgress::new());
    vect_db::install_progress(Arc::clone(&progress));
    let stop = Arc::new(AtomicBool::new(false));
    let hb_progress = Arc::clone(&progress);
    let hb_stop = Arc::clone(&stop);
    let hb = thread::Builder::new().name("vect-ui-discovery-heartbeat".into()).spawn(move || {
        // Первый тик — сразу же, потом раз в 500 мс. Мы читаем `checked` и
        // `found` — оба relaxed: точное значение не нужно, важна монотонность.
        loop {
            let stage = hb_progress.stage.load(Ordering::Relaxed);
            let found = hb_progress.found.load(Ordering::Relaxed);
            let stage_str = if stage == vect_db::discovery_stage::SEEDS {
                "seeding"
            } else if stage == vect_db::discovery_stage::CODE_DRAIN {
                "code drain"
            } else if stage == vect_db::discovery_stage::DATA_SWEEP {
                "data sweep"
            } else {
                "finalizing"
            };
            let detail = format!("{stage_str} · {found} found");
            let sent = msgs.send(Msg::Progress {
                task,
                phase: AnalysisPhase::Functions,
                frac: None,
                detail,
            });
            if sent.is_err() {
                return;
            }
            // Спим короткими шагами, чтобы быстро отреагировать на `stop`
            // (иначе UI ждёт до 500 мс на завершение задачи-открытия
            // маленького бинаря).
            for _ in 0..5 {
                if hb_stop.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    });
    let hb = match hb {
        Ok(h) => Some(h),
        Err(err) => {
            tracing::warn!(%err, "discovery heartbeat thread not started — no live progress");
            None
        }
    };
    let _guard = HeartbeatGuard { stop, hb };
    body()
}

/// Останавливает heartbeat discovery и снимает `install_progress` — и на
/// обычном выходе, и при раскрутке паники (UI-C-4).
struct HeartbeatGuard {
    stop: Arc<AtomicBool>,
    hb: Option<thread::JoinHandle<()>>,
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(hb) = self.hb.take()
            && hb.join().is_err()
        {
            // ENG-14: раньше `let _ = hb.join()` молча глотал панику потока.
            tracing::warn!("discovery heartbeat thread panicked");
        }
        vect_db::clear_progress();
    }
}

#[allow(clippy::too_many_arguments)]
fn load_functions<F, P, O>(
    path: &std::path::Path,
    pdb: Option<&std::path::Path>,
    overlay: &BTreeMap<u64, String>,
    user_seeds: Arc<[u64]>,
    opened: Option<Opened>,
    task: AnalysisTask,
    msgs: &Out,
    perf: &perf::Sink<'_>,
    report: &mut F,
    on_slot_open: O,
    mut on_partial: P,
    should_stop: &dyn Fn() -> bool,
) -> Result<Loaded, String>
where
    F: FnMut(AnalysisPhase, Option<f32>, String),
    P: FnMut(&[FunctionRow]),
    O: FnOnce(&Opened, u64, Option<u64>),
{
    // P7.4: кэш-путь уже открыл образ, чтобы сверить отпечаток фактов, и
    // отдаёт слот сюда, когда индекс устарел, — второй раз не разбираем.
    let slot = match opened {
        Some(slot) => slot,
        None => {
            let file_size = std::fs::metadata(path).map(|m| m.len()).ok();
            let size_bit = file_size.map(format_bytes_short).unwrap_or_else(|| "…".to_string());
            report(AnalysisPhase::Reading, Some(0.08), format!("read · {size_bit}"));
            report(AnalysisPhase::Parsing, Some(0.18), format!("PE headers · {size_bit}"));
            perf.open(path, || open_slot(path, pdb, user_seeds))?
        }
    };
    let parsed = slot.img.parsed(&slot.db);
    for d in parsed.diagnostics() {
        // Тост + консоль: образ открыт, но не как лежит — аналитик должен это видеть.
        tracing::warn!(image = %slot.path, "{d}");
    }
    let bits = parsed.bits();
    let base = parsed.base();
    let entry = parsed.entry_point();
    let n_sections = parsed.sections().len();
    let entry_bit = entry.map(|e| format!(", entry {e:X}")).unwrap_or_default();
    // Слот со свежим `functions_final=false` (`open_slot`): линейная
    // развёртка (D3) уже может собирать чанки, пока salsa считает discovery.
    on_slot_open(&slot, base, entry);
    // LOG-1: поиск функций — обход и именование строк.
    let phase = perf.begin(vect_perf::Phase::Discovery);
    let stop = |phase: perf::Guard<'_>| {
        phase.finish(perf.stopped(), vect_perf::Detail::Discovery(stopped_discovery()));
        Err("image closed while loading".to_owned())
    };
    // UI-C-14: вкладку закрыли (или слот отдан вкладке новее) — discovery
    // на минуты не запускаем.
    if should_stop() {
        return stop(phase);
    }
    report(
        AnalysisPhase::Functions,
        Some(0.40),
        format!("scanning · {n_sections} sections{entry_bit}"),
    );
    // Heartbeat: пока salsa крутит `functions_of` (минуты на упакованных
    // бинарях), фоновой поток раз в 500 мс читает счётчики
    // `DiscoveryProgress` и шлёт `Progress` с текущей стадией + числом
    // найденных функций, чтобы полоса «Функции» не выглядела застрявшей.
    //
    // UI-C-14: флаг отмены эпохи уже на потоке (`run_cancellable`);
    // отмену ловим здесь, чтобы вызывающий снял слот своей эпохи.
    let found = with_discovery_heartbeat(msgs.clone(), task, || {
        vect_db::catch_cancelled(|| functions_of(&slot.db, slot.img).clone())
    });
    if should_stop() {
        return stop(phase);
    }
    let Some(found) = found else {
        phase.finish(perf.stopped(), vect_perf::Detail::Discovery(stopped_discovery()));
        return Err("function discovery was cancelled".into());
    };
    report(AnalysisPhase::Symbols, Some(0.55), format!("naming {} functions", found.len()));
    // MG-1: имя без overlay — та же свёртка, что у `vectre functions`
    // (экспорт, PDB, имена rdex), одна выборка на список. Отмена (закрытие
    // вкладки посреди карты rdex) — как отмена обхода.
    let Some(mut plain) =
        vect_db::catch_cancelled(|| vect_db::plain_function_names(&slot.db, slot.img, &found))
    else {
        return stop(phase);
    };
    let mut rows: Vec<FunctionRow> = Vec::with_capacity(found.len());
    // Каждые 64 строки vtable подхватывает новые — до этого было 128, но
    // на 14 000-функциональном образе это давало паузы по секунде между
    // «пачками»; пользователь спрашивал живее (2026-09-21).
    const PARTIAL_EVERY: usize = 64;
    for (i, &addr) in found.iter().enumerate() {
        let rva = crate::view::rva_of(addr, base);
        rows.push(
            FunctionRow::folded(
                addr,
                base,
                overlay.get(&rva).map(String::as_str),
                plain.remove(&addr).as_deref(),
            )
            .with_bits(bits),
        );
        if (i + 1) % PARTIAL_EVERY == 0 {
            if should_stop() {
                return stop(phase);
            }
            on_partial(&rows);
            let frac = 0.55 + 0.40 * ((i + 1) as f32 / found.len().max(1) as f32);
            report(
                AnalysisPhase::Symbols,
                Some(frac),
                format!("{} / {} functions", i + 1, found.len()),
            );
        }
    }
    // Источники семян — до ворот ниже: после них seed'ы (MG-1) пишутся в
    // базу сразу, и запрос этого клона запись отменила бы.
    let sources = vect_db::discovery_sources(&slot.db, slot.img);
    // Discovery закончилась — открываем ворота полноценной сборке чанков.
    // Все клоны слота (в карте воркера, в pending ListingChunk-jobах) видят
    // тот же Arc<AtomicBool>: следующий `build_chunk` пойдёт по полному пути.
    // Список UI — база разницы живых seed'ов (модуль `seeds`).
    seeds::finish_discovery(&slot, &found);
    phase.finish(
        vect_perf::Outcome::Completed,
        vect_perf::Detail::Discovery(vect_perf::DiscoveryStats {
            functions: rows.len(),
            cached: false,
            sources: Some(sources),
        }),
    );
    Ok(Loaded { rows, bits, base, entry })
}

/// Строки Функций из сохранённого индекса: адреса — его, ключ и имя —
/// заново, как у обнаружения ([`load_functions`]): overlay проекта (ключ
/// [`rva_of`]) ?? [`vect_db::plain_function_names`].
fn cached_rows(
    slot: &Opened,
    cached: &vect_project::FunctionIndex,
    overlay: &BTreeMap<u64, String>,
) -> Vec<FunctionRow> {
    let addrs: Vec<u64> = cached.rows.iter().map(|r| r.addr).collect();
    let mut plain = vect_db::plain_function_names(&slot.db, slot.img, &addrs);
    cached
        .rows
        .iter()
        .map(|r| {
            FunctionRow::folded(
                r.addr,
                cached.base,
                overlay.get(&rva_of(r.addr, cached.base)).map(String::as_str),
                plain.remove(&r.addr).as_deref(),
            )
            .with_bits(cached.bits)
        })
        .collect()
}

/// Подробности остановленного поиска: ничего не найдено до конца.
fn stopped_discovery() -> vect_perf::DiscoveryStats {
    vect_perf::DiscoveryStats { functions: 0, cached: false, sources: None }
}

/// R8: открыть базу образа в задании. Разбор (таблицы указателей, семена
/// EH, скрытые модули и директории модулей дампа — секунды на большом
/// образе) идёт с флагом отмены задания на потоке (`run_cancellable`):
/// закрытая вкладка или остановленный пул прерывают его, и отмена уходит
/// раскруткой `salsa::Cancelled` — тем же путём, что отмена запроса
/// («image closed while loading»), а не строкой ошибки разбора.
fn open_job_db(
    path: &std::path::Path,
    pdb: Option<&[u8]>,
) -> Result<(Database, ImageInput), String> {
    match vect_db::open_path_with(path, pdb, &vect_db::job_cancel()) {
        Ok(opened) => Ok(opened),
        Err(e) if e.is_cancelled() => vect_db::unwind_cancelled(),
        Err(e) => Err(format!("parsing {}: {e}", path.display())),
    }
}

/// [`open_job_db`] без базы: разобранный образ для задания, которому
/// запросы не нужны (каталог, проба образца).
pub(crate) fn open_job_image(
    path: &std::path::Path,
) -> Result<vect_image::Image, vect_image::ImageError> {
    match vect_image::Image::open_path_with(path, &vect_db::job_cancel()) {
        Err(vect_image::ImageError::Cancelled) => vect_db::unwind_cancelled(),
        other => other,
    }
}

/// Открыть образ базой без discovery — для пути с кэшированным индексом.
/// `user_seeds` — B9b «Make function here» из `.vectre`; закладываем ДО
/// возврата, чтобы будущие `functions_of` (например, из `Job::MakeFunction`
/// на этом же слоте) их включали.
fn open_slot(
    path: &std::path::Path,
    pdb: Option<&std::path::Path>,
    user_seeds: Arc<[u64]>,
) -> Result<Opened, String> {
    let shown = path.display().to_string();
    let pdb_bytes = match pdb {
        Some(p) => std::fs::read(p).ok(),
        None => vect_db::sidecar_pdb(path),
    };
    let (mut db, img) = open_job_db(path, pdb_bytes.as_deref())?;
    // UI телеметрию запросов не читает (см. load_functions).
    db.set_telemetry(false);
    // BD-11: слой L2 конвейера декомпиляции — рабочий набор; вытесняет
    // `Slots::upkeep` между заданиями. Сейчас, пока клонов нет.
    db.set_decomp_working_set(vect_db::INTERACTIVE_WORKING_SET);
    // B9b (см. load_functions): RVA → VA конвертация по свежей base.
    if !user_seeds.is_empty() {
        let base = img.parsed(&db).base();
        let seeds_va: Arc<[u64]> =
            user_seeds.iter().map(|&key| vect_project::annotation_va(key, base)).collect();
        set_user_seeds(&mut db, img, seeds_va);
    }
    let bits = img.parsed(&db).bits();
    // functions_final=false: discovery ещё не запускалась. Кэш-путь
    // (`try_load_function_index`) сразу поднимает флаг у своего клона.
    Ok(Opened {
        db,
        img,
        path: shown,
        bits,
        functions_final: Arc::new(AtomicBool::new(false)),
        digest: Arc::new(OnceLock::new()),
        imports_map: Arc::new(OnceLock::new()),
        banner: Arc::new(OnceLock::new()),
        doc_sections: Arc::new(OnceLock::new()),
        merged_names: Arc::new(Mutex::new(None)),
        epoch: 0,
        l2: Arc::default(),
        seeds: Arc::new(Mutex::new(seeds::SeedState::opened_with(&user_seeds))),
    })
}

fn snapshot_of<F>(
    slot: &Opened,
    addr: u64,
    prev_addr: Option<u64>,
    next_addr: Option<u64>,
    light: bool,
    names: &Arc<BTreeMap<u64, String>>,
    report: &mut F,
) -> Result<FunctionSnapshot, String>
where
    F: FnMut(AnalysisPhase, Option<f32>, String),
{
    let _prof = prof_core::profile_scope!("worker::snapshot_of", "{:#x}", addr);
    let f = Function::new(&slot.db, addr);
    if light {
        // Автоанализ — прогрев L1 (CFG функции в базе), а не снимок для
        // показа: ни листинга, ни hex, ни текста. Их строили на каждую
        // функцию, и снимок с ними жил в кэше `ViewState` — на
        // обфусцированном образе это гигабайты (модель памяти,
        // `docs/architecture/2026-09-25-memory-model.md`). Клик по функции
        // просит полный снимок — он и строит представление.
        report(AnalysisPhase::Cfg, Some(0.78), format!("cfg 0x{addr:X}"));
        let _summary = vect_db::function_summary(&slot.db, slot.img, f);
        return Ok(FunctionSnapshot { light: true, ..FunctionSnapshot::default() });
    }
    report(AnalysisPhase::Listing, Some(0.65), format!("listing 0x{addr:X}"));
    let listing = &listing(&slot.db, slot.img, f);
    let listing_text = listing_text(addr, listing);
    let imports = import_labels(slot);
    let mut listing_insns = listing_insns(listing, imports, slot.bits);
    let (listing_prev, listing_prev_name) = neighbor_listing(slot, prev_addr, imports, names);
    let (listing_next, listing_next_name) = neighbor_listing(slot, next_addr, imports, names);
    report(AnalysisPhase::Cfg, Some(0.78), format!("cfg 0x{addr:X}"));
    let graph = cfg_of(&slot.db, slot.img, f);
    let cfg_entry = graph.entry().map(|id| id.index() as u32);
    let cfg: Vec<CfgBlock> = graph
        .blocks()
        .map(|(id, b)| CfgBlock {
            id: id.index() as u32,
            start: b.start,
            end: b.end,
            succs: b.succs.iter().map(|s| s.index() as u32).collect(),
        })
        .collect();
    let base = slot.img.parsed(&slot.db).base();
    // Stage G: deobf-диагностики из `high()` — только у полного снимка
    // (клик по функции); автоанализ их не строит (см. выше).
    let suspicious_kinds = suspicious_kinds_from_high(&slot.db, slot.img, f);
    // Карта с именами IAT-слотов, чтобы декомпилер подставил `Dll!Name`
    // вместо голого адреса, — собрана один раз на карту имён App (UI-C-19),
    // не клоном на каждый снимок.
    let names = merged_names(slot, names);
    // Тело узлов CFG — токенами листинга.
    attach_cfg_lines(slot, addr, listing, &cfg, &names, imports, &mut listing_insns);
    report(AnalysisPhase::Decompile, Some(0.90), format!("decompile 0x{addr:X}"));
    let printed = decompile_with_names(&slot.db, slot.img, f, Some(&names));
    let mut c = decompile_text(&slot.path, slot.bits, addr, &printed);
    let c_header_lines = 1;
    // RV-H H7: предел печати — текст режется по строке, спаны за срезом
    // отбрасываются (строка тела `line` 1-based, за баннером).
    let c_truncated = crate::c_view::truncate_c(&mut c, crate::c_view::C_PRINT_MAX_BYTES);
    let shown_body = c_truncated.map(|t| t.shown_lines.saturating_sub(c_header_lines));
    let spans = printed
        .value
        .spans
        .iter()
        .filter(|s| shown_body.is_none_or(|n| s.line <= n))
        .map(|s| CSpan { line: s.line, addrs: s.addrs.clone() })
        .collect();
    report(AnalysisPhase::Xrefs, Some(0.96), format!("xrefs 0x{addr:X}"));
    let graph = call_graph(&slot.db, slot.img);
    let xrefs_from =
        xref_rows(graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]), base, &names);
    let xrefs_to =
        xref_rows(graph.callees.get(&addr).map(Vec::as_slice).unwrap_or(&[]), base, &names);
    Ok(FunctionSnapshot {
        listing: listing_text,
        listing_insns,
        listing_prev,
        listing_prev_name,
        listing_next,
        listing_next_name,
        light: false,
        c,
        c_header_lines,
        c_truncated,
        spans,
        cfg,
        cfg_entry,
        xrefs_from,
        xrefs_to,
        suspicious_kinds,
        // Ставит `Job::Snapshot` (версия имён `names`).
        names_version: 0,
        // Ставит `ViewState::set_snapshot`.
        seq: 0,
    })
}

/// Битовая маска [`SuspiciousKind`](crate::view::SuspiciousKind) от `vect_deobf` через
/// `vect_db::high()`. Каждый бит установлен, если хотя бы одна
/// диагностика соответствующего рода найдена. `BudgetExhausted` не
/// считается — это про наш потолок, не про подозрительность кода.
fn suspicious_kinds_from_high(db: &Database, img: ImageInput, f: Function<'_>) -> u8 {
    use crate::view::SuspiciousKind;
    use vect_decomp::DiagnosticKind as K;
    let p = vect_db::high(db, img, f);
    let mut mask: u8 = 0;
    for d in &p.diagnostics {
        let bit = match d.kind {
            K::OpaquePredicate => SuspiciousKind::OpaquePredicate as u8,
            K::Flattening => SuspiciousKind::Flattening as u8,
            K::VmDispatcher => SuspiciousKind::VmDispatcher as u8,
            K::IndirectUnresolved => SuspiciousKind::IndirectUnresolved as u8,
            K::OverlappingInstructions => SuspiciousKind::OverlappingInstructions as u8,
            K::SelfModifying => SuspiciousKind::SelfModifying as u8,
            _ => continue,
        };
        mask |= bit;
    }
    mask
}

/// Listing-only for a neighbor function (no CFG / decompile).
fn neighbor_listing(
    slot: &Opened,
    addr: Option<u64>,
    imports: &BTreeMap<u64, String>,
    names: &BTreeMap<u64, String>,
) -> (Vec<ListingInsn>, String) {
    let Some(addr) = addr else {
        return (Vec::new(), String::new());
    };
    let f = Function::new(&slot.db, addr);
    let insns = listing_insns(&listing(&slot.db, slot.img, f), imports, slot.bits);
    let name = names.get(&addr).cloned().unwrap_or_else(|| format!("{addr:#x}"));
    (insns, name)
}

fn xref_rows(addrs: &[u64], base: u64, names: &BTreeMap<u64, String>) -> Vec<XrefRow> {
    addrs
        .iter()
        .map(|&addr| XrefRow {
            addr,
            rva: rva_of(addr, base),
            name: names
                .get(&addr)
                .cloned()
                .unwrap_or_else(|| vect_print::folded_function_name(addr, None, None, None, None)),
        })
        .collect()
}

/// Карта VA IAT-слота → `Dll!Name` для аннотации операндов листинга.
/// Инициализируется один раз на слот (`Opened::imports_map`) — все
/// повторные вызовы возвращают ту же ссылку. См. поле в [`Opened`].
fn import_labels(slot: &Opened) -> &BTreeMap<u64, String> {
    slot.imports_map.get_or_init(|| {
        slot.img
            .parsed(&slot.db)
            .imports_slice()
            .iter()
            .map(|imp| {
                let token = match (imp.name.as_deref(), imp.ordinal) {
                    (Some(name), _) => format!("{}!{name}", imp.dll),
                    (_, Some(ord)) => format!("{}!Ord{ord}", imp.dll),
                    _ => format!("{}!?", imp.dll),
                };
                (imp.iat_addr, token)
            })
            .collect()
    })
}

fn listing_insns(
    listing: &Listing,
    imports: &BTreeMap<u64, String>,
    bits: u32,
) -> Vec<ListingInsn> {
    let mut out = Vec::new();
    for b in &listing.blocks {
        for i in &b.insns {
            let text = match iat_mem_target(i.addr, &i.bytes, bits).and_then(|at| imports.get(&at))
            {
                Some(tok) if !i.text.contains(tok) => format!("{}  {tok}", i.text),
                _ => i.text.clone(),
            };
            out.push(ListingInsn { addr: i.addr, bytes: hex_bytes(&i.bytes), text, line: None });
        }
    }
    out
}

/// Токенизированные строки инструкций для тела узлов CFG: те же
/// `line_build::instruction`, что у листинга, поэтому граф красит токены
/// как листинг. `insns` — из [`listing_insns`] того же `listing` (порядок
/// совпадает). Прыжок на начало блока — `loc_X` (как заголовок узла), на
/// начало функции — `sub_X`/имя; импорт через IAT, которого нет в
/// операндах, — комментарием, как раньше в тексте.
fn attach_cfg_lines(
    slot: &Opened,
    fn_addr: u64,
    listing: &Listing,
    cfg: &[CfgBlock],
    names: &BTreeMap<u64, String>,
    imports: &BTreeMap<u64, String>,
    insns: &mut [ListingInsn],
) {
    let sections = slot_sections(slot);
    let dis = vect_db::queries::disassembler(slot.bits);
    let labels: std::collections::BTreeSet<u64> =
        cfg.iter().map(|b| b.start).filter(|&s| s != fn_addr).collect();
    let funcs = [fn_addr];
    let ctx = NameCtx { names, sections, funcs: &funcs, labels: &labels, data: None };
    let raw = listing.blocks.iter().flat_map(|b| b.insns.iter());
    for (insn, i) in insns.iter_mut().zip(raw) {
        debug_assert_eq!(insn.addr, i.addr);
        let segment =
            crate::data_items::section_in(sections, i.addr).map_or("", |s| s.name.as_str());
        let d = dis.decode_at(&i.bytes, i.addr);
        let mut line = line_build::instruction(&d, &i.bytes, segment, &ctx);
        if let Some(tok) =
            iat_mem_target(i.addr, &i.bytes, slot.bits).and_then(|at| imports.get(&at))
            && !line.operands.iter().any(|t| t.text.contains(tok.as_str()))
        {
            line.comment = Some(egui_listing::Token::new(tok, egui_listing::TokenClass::Comment));
        }
        insn.line = Some(line);
    }
}

/// `call/jmp [IAT]`: x64 RIP-relative `FF 15/25`, x86 абсолютный disp32.
fn iat_mem_target(addr: u64, bytes: &[u8], bits: u32) -> Option<u64> {
    let mut i = 0;
    if bits == 64 && bytes.first().is_some_and(|b| (0x40..=0x4f).contains(b)) {
        i = 1;
    }
    let op = *bytes.get(i)?;
    let modrm = *bytes.get(i + 1)?;
    if op != 0xFF || (modrm != 0x15 && modrm != 0x25) {
        return None;
    }
    let disp = bytes.get(i + 2..i + 6)?;
    let disp = i32::from_le_bytes(disp.try_into().ok()?);
    if bits == 64 {
        addr.checked_add((i + 6) as u64)?.checked_add_signed(i64::from(disp))
    } else {
        Some(disp as u32 as u64)
    }
}

fn listing_text(addr: u64, listing: &Listing) -> String {
    if listing.blocks.is_empty() {
        return format!("{addr:#x}: не код\n");
    }
    let mut text = format!("{addr:#x}: {} blocks\n", listing.blocks.len());
    for b in &listing.blocks {
        let marker = if b.start == addr { "*" } else { " " };
        let succs: Vec<String> = b.succs.iter().map(|s| format!("{s:#x}")).collect();
        let _ = writeln!(text, "{marker} {:#x}..{:#x} -> [{}]", b.start, b.end, succs.join(", "));
        for i in &b.insns {
            let bytes = hex_bytes(&i.bytes);
            let _ = writeln!(text, "{:#018x}  {bytes:<30}  {}", i.addr, i.text);
        }
    }
    text
}

fn search_of(
    slot: &Opened,
    mode: SearchMode,
    query: &str,
    addr: Option<u64>,
    options: &vect_db::SearchOptions,
    overlay: &BTreeMap<u64, String>,
    names: &BTreeMap<u64, String>,
) -> Result<Vec<SearchHit>, String> {
    let q = SearchQuery { mode, query, insn_addr: addr, names, overlay };
    let hits = search_db(&slot.db, slot.img, &q, options).map_err(|e| e.to_string())?;
    let image = slot.img.parsed(&slot.db);
    Ok(crate::search_window::rows_of(hits, image.base(), image.sections()))
}

struct Catalog {
    imports: Vec<ImportRow>,
    exports: Vec<ExportRow>,
    types: Result<Vec<TypeRow>, String>,
}

fn load_catalog(path: &std::path::Path, pdb: Option<&std::path::Path>) -> Result<Catalog, String> {
    let image = open_job_image(path).map_err(|e| format!("parsing {}: {e}", path.display()))?;
    // IMG-11: срезы образа, без промежуточной копии всего списка.
    let imports: Vec<ImportRow> = image
        .imports_slice()
        .iter()
        .map(|i| ImportRow {
            iat_addr: i.iat_addr,
            ordinal: i.ordinal,
            name: i.name.clone().unwrap_or_else(|| {
                i.ordinal.map(|o| format!("ord_{o}")).unwrap_or_else(|| "ord_?".into())
            }),
            library: i.dll.clone(),
            delay: i.delay,
            importer: i.importer.clone(),
        })
        .collect();
    let entry = image.entry_point();
    let mut exports: Vec<ExportRow> = image
        .exports_slice()
        .iter()
        .map(|e| ExportRow {
            name: e.name.clone(),
            aliases: e.aliases.clone(),
            addr: e.addr,
            ordinal: e.ordinal,
            is_entry: entry == Some(e.addr),
        })
        .collect();
    // IDA-parity: `AddressOfEntryPoint` из PE-заголовка — это не
    // экспорт из EAT, а «main entry» образа. IDA показывает его в
    // панели Exports отдельной строкой (`DllEntryPoint`/`start`) даже
    // у DLL с пустой export directory (типичный сценарий). Добавляем
    // синтетическую строку, если entry не совпадает ни с одним из
    // экспортов; имя выбираем по `IMAGE_FILE_DLL`.
    if let Some(ep) = entry
        && !exports.iter().any(|e| e.addr == ep)
    {
        let name = if image.is_dll() { "DllEntryPoint" } else { "EntryPoint" };
        exports.push(ExportRow {
            name: name.to_string(),
            aliases: Vec::new(),
            addr: ep,
            ordinal: 0,
            is_entry: true,
        });
    }
    let pdb_bytes = match pdb {
        Some(p) if p.is_file() => std::fs::read(p).ok(),
        _ => vect_db::sidecar_pdb(path),
    };
    let types = match pdb_bytes {
        None => Ok(Vec::new()),
        Some(bytes) => match vect_types::TypeStore::from_pdb(&bytes) {
            Ok(store) => Ok(vect_print::local_type_entries(&store)
                .into_iter()
                .map(|(id, name, size, definition)| TypeRow {
                    id: id.0,
                    name,
                    size,
                    kind: LocalTypeKind::Struct,
                    definition,
                })
                .collect()),
            Err(e) => Err(e.to_string()),
        },
    };
    Ok(Catalog { imports, exports, types })
}

/// Слот образа для тестов обхода чанка (`chunk_build`): открыть файл,
/// досчитать discovery, собрать чанк — без воркера и сообщений.
#[cfg(test)]
pub(crate) struct ChunkProbe(Opened);

#[cfg(test)]
impl ChunkProbe {
    pub(crate) fn open(path: &Path) -> Self {
        Self(open_slot(path, None, Arc::from(Vec::<u64>::new())).expect("open the sample"))
    }

    /// Discovery до конца и флаг D3 — как после `Msg::Functions`.
    pub(crate) fn finish_discovery(&self) -> Vec<u64> {
        let funcs = functions_of(&self.0.db, self.0.img).clone();
        self.0.functions_final.store(true, Ordering::Relaxed);
        funcs
    }

    pub(crate) fn sections(&self) -> Vec<DocSection> {
        doc_sections(self.0.img.parsed(&self.0.db))
    }

    pub(crate) fn chunk(&self, key: u64) -> (Vec<Line>, Vec<ChunkArrow>) {
        build_chunk(&self.0, key, &BTreeMap::new(), &BTreeMap::new())
    }

    /// Структуры rdex модуля адреса: `(начало, вид, символ)`.
    pub(crate) fn layout_at(&self, addr: u64) -> Vec<(u64, vect_db::LayoutKind, String)> {
        vect_db::layout_near(&self.0.db, self.0.img, addr).map_or_else(Vec::new, |l| {
            l.all().iter().map(|x| (x.start, x.kind, x.symbol.clone())).collect()
        })
    }

    /// `UNWIND_INFO` образа.
    pub(crate) fn unwind_infos(&self) -> Vec<u64> {
        vect_db::unwind_infos(&self.0.db, self.0.img).clone()
    }

    /// Инструкция CFG на границе чанков (`crossing_insn`).
    pub(crate) fn crossing(&self, boundary: u64) -> Option<(u64, u64)> {
        let funcs = functions_of(&self.0.db, self.0.img);
        crossing_insn(&self.0, funcs, boundary)
    }

    /// Число ссылок кода на данные (`data_refs`: CFG всех функций).
    pub(crate) fn code_refs(&self) -> usize {
        data_refs(&self.0.db, self.0.img).all().len()
    }

    /// Число слотов-указателей по релокациям и ссылок «данные → данные».
    pub(crate) fn pointer_counts(&self) -> (usize, usize) {
        (
            vect_db::pointer_relocations(&self.0.db, self.0.img).sites.len(),
            vect_db::data_pointer_refs(&self.0.db, self.0.img).all().len(),
        )
    }
}
