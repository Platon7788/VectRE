//! Язык UI ↔ рабочий поток: задания `Job`, операции с файлами проекта, ответы `Msg`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use egui_listing::{Line, Xref};
use vect_db::SearchMode;

use super::seeds::SeedsOutcome;
use crate::analysis::{AnalysisPhase, AnalysisTask};
use crate::listing_doc::ChunkArrow;
use crate::sample_probe::SampleProbe;
use crate::view::{
    ExportRow, FunctionRow, FunctionSnapshot, ImageTab, ImportRow, SearchHit, StrRow, TypeRow,
};

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use super::WorkerPort;
#[cfg(doc)]
use super::queue::{agent_limit, job_priority};

pub enum Job {
    /// Открыть `.vectre` или PE/minidump. I/O только здесь, не в `App::new`.
    Open { path: PathBuf },
    /// Persist a PE/minidump into an open `.vectre` and return its tab.
    AddImage { project: PathBuf, path: PathBuf },
    /// Добавить файлы `paths` в `project` одним заданием (хаб): хеши —
    /// параллельно, запись — одна на все. Ответ — [`Msg::AddedImages`].
    AddImages { project: PathBuf, paths: Vec<PathBuf> },
    /// Файл образа `image_id` (номер записи) проекта `project` — `path`: его
    /// указал пользователь. Ответ — [`Msg::ImageRelocated`].
    RelocateImage { project: PathBuf, image_id: u64, path: PathBuf },
    /// Образ `image_id` уходит из проекта `project` в свободные. SCR-2:
    /// `samples_dir` известен — знания проекта о нём сначала ложатся в его
    /// хранилище (ответ — отдельным
    /// [`Msg::KnowledgeKept`]), и запись удаляется, только если они там: не
    /// сохранились (хранилище другого формата, ввод-вывод, …) — запись и
    /// знания остаются, ошибка — итог задания. `None` — хранить негде: уходит
    /// только запись без знаний.
    RemoveImage { project: PathBuf, image_id: u64, samples_dir: Option<PathBuf> },
    /// RV-D 14: перенести образ `image_id` из проекта `from` в `to` со всеми
    /// знаниями о нём и индексом функций (одна транзакция в `to`, затем
    /// удаление из `from`).
    MoveImage { from: PathBuf, image_id: u64, to: PathBuf },
    /// Вкладка закрыта: забыть образ (salsa `Database` + `ImageInput`).
    /// Id теперь на файл, и без этого каждый когда-либо открытый образец
    /// сидел бы в памяти до конца сессии; `LoadFunctions` открывает заново.
    CloseImage { image_id: u64 },
    /// Fast PE/minidump header probe — no function discovery.
    ProbeSample { image_id: u64, path: PathBuf },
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
        /// CAS-1: тождество образца (`ImageTab::sha256` — ключ хранилища
        /// образца) — эпоха кэша анализа; `None` — воркер посчитает сам,
        /// если кэш включён.
        identity: Option<[u8; 32]>,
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
    ReloadProjectOverlay { project: PathBuf },
    /// Файловая операция над `.vectre` из хаба (создать / переименовать /
    /// удалить) — на писателе проекта, не на UI-потоке (UI-X-2 / P3).
    ProjectFile { op: ProjectFileOp },
    /// UI-X-1 / UI-C-16: список образов `.vectre` для хаба проекта и для
    /// открытия образа из хаба — читается писателем проекта, не UI-потоком
    /// (раньше хаб открывал redb на каждом кадре). Ответ —
    /// `Msg::ProjectImages`.
    PeekProjectImages { project: PathBuf },
    Snapshot {
        image_id: u64,
        addr: u64,
        rva: u64,
        /// Карта VA → имя функции для декомпиляции/xrefs. Хранится
        /// `Arc` — 28k-функциональный образ + 28k заданий автоанализа
        /// = 800M строчных клонов, если не разделять. Единственный
        /// владелец на `App::names_arc`; сюда `Arc::clone` (24 байта).
        names: Arc<BTreeMap<u64, String>>,
        /// LST-1: режим показа имён — листинг, C, перекрёстки снимка.
        display: vect_db::NameDisplay,
        /// LST-2: имена кадра в операндах узлов графа (как в листинге).
        frame_names: bool,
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
    LoadCatalog { image_id: u64, path: PathBuf, pdb: Option<PathBuf> },
    /// B6: индекс строк образа. Слот воркера уже держит DB — переиспользуем
    /// его `strings_of` (salsa memo), чтобы кэш пришёлся тому же образу, что
    /// и `build_chunk` (аннотация строк в `.rdata`).
    LoadStrings { image_id: u64 },
    /// Окно «Vftable»: таблицы модуля под адресом `addr` (PE — сам образ),
    /// факты rdex `module_types` (salsa-memo, раз на модуль). Ответ —
    /// `Msg::Vtables` с тем же `addr`.
    LoadVtables { image_id: u64, addr: u64 },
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
    DataNames { image_id: u64 },
    /// UI-5: кучи дампа для окна «Кучи» (`vect_db::dump_heaps`) под
    /// остановкой окна. Ответ — `Msg::Heaps`.
    Heaps { image_id: u64, stop: vect_db::QueryStop },
    /// UI-5: перепись объектов дампа (rdex K2) над его кучами — по кнопке
    /// окна, под его остановкой. Ответ — `Msg::HeapCensus`.
    HeapCensus { image_id: u64, heaps: Arc<rdex::facts::DumpHeaps>, stop: vect_db::QueryStop },
    /// UI-5: объект блока, чьи пользовательские данные начинаются на
    /// `addr` (ширина указателя кучи `width`). Ответ — `Msg::HeapObject`.
    HeapObject { image_id: u64, addr: u64, width: u64, census: Option<Arc<rdex::facts::Census>> },
    /// LST-4: диагностики образа группами (`vect_db::image_diagnostic_groups`:
    /// открытие и, у дампа, обходы релокаций и куч). Ответ —
    /// `Msg::Diagnostics`; окно «Диагностики» и чип панели инструментов.
    Diagnostics { image_id: u64 },
    /// W1: сводка файла образа для окна «Файл» (`vect_image::triage::of_file`:
    /// файл читается заново и сверяется с открытым). Ответ — `Msg::Triage`.
    Triage { image_id: u64 },
    /// F21: карта данных модуля с базой `base` (`vect_db::module_data_types`)
    /// — для типов строк данных листинга. Ставит пул (модуль
    /// `worker::data_maps`), не App. Ответ — `Msg::DataMapReady`.
    DataMap { image_id: u64, base: u64 },
    /// MEM-1a: порция прогрева сигнатур образа с компоненты `from` графа
    /// вызовов (`vect_db::warm_step`). Ответ — `Msg::SignaturesWarmed`.
    WarmSignatures { image_id: u64, from: u32 },
    /// MEM-1b: факты всего образа, которые нужны полному чанку листинга
    /// (`noreturn_functions`, `call_graph`, `data_refs`) — после discovery и
    /// после записи seed'ов (модуль `worker::facts`). Ставит сам пул; ответ
    /// — `Msg::ImageFacts`.
    ImageFacts { image_id: u64 },
    /// MEM-1b: области кода образа и решения о них
    /// (`vect_db::region_plausibility`). Ответ — `Msg::Regions`.
    Regions { image_id: u64 },
    /// MEM-1b: решение пользователя об области с началом `start` — во вход
    /// базы слота и, если вкладка в проекте, в `.vectre`. Ответ —
    /// `Msg::RegionPolicySet`.
    SetRegionPolicy {
        image_id: u64,
        start: u64,
        policy: vect_db::RegionPolicy,
        project: Option<PathBuf>,
    },
    /// SCR-2: знания образа между хранилищем образца и проектом
    /// ([`KnowledgeOp`]) — на писателе, по порядку с правками. Ответ —
    /// `Msg::KnowledgeDone`.
    Knowledge { op: KnowledgeOp },
    /// SCR-1: хранилище образца вкладки без проекта (`store`,
    /// `vect_project::samples`). `create: None` — прочитать знания, если файл
    /// есть (открытие вкладки: имена и комментарии возвращаются); `Some` —
    /// создать файл, если его нет, и сверить образец (перед первой правкой).
    /// Ответ — `Msg::SampleStore`.
    SampleStore { store: PathBuf, image_id: u64, create: Option<vect_project::PreparedImage> },
    /// Имя функции в `.vectre` (overlay + журнал ops): проекта или — у
    /// вкладки без проекта (scratch id) — её хранилища образца (SCR-1).
    RenameFunction {
        project: PathBuf,
        image_id: u64,
        rva: u64,
        name: String,
        /// MCP-1: кто пишет (`human` или `agent:<имя>`) — в журнал проекта.
        origin: String,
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
        /// MCP-1: см. `RenameFunction::origin`.
        origin: String,
        /// См. `RenameFunction::ticket`.
        ticket: u64,
    },
    /// Маркеры и закладки листинга вкладки в её файле знаний (проект или
    /// хранилище образца): прочитать при открытии или записать порцию
    /// изменений виджета. Ответ — `Msg::ListingMarks`.
    ListingMarks { project: PathBuf, image_id: u64, op: ListingMarksOp },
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
        /// MCP-1: см. `RenameFunction::origin`.
        origin: String,
        /// См. `RenameFunction::ticket` (MG-4: ответ агенту — по нему).
        ticket: u64,
    },
    /// MCP-1: владельцы имён и комментариев проекта (кто поставил) —
    /// защита имён человека от перезаписи агентом. Ответ —
    /// `Msg::ProjectOwners`.
    ReadOwners { project: PathBuf },
    /// MCP-1: отменить все правки происхождения `origin` (пропуская позже
    /// изменённые другим). Ответ — `Msg::OriginUndone`.
    UndoOrigin { project: PathBuf, origin: String, ticket: u64 },
    /// MG-1: seed'ы «Сделать функцией» образа — **всё множество** (ключи
    /// проекта, `VA − база`) — во вход базы живого слота, барьером записи
    /// (модуль `seeds`). Discovery идёт — множество ждёт её конца. `rev` —
    /// номер множества у App: старшее побеждает младшее, пришедшее позже.
    /// Ответ — `Msg::SeedsApplied`; после записи пул сам ставит
    /// [`Job::RefreshFunctions`].
    ApplySeeds { image_id: u64, rev: u64, seeds: Arc<[u64]> },
    /// MG-1: список функций слота на ревизии после записи seed'ов — разница
    /// со списком UI в `Msg::FunctionsDelta`. Ставит пул, не App.
    RefreshFunctions { image_id: u64 },
    /// Чанк непрерывного листинга: строки для адресов чанка `key`
    /// (spec `2026-09-18-continuous-listing-design.md` §2). `comments` —
    /// пользовательские комментарии образа по VA (ложатся на строку адреса).
    ListingChunk {
        image_id: u64,
        key: u64,
        /// См. `Job::Snapshot::names` — общий Arc, чтобы прокрутка
        /// листинга по чанкам не копировала карту имён N раз.
        names: Arc<BTreeMap<u64, String>>,
        /// LST-1: режим показа имён (функции, импорты, структуры rdex).
        display: vect_db::NameDisplay,
        /// LST-2: имена кадра в операндах и предел XREF.
        look: crate::listing_look::ListingLook,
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
        /// LST-1: режим показа имён в подписях ссылок.
        display: vect_db::NameDisplay,
        /// Версия имён `names` (RV-H H3): эхо в `Msg::Xrefs`; ответ со
        /// старыми именами UI не кладёт в кэш.
        names_version: u64,
        /// ID конкретного запроса; эхо сохраняется и при отказе.
        request_id: u64,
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
    Agent { image_id: u64, prio: vect_mcp::AgentPriority, job: vect_mcp::AgentJob },
}

/// Файловая операция хаба над `.vectre`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectFileOp {
    Create(PathBuf),
    Rename {
        from: PathBuf,
        to: PathBuf,
    },
    /// Удалить `.vectre` — в корзину Windows (`worker::project_delete`). Писатель
    /// сначала читает его образцы (RV-H 11) и возвращает их в
    /// [`Msg::ProjectFileDone::released`] — они становятся свободными; список не
    /// читается — освобождать нечего.
    ///
    /// SCR-2b: `samples_dir` — каталог хранилищ образцов: знания каждого образца
    /// потом ложатся в его хранилище (ответ — [`Msg::KnowledgeKept`]); `None` —
    /// остаются только в файле проекта.
    Delete {
        path: PathBuf,
        samples_dir: Option<PathBuf>,
    },
}

/// Что сделать с маркерами и закладками листинга ([`Job::ListingMarks`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListingMarksOp {
    /// Прочитать все маркеры и закладки образа.
    Read,
    /// Маркер `mark` на строках `rvas` (`None` — снять): одна порция
    /// `ListingEvents::mark_changed`.
    Marks { rvas: Vec<u64>, mark: Option<vect_project::ListingMark> },
    /// Закладка строки `rva` (`None` — снята).
    Bookmark { rva: u64, bookmark: Option<vect_project::ListingBookmark> },
}

/// SCR-2: перенос знаний образа (дизайн 2026-10-05 §8.1) — импорт с
/// происхождением, дополняет и не перезаписывает
/// ([`vect_project::Project::import_knowledge`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnowledgeOp {
    /// Хранилище образца `store` → образ `image_id` (номер записи) проекта
    /// `project`: «В проект» (хаб, перетаскивание в проект), «Открыть в
    /// проекте» вкладки без проекта, «Импортировать сохранённый анализ».
    /// Нет файла хранилища — ничего (пустой отчёт).
    Import { store: PathBuf, project: PathBuf, image_id: u64 },
    /// Удалить хранилище образца `store` («Очистить сохранённый анализ»).
    Clear { store: PathBuf },
}

/// Что из знаний проекта легло в хранилища образцов ([`Msg::KnowledgeKept`]);
/// чего там нет, есть в файле проекта в корзине.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Kept {
    pub report: vect_project::ImportReport,
    /// Образцы, в чьём хранилище остались другие значения (`report.kept`).
    pub clashing: Vec<String>,
    /// Что не перенесено вовсе и почему.
    pub failed: Vec<String>,
}

/// MCP-1: элемент с владельцем: `(образ, вид, rva)`.
pub(crate) type OwnerKey = (u64, vect_project::ItemKind, u64);

/// SCR-2: прочитанное из хранилища образца при открытии вкладки — знания
/// и владельцы элементов (кто поставил имя или комментарий: правило «агент
/// не перезаписывает человека» судит по ним, как у проекта).
#[derive(Debug, Clone, Default)]
pub struct StoreRead {
    pub knowledge: vect_project::samples::Knowledge,
    /// `(вид, rva)` → происхождение.
    pub owners: Vec<((vect_project::ItemKind, u64), String)>,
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
    /// SCR-1: ответ на [`Job::SampleStore`]. `restore` — это было чтение при
    /// открытии вкладки (знания — в вид); иначе — создание перед правкой
    /// (знаний нет, важна только ошибка).
    SampleStore {
        image_id: u64,
        restore: bool,
        result: Result<Option<StoreRead>, String>,
    },
    OpenFailed {
        err: String,
    },
    /// RGN-3: `path` — сырой регион без имени дампера и без ответа «база и
    /// разрядность»: App спросит (или возьмёт ответ, запомненный для этих
    /// байт) и повторит открытие (`project` — `None`) или добавление в
    /// `project`. `why` — отказ `RGN0030` (агенту — как есть).
    RegionAsk {
        path: std::path::PathBuf,
        project: Option<std::path::PathBuf>,
        file_sha256: [u8; 32],
        why: String,
    },
    /// Ответ [`Job::AddImages`]: по ответу на файл, в порядке путей, —
    /// [`Msg::AddedImage`] или отказ ([`Msg::OpenFailed`], [`Msg::RegionAsk`]).
    AddedImages {
        parts: Vec<(PathBuf, Msg)>,
    },
    AddedImage {
        image: ImageTab,
        /// DUP-1: образец с тем же хешем уже был в проекте — `image` — его
        /// прежняя запись, новой нет.
        existed: bool,
        /// SCR-2: проект, куда добавлен образ (импорт сохранённого анализа).
        project: PathBuf,
    },
    /// Путь файла, который указал пользователь, записан в проект (как
    /// записан) или нет (почему).
    ImageRelocated {
        result: Result<PathBuf, String>,
    },
    /// SCR-2: ответ на [`Job::Knowledge`].
    KnowledgeDone {
        op: KnowledgeOp,
        result: Result<vect_project::ImportReport, String>,
    },
    /// SCR-2: знания проекта `project` легли в хранилища образцов: образец ушёл в
    /// свободные или проект удалён (`deleted`).
    KnowledgeKept {
        project: PathBuf,
        deleted: bool,
        kept: Kept,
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
    /// Ответ на [`Job::LoadVtables`] для адреса `addr`.
    Vtables {
        image_id: u64,
        addr: u64,
        answer: Result<crate::vftables_window::VtablesAnswer, String>,
    },
    /// Ответ на [`Job::StringXrefs`]: `counts[i]` — ссылки на `i`-ю строку
    /// `Msg::Strings`; `None` — не посчитано (discovery идёт, образ закрыт,
    /// паника).
    StringXrefs {
        image_id: u64,
        functions_version: u64,
        counts: Option<Vec<u32>>,
        /// STR-2: строки окна после анализа (`vect_db::strings_with_refs`:
        /// и найденные ссылкой) — `counts` в их порядке; `None` вместе с
        /// `counts`.
        rows: Option<Vec<crate::view::StrRow>>,
    },
    /// Ответ на [`Job::DataNames`] (образ не открыт или паника — пусто).
    DataNames {
        image_id: u64,
        names: Arc<crate::listing_source::DataNames>,
    },
    /// Ответ на [`Job::Heaps`].
    Heaps {
        image_id: u64,
        walk: crate::heaps_window::HeapsReply,
    },
    /// Ответ на [`Job::HeapCensus`]: перепись и её время; `Err` — почему
    /// нет (пусто — остановлена).
    HeapCensus {
        image_id: u64,
        census: Result<(Arc<rdex::facts::Census>, std::time::Duration), String>,
    },
    /// Ответ на [`Job::HeapObject`].
    HeapObject {
        image_id: u64,
        addr: u64,
        object: crate::heaps_window::HeapObject,
    },
    /// Ответ на [`Job::Diagnostics`]: группы или почему их нет (образ
    /// закрыт, паника).
    Diagnostics {
        image_id: u64,
        groups: Result<Arc<[vect_db::DiagGroup]>, String>,
    },
    /// Ответ на [`Job::Triage`]: строки сводки или текст отказа (не тот
    /// файл, дамп, паника).
    Triage {
        image_id: u64,
        rows: Result<Vec<vect_image::triage::rows::Row>, String>,
    },
    /// F21: карта данных модуля `base` построена (`Job::DataMap`; у PE —
    /// `Job::Diagnostics`, который строит её ради строк диагностики): группы
    /// диагностик со строками построенных карт и пересборка чанков
    /// документа. `groups` — `None`: задание упало, карты нет.
    DataMapReady {
        image_id: u64,
        base: u64,
        groups: Option<Arc<[vect_db::DiagGroup]>>,
    },
    /// Ответ на [`Job::WarmSignatures`]: прогретые функции (их заголовки в
    /// листинге — уже с полной сигнатурой), откуда продолжать (`None` —
    /// образ прогрет или закрыт), сколько прогрето из скольких.
    SignaturesWarmed {
        image_id: u64,
        warmed: Vec<u64>,
        next: Option<u32>,
        done: usize,
        total: usize,
    },
    /// MEM-1b: сторож памяти остановил (или не начал повтор) задание —
    /// причина с числами, для тоста; ответ самого задания несёт её же в
    /// тексте ошибки.
    MemoryRefusal {
        text: String,
    },
    /// Ответ на [`Job::ImageFacts`]: `ready` — факты образа в мемо, чанки
    /// листинга, собранные до них (без сигнатур и перекрёстков, на
    /// `local_cfg`), пересобираются; `false` — не посчитаны (отмена,
    /// паника, отказ по памяти), листинг остаётся на первом показе.
    ImageFacts {
        image_id: u64,
        ready: bool,
    },
    /// Ответ на [`Job::Regions`].
    Regions {
        image_id: u64,
        regions: Result<Arc<[vect_db::RegionVerdict]>, String>,
    },
    /// Ответ на [`Job::SetRegionPolicy`]: записано — или почему нет.
    RegionPolicySet {
        image_id: u64,
        result: Result<(), String>,
    },
    /// Чанк непрерывного листинга. Пустой `lines` — чанк вне секций.
    /// `arrows` — переходы инструкций чанка парами адресов; в номера строк
    /// их переводит документ.
    ListingChunk {
        image_id: u64,
        key: u64,
        lines: Vec<Line>,
        arrows: Vec<ChunkArrow>,
        /// F21: подсказки строк данных с типом из карты данных — адрес →
        /// вид, тип, ступень и доказательство rdex.
        tips: Vec<crate::data_items::ChunkTip>,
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
    /// Ответ [`Job::ListingMarks`]: прочитанное (`Some` — на `Read`) или
    /// итог записи; `Err` — причина (тост).
    ListingMarks {
        image_id: u64,
        result: Result<Option<vect_project::ListingMarks>, String>,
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
    /// MCP-1: ответ на [`Job::ReadOwners`]: `(образ, вид, rva)` →
    /// происхождение.
    ProjectOwners {
        path: PathBuf,
        owners: Result<Vec<(OwnerKey, String)>, String>,
    },
    /// MCP-1: ответ на [`Job::UndoOrigin`].
    OriginUndone {
        ticket: u64,
        result: Result<vect_project::UndoReport, String>,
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
    /// забывает запрос только совпадающего поколения и повторяет позже.
    ListingChunkFailed {
        image_id: u64,
        key: u64,
        /// Эхо поколения запроса: старый отказ не меняет новый документ.
        generation: u64,
        err: String,
    },
    /// Ответ на [`Job::Xrefs`]: `to` — кто ссылается на `addr`, `from` —
    /// куда ведёт инструкция по `addr`. Пустые секции подтверждены;
    /// отказ возвращается отдельным `XrefsFailed`.
    Xrefs {
        image_id: u64,
        addr: u64,
        to: Vec<Xref>,
        from: Vec<Xref>,
        /// Эхо `Job::Xrefs::names_version`.
        names_version: u64,
        /// ID конкретного запроса; эхо сохраняется и при отказе.
        request_id: u64,
    },
    /// Отказ не является подтверждённым пустым результатом.
    XrefsFailed {
        image_id: u64,
        addr: u64,
        names_version: u64,
        /// ID конкретного запроса; эхо сохраняется и при отказе.
        request_id: u64,
        err: String,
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
