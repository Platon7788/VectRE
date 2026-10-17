//! Состояние вида: библиотека, вкладки-образы, Functions текущего образа.
//!
//! Без окна и GPU: тесты гоняют это напрямую. salsa сюда не входит — только
//! уже свёрнутые строки и RVA.

mod annotations;
mod catalog;
mod cfg_layout;
mod functions;
mod import_ref;
mod name_display;
mod navigation;
mod projects;
mod rows;
mod snapshot;
mod tabs;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

#[cfg(test)]
use vect_project::ImageKind;

pub(crate) use cfg_layout::edge_kind;
pub use cfg_layout::{layout_cfg, layout_cfg_with_conditionals};
#[cfg(doc)]
use functions::row_index_in;
pub use import_ref::parse_import_ref;
pub use rows::{
    ExportRow, FunctionRow, ImageTab, ImportRow, LoadState, LocalTypeKind, SearchHit, StrRow,
    TypeRow, XrefRow,
};
pub use snapshot::{
    CSpan, CSymbol, CSymbolTarget, CfgBlock, CfgEdge, CfgEdgeKind, CfgLayout, CfgNode,
    FunctionSnapshot, ListingInsn, SuspiciousKind,
};

/// Верхний предел light snapshot'ов в памяти (D2-B4, LRU 2026-09-23).
/// Автоанализ 28k-функционального образа порождал ~140 МиБ snapshot'ов;
/// теперь при превышении LRU-эвикция сбрасывает самые старые записи из
/// [`ViewState::snapshots`], а nav-статус функции переносится в
/// [`ViewState::nav_status`] — навигатор не теряет цвет. 2000 × ~5 КиБ ≈
/// 10 МиБ рабочего окна; когда пользователь скроллит по горячим областям,
/// повторное срабатывание автоанализа не понадобится (там уже full snapshot
/// после клика; full не вытесняется).
///
/// Порог выбран консервативно: реалистичное рабочее окно (просмотр
/// нескольких десятков функций подряд) целиком помещается; при этом
/// после автоанализа целого 28k-образа мы не таскаем в RAM снимки,
/// которые никто больше не откроет за сессию.
///
/// С 2026-09-25 light-снимок — только статус, без листинга и hex (модель
/// памяти, `docs/architecture/2026-09-25-memory-model.md`): до этого на
/// обфусцированном образе снимки весили мегабайты каждый, и 2000 из них —
/// гигабайты. LRU остаётся: запись всё ещё ~0,4 КиБ, а функций бывает 10^6.
pub const SNAPSHOTS_LIGHT_CAP: usize = 2000;

/// MEM-2 (INV-2 п. 3): сколько полных снимков держит вид. Полный снимок —
/// листинг, C, CFG, перекрёстки, ~340 КБ; `gui_goto` агента ×1000 копил их
/// без предела. Текущий снимок каждой вкладки закреплён и не вытесняется;
/// под давлением памяти (`Shrink`) остаются только закреплённые
/// ([`ViewState::shrink_full_snapshots`]).
pub const SNAPSHOTS_FULL_CAP: usize = 64;

/// Компактный статус функции для навигатора. Живёт в
/// [`ViewState::nav_status`] независимо от карты снимков и переживает
/// LRU-эвикцию light-снимка (D2-B4). Раньше navigator читал `snapshot_of`
/// напрямую — эвикция мгновенно превращала бы Ready в Unknown, и цветная
/// карта после автоанализа деградировала бы у больших образов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavStatusBits {
    pub kind: NavStatusKind,
    /// Маска [`SuspiciousKind`] — та же, что в
    /// [`FunctionSnapshot::suspicious_kinds`]. Ненулевая только для
    /// Ready-статусов, в которых deobf-пассы что-то отметили.
    pub suspicious_kinds: u8,
}

/// Категория nav-статуса функции: Loading / Ready / Failed. `Unknown`
/// (функция ещё не пробовали) — отсутствие записи, не отдельный вариант.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavStatusKind {
    Loading,
    Ready,
    Failed,
}

/// Старший бит id образа, открытого без `.vectre` («scratch»). Id образов
/// проекта — номер записи redb (с 1) и слот проекта (MP-1,
/// [`project_tab_id`]) ниже этого бита, так что scratch-вкладка никогда не
/// совпадает с образом проекта и переживает его открытие.
pub const SCRATCH_ID_BASE: u64 = 1 << 63;

/// MP-1: номер записи `.vectre` — младшие 32 бита id вкладки проекта.
pub const RECORD_BITS: u32 = 32;

/// MP-1: id вкладки образа проекта — слот открытого проекта (порядковый в
/// сессии, наименьший свободный, [`ViewState::open_project`]) над номером
/// записи `.vectre`. У первого открытого проекта слот 0 — id вкладки равен
/// номеру записи, как до MP; у двух проектов с записью 1 — разные id.
/// `None` — номер записи не помещается в 32 бита (такой проект вкладок не
/// получает) или слот слишком велик.
#[must_use]
pub fn project_tab_id(slot: u32, record: u64) -> Option<u64> {
    let slot = u64::from(slot);
    (record >> RECORD_BITS == 0 && slot < (SCRATCH_ID_BASE >> RECORD_BITS))
        .then_some((slot << RECORD_BITS) | record)
}

/// MP-1: номер записи `.vectre` по id вкладки проекта (у вкладки без
/// проекта — сам id: её запись писатель ищет в хранилище образца). Писатель
/// и пул зовут это на каждом обращении к проекту — id вкладки другого слота
/// с номером записи не путается.
#[must_use]
pub fn record_of(image_id: u64) -> u64 {
    if is_scratch(image_id) { image_id } else { image_id & ((1u64 << RECORD_BITS) - 1) }
}

/// MP-1: слот проекта вкладки (`None` — вкладка без проекта).
#[must_use]
pub fn slot_of(image_id: u64) -> Option<u32> {
    (!is_scratch(image_id)).then_some((image_id >> RECORD_BITS) as u32)
}

/// Id scratch-вкладки — по SHA-256 файла: тот же файл, брошенный дважды, —
/// та же вкладка, а два разных файла — две вкладки, каждая со своим анализом.
pub fn scratch_image_id(digest: &[u8; 32]) -> u64 {
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    SCRATCH_ID_BASE | (u64::from_le_bytes(head) >> 1)
}

/// Вкладка без проекта — см. [`SCRATCH_ID_BASE`].
pub fn is_scratch(image_id: u64) -> bool {
    image_id & SCRATCH_ID_BASE != 0
}

/// Фиксированный scratch-id для тестов (в работе id идёт от digest).
#[cfg(test)]
pub const SCRATCH_IMAGE_ID: u64 = SCRATCH_ID_BASE | 1;

/// «RVA» вида — ключ аннотации [`vect_project::annotation_key`]: VA минус
/// база по модулю 2^64. Им ключуются строки Функций, снимки, выбор, история
/// и аннотации проекта. У PE — обычный RVA; у дампа функция ниже базы
/// (модуль ниже первого, JIT) получает свой ключ — прежнее `saturating_sub`
/// сводило их все к 0 (RV-H H3, находка 5). Порядок ключей с порядком
/// адресов не совпадает — строки ищутся по адресу ([`row_index_in`]).
pub fn rva_of(addr: u64, image_base: u64) -> u64 {
    vect_project::annotation_key(addr, image_base)
}

/// VA по ключу аннотации и базе ([`vect_project::annotation_va`]).
pub fn va_of(rva: u64, image_base: u64) -> u64 {
    vect_project::annotation_va(rva, image_base)
}

/// Ключ для людей: у PE — RVA в hex, у функции ниже базы дампа — со знаком
/// (`-1000`), а не 16 цифр завёрнутого числа.
pub fn rva_text(rva: u64) -> String {
    if rva > i64::MAX as u64 { format!("-{:X}", rva.wrapping_neg()) } else { format!("{rva:X}") }
}

/// User-visible analysis status (translated by the shell, not stored as text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewStatus {
    /// Import click resolved to no image / export in this project.
    NotInProject,
    /// A function of a sample that is not in a project (no project open, or
    /// a scratch tab next to one) was renamed: the name lives only in this
    /// session.
    RenameSessionOnly,
    /// Переход по ссылке листинга не удался: адреса нет ни в одной строке
    /// (вне секций, символ без адреса).
    FollowFailed(u64),
    /// UI-C-13: `X` до конца discovery — перекрёстки ждут финального
    /// списка функций (иначе задание часами держало бы поток пула).
    XrefsWaitDiscovery,
}

/// MP-1: открытый проект — слот id его вкладок ([`project_tab_id`]) и файл.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenProject {
    pub slot: u32,
    pub path: PathBuf,
}

/// Вид — чистая функция от снимка и этого состояния (архитектура §8.1).
#[derive(Debug, Clone, Default)]
pub struct ViewState {
    /// MP-1: открытые проекты (слот → файл `.vectre`), по слоту.
    projects: Vec<OpenProject>,
    /// MP-1: слот проекта, выбранного последним (открытием или вкладкой), —
    /// активный, когда у текущей вкладки проекта нет.
    last_project: Option<u32>,
    /// Имена данных и экспортов образа (`Msg::DataNames`): `Ctrl+G`
    /// листинга и переход по `mod!name` к экспорту другой вкладки по любому
    /// имени слота (F14).
    data_names: BTreeMap<u64, std::sync::Arc<crate::listing_source::DataNames>>,
    /// Версии каталога данных не переиспользуются после закрытия образа.
    data_names_versions: BTreeMap<u64, u64>,
    /// LST-4: диагностики образа группами (`Msg::Diagnostics`).
    diagnostics: BTreeMap<u64, Result<std::sync::Arc<[vect_db::DiagGroup]>, String>>,
    images: Vec<ImageTab>,
    current_tab: Option<u64>,
    functions: BTreeMap<u64, LoadState<Vec<FunctionRow>>>,
    current_rva: BTreeMap<u64, u64>,
    /// Ghidra-like back/forward through function selections (image_id, rva).
    nav_stack: Vec<(u64, u64)>,
    nav_index: usize,
    overlay: BTreeMap<(u64, u64), String>,
    /// MG-4: имена, данные или снятые без строки Функций
    /// ([`Self::set_function_name`]): пришедшие позже строки свёрнуты без
    /// них — [`Self::set_functions`] накладывает их сверху.
    unrowed_names: BTreeSet<(u64, u64)>,
    /// Full decompile requested for a light Ready slot — keep showing light.
    full_upgrade_pending: HashSet<(u64, u64)>,
    snapshots: BTreeMap<(u64, u64), LoadState<FunctionSnapshot>>,
    /// Nav-статус функции для карты навигатора: сохраняется даже после
    /// LRU-эвикции light-снимка (D2-B4). Обновляется всякий раз, когда
    /// меняется статус в [`Self::snapshots`], но живёт независимо от
    /// цены хранения (~16 байт/запись против ~5 КиБ снимка).
    nav_status: BTreeMap<(u64, u64), NavStatusBits>,
    /// Insertion-order очередь **light Ready** записей для LRU-эвикции
    /// (D2-B4). Инвариант: каждая light Ready в [`Self::snapshots`] имеет
    /// ровно одну запись здесь. Full-снимки в LRU не входят (их немного,
    /// каждый — интерактивный клик пользователя, ценнее). Loading/Failed
    /// тоже не в LRU: Loading заменяется быстро, Failed мал (String).
    snapshots_light_lru: LightLru,
    /// MEM-2: LRU полных Ready-снимков ([`SNAPSHOTS_FULL_CAP`]).
    snapshots_full_lru: LightLru,
    /// Давление памяти: полные снимки — только закреплённые.
    full_snapshots_shrunk: bool,
    /// Растёт при любом изменении карты снимков или списков функций —
    /// навигатор пересчитывает статусы колонок только по ней, не на каждый кадр.
    snapshots_version: u64,
    /// UI-V-7: та же версия, но на образ.
    image_map_version: BTreeMap<u64, u64>,
    /// Версия строк функций на образ: растёт, когда меняется сам список
    /// (загрузка, частичный список, переименование, закрытие вкладки).
    /// Таблица Функций пересчитывает фильтр и сортировку только по ней —
    /// снимки меняются независимо от строк, поэтому счётчик отдельный, и
    /// автоанализ (снимок за снимком) не пересортировывает таблицу.
    functions_version: BTreeMap<u64, u64>,
    /// Образы, чей список функций ещё частичный (discovery идёт): снимков для
    /// них не просим — образ ещё не открыт у воркера, и ответ был бы
    /// «image is not loaded» навсегда.
    functions_partial: HashSet<u64>,
    /// Образы, чей слот воркер уже держит (пришёл `Msg::Opened`). D3:
    /// `request_chunks` открывается по этому флагу, а не по финальному
    /// `Msg::Functions`, — чанки листинга собираются линейной развёрткой,
    /// пока discovery считается в фоне.
    slot_open: HashSet<u64>,
    highlighted_listing_addrs: Vec<u64>,
    highlighted_c_lines: Vec<u32>,
    /// RV-H H7: последний номер снимка ([`FunctionSnapshot::seq`]).
    snapshot_seq: u64,
    /// RV-H H7: версия комментариев всех образов — растёт на каждое
    /// изменение карты; входит в версию источника панели C.
    comments_version: u64,
    /// MG-5: подсветка агента (`gui_highlight`) по образу — своя у каждой
    /// вкладки (фоновая не теряет её), клик пользователя её не снимает;
    /// рисуется отметкой в поле листинга (`DocSource::line_mark`).
    agent_highlights: BTreeMap<u64, BTreeSet<u64>>,
    imports: BTreeMap<u64, LoadState<Vec<ImportRow>>>,
    exports: BTreeMap<u64, LoadState<Vec<ExportRow>>>,
    types: BTreeMap<u64, LoadState<Vec<TypeRow>>>,
    /// Строки образа (окно «Строки», STR-UI): `Arc` — фильтр и сортировку
    /// окна считает фоновый поток над тем же срезом, без копии.
    strings: BTreeMap<u64, LoadState<Arc<[StrRow]>>>,
    /// Число перекрёстных ссылок на каждую строку (`Msg::StringXrefs`) и
    /// версия функций, с которой оно посчитано: `counts[i]` — строка `i`.
    string_xrefs: BTreeMap<u64, (u64, Arc<[u32]>)>,
    /// Версия данных окна строк образа (строки или их счёт ссылок): растёт
    /// на загрузку, готовность, ошибку, новый счёт и забывание.
    strings_version: BTreeMap<u64, u64>,
    /// Версия каталога образа (импорты, экспорты, типы): растёт на каждую
    /// загрузку, готовность и ошибку — таблицы каталожных окон пересобирают
    /// свой индекс только по ней.
    catalog_version: BTreeMap<u64, u64>,
    /// Статус-строка: [`ViewStatus::NotInProject`] после клика по импорту вне проекта.
    status: Option<ViewStatus>,
    /// Комментарии листинга на образ: VA → текст. Уходят воркеру вместе с
    /// именами при сборке чанка; в `.vectre` их пишет B9a.
    comments: BTreeMap<u64, Arc<BTreeMap<u64, String>>>,
    /// B9a: комментарии проекта, ждущие открытия своего образа. RVA →
    /// текст; ключ `(image_id, rva)`. После открытия образа (`Msg::Opened`
    /// D3 → `set_image_meta` с известной `base`) относящиеся к нему записи
    /// автоматически конвертируются в VA и переезжают в [`Self::comments`].
    /// Держится до `set_project` — открытие нового проекта чистит.
    pending_comments: BTreeMap<(u64, u64), String>,
    /// RV-H H4 (6): сколько строк функций обошли пути, принимающие список
    /// (`set_functions`, пачки discovery) — тесты сложности.
    #[cfg(test)]
    row_work: u64,
    /// RV-H H4 (14): «Функции [всего/проанализировано]» — число строк
    /// образа со статусом навигатора Ready. Ведётся по ходу: снимок —
    /// ±1 (двоичный поиск строки), смена набора строк — пересчёт по
    /// статусам образа. Прежде пересчёт всех строк шёл на каждую новую
    /// версию карты снимков — во время автоанализа это каждый кадр (1,4 мс
    /// на mshtml).
    analyzed: BTreeMap<u64, usize>,
    #[cfg(test)]
    analyzed_recounts: u64,
    /// LST-1: как показывать имена (настройка «Имена»).
    name_display: vect_db::NameDisplay,
    /// LST-1: растёт на каждую смену [`Self::name_display`] — входит в
    /// версию имён всех образов ([`Self::names_version`]).
    name_epoch: u64,
    /// LST-2: имена кадра и предел XREF (настройка «Листинг»).
    listing_look: crate::listing_look::ListingLook,
}

impl ViewState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_status(&mut self, status: Option<ViewStatus>) {
        self.status = status;
    }

    pub fn status(&self) -> Option<ViewStatus> {
        self.status
    }
}

/// UI-V-18 (аудит 2026-09-23): LRU light-снимков без линейного поиска.
/// Раньше каждое касание / удаление искало ключ в `VecDeque` из 2000
/// записей. Теперь очередь хранит `(ключ, штамп)`, а карта — текущий штамп
/// ключа: удаление — снятие из карты, устаревшие записи очереди
/// пропускаются при вытеснении и периодически вычищаются.
#[derive(Debug, Clone, Default)]
struct LightLru {
    order: VecDeque<((u64, u64), u64)>,
    live: std::collections::HashMap<(u64, u64), u64>,
    next: u64,
}
