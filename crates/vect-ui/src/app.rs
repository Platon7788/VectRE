//! Оболочка: сплэш → колонки (библиотека | Секции+Символы | вкладки образов).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::sample_probe::{self, SampleProbe};
use egui::{
    Align2, Color32, CornerRadius, FontId, Frame, Label, Margin, RichText, Sense, Stroke, Ui,
    WidgetText,
};
use egui_tiles::{Behavior, SimplificationOptions, TileId, Tree, UiResponse};
use vect_project::{FunctionIndex, FunctionIndexRow, ImageKind};

use crate::analysis::AnalysisState;
use crate::chrome::{self, ChromeAction};
use crate::confirm::{self, ConfirmChoice, ConfirmKind, ConfirmState};
use crate::console::ConsoleState;
use crate::i18n::{Key, Locale};
use crate::listing_doc::{ChunkArrow, DocSection, ListingDoc};
use crate::listing_pane::PaneOutput;
use crate::listing_source::{DocSource, XrefCache};
use crate::mcp_host::HostStatus;
use crate::nav::{NavAction, NavItem, NavState};
use crate::navmap::{NavCache, NavKey, NavSection};
use crate::project_hub::{self, ConfirmOutcome, ExecNext, HubEnv, HubRequest, ProjectModalState};
use crate::settings::{self, Settings};
use crate::sound::{Cue, Sound};
use crate::status_bar::{self, StatusBar};
use crate::theme::{chrome_bg, danger, ground, hair, hero_crest, ink, ink_dim, muted};
use crate::tiles::{self, Pane};
use crate::toast::ToastState;
use crate::tools::CatalogCtx;
use crate::view::{FunctionRow, ImageTab, LoadState, ViewState, is_scratch};
use crate::vtable::{GraphKey, ImageTables, SegmentCtx, section_has_va};
use crate::windows::{WindowSpec, tool_window};
use crate::worker::{Job, Msg, ProjectFileOp, SeedsOutcome, Worker};
use egui_material_icons::icons::{
    ICON_ACCOUNT_TREE, ICON_ALT_ROUTE, ICON_CODE, ICON_DATA_OBJECT, ICON_DOWNLOAD, ICON_EDIT,
    ICON_SEARCH, ICON_SETTINGS, ICON_TAG, ICON_TERMINAL, ICON_UPLOAD,
};
use egui_modal::{ButtonKind, Modal, ModalIcon};
use egui_vtable::{TableEvents, virtual_table};

const SPLASH_HOLD: Duration = Duration::from_millis(400);
const TILES_SAVE_DEBOUNCE: Duration = Duration::from_millis(400);
/// UI-C-17: запись `VectRE.app` — не чаще, чем раз в эту паузу правок.
const SETTINGS_SAVE_DEBOUNCE: Duration = Duration::from_millis(400);
/// Сколько выход ждёт писателя проекта и пул (UI-C-11).
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);
/// Отступ блоков левой колонки и блока контента от рейла, ряда чипов,
/// статус-бара и правого края окна.
const LEFT_PAD: i8 = 6;
/// Зазор между блоками Сегменты и Функции и между колонкой и контентом — от
/// рамки до рамки; в нём — грип «• • •» / «⋮», за него тянется сплиттер.
const LEFT_GAP: i8 = 10;
/// Радиус захвата рёбер сплиттеров. Ребро панели egui лежит у дальнего края
/// её внешнего поля — то есть на дальней стороне зазора (`panel.rs`:
/// `resize_pos` = `outer_rect.right()` / `.bottom()`), а зона захвата — это
/// ребро ± радиус; чтобы тянуть за весь зазор, радиус не меньше зазора.
const SPLIT_GRAB_RADIUS: f32 = LEFT_GAP as f32;
const _: () = assert!(SPLIT_GRAB_RADIUS >= LEFT_GAP as f32);

// Геометрия инструментальных окон (`windows::tool_window`): где появляются
// и в каких пределах тянутся. Позицию и размер после этого помнит окно.
const CONSOLE_WINDOW: WindowSpec = WindowSpec::sized(
    crate::console::DEFAULT_POS,
    crate::console::DEFAULT_SIZE,
    crate::console::MIN_SIZE,
    crate::console::MAX_SIZE,
);
const GRAPH_WINDOW: WindowSpec =
    WindowSpec::sized([80.0, 60.0], [720.0, 520.0], [420.0, 280.0], [1400.0, 900.0]).collapsible();
const C_WINDOW: WindowSpec =
    WindowSpec::sized([520.0, 60.0], [560.0, 640.0], [420.0, 280.0], [1200.0, 1000.0])
        .collapsible();
const HEX_WINDOW: WindowSpec =
    WindowSpec::sized([100.0, 80.0], [640.0, 420.0], [360.0, 240.0], [1200.0, 800.0]);
const XREFS_WINDOW: WindowSpec =
    WindowSpec::sized([120.0, 100.0], [520.0, 360.0], [320.0, 220.0], [900.0, 700.0]);
/// Debug context: exception + threads + handles + unloaded modules.
/// Пошире, чем xrefs — таблица handles часто широкая (type_name +
/// object_name); collapsible нет — окно закрывается тем же chip'ом.
const DEBUG_WINDOW: WindowSpec =
    WindowSpec::sized([180.0, 140.0], [720.0, 520.0], [420.0, 300.0], [1200.0, 900.0])
        .collapsible();
/// Импорты / Экспорты: ровно 640 × 700 без ресайза — только свернуть до
/// заголовка или закрыть, так просил владелец.
const CATALOG_SIZE: [f32; 2] = [640.0, 700.0];
const IMPORTS_WINDOW: WindowSpec = WindowSpec::fixed([80.0, 70.0], CATALOG_SIZE).collapsible();
const EXPORTS_WINDOW: WindowSpec = WindowSpec::fixed([100.0, 90.0], CATALOG_SIZE).collapsible();
const TYPES_WINDOW: WindowSpec =
    WindowSpec::sized([90.0, 60.0], [920.0, 520.0], [480.0, 280.0], [1600.0, 1000.0]).collapsible();
const SEARCH_WINDOW: WindowSpec =
    WindowSpec::sized([160.0, 120.0], [760.0, 480.0], [480.0, 300.0], [1400.0, 1000.0]);
const RENAME_WINDOW: WindowSpec = WindowSpec::fixed([320.0, 220.0], [380.0, 112.0]);
/// Карточка «Образ открыт» (`egui-modal`); высота — по фактам образа.
const SAMPLE_OFFER_WIDTH: f32 = 500.0;

/// «Настройки»: при первом открытии — по центру `viewport` (позиция
/// нужна крейту только пока окно не показывали), размер — в пределах
/// `settings::view::{MIN_SIZE, MAX_SIZE}`.
fn settings_window(viewport: egui::Rect) -> WindowSpec {
    let size = settings::view::SIZE;
    let centre = viewport.center();
    WindowSpec::sized(
        [centre.x - size[0] / 2.0, centre.y - size[1] / 2.0],
        size,
        settings::view::MIN_SIZE,
        settings::view::MAX_SIZE,
    )
}

enum Phase {
    Splash,
    Main,
}

/// What the event loop should do after [`App::request_exit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitDecision {
    Immediate,
    PendingConfirmation,
}

/// Ключ списка секций образа: образ, буфер списка (живой `Vec` — свой
/// адрес; новый список, вставленный на место старого, выделен, пока старый
/// жив) и его края.
type SectionsKey = (u64, usize, usize, u64, u64);

fn sections_key(image_id: u64, list: &[crate::sample_probe::SectionInfo]) -> SectionsKey {
    (
        image_id,
        list.as_ptr() as usize,
        list.len(),
        list.first().map_or(0, |s| s.start),
        list.last().map_or(0, |s| s.end),
    )
}

/// RV-H H4 (16): чанк листинга, который воркер не построил.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChunkFailure {
    /// Поколение документа отказа: в новом (имена, комментарии) — сразу.
    pub generation: u64,
    /// Отказов подряд в этом поколении.
    pub attempts: u32,
    /// Раньше этого не просить.
    pub retry_at: Instant,
}

/// Пауза до повтора после `attempts`-го отказа: 1, 2, 4 … 30 с.
pub(crate) fn chunk_retry_after(attempts: u32) -> Duration {
    Duration::from_secs(1u64 << attempts.saturating_sub(1).min(5)).min(Duration::from_secs(30))
}

/// Autoanalyze of one image: the queue of light snapshots, an honest
/// counter for its strip and the tab dot, and its own pause. Jobs sent to
/// the worker and not yet back live in `App::autoanalyze_inflight` — keyed
/// by `(image_id, rva)`, shared by all images under one in-flight cap.
#[derive(Debug, Default)]
struct AutoanalyzeState {
    /// `(addr, rva)` still to send.
    queue: VecDeque<(u64, u64)>,
    /// How many were queued at start and how many came back (snapshot,
    /// failure or superseded) — the fraction on the strip.
    total: usize,
    done: usize,
    /// Пауза: очередь и полоса на месте, новые задания не уходят; уже
    /// отправленные дорабатывают.
    paused: bool,
    /// Задания, вернувшиеся во время паузы: полоса на паузе замирает
    /// (D2-B5), а продолжение досчитывает их в `done` — иначе прогон,
    /// поставленный на паузу с работой в полёте, кончался бы на «N−k / N».
    held: usize,
    /// LOG-1: замер прогона — `None` у пустого прогона и после отчёта.
    run: Option<AaRun>,
    /// Persist the function index into the project when this run drains.
    autosave: bool,
    /// Play [`Cue::AutoanalysisComplete`] when this run drains — once per
    /// run: a later settle of the same image (an interactive snapshot after
    /// the run) must not replay it.
    cue: bool,
}

/// LOG-1: замер прогона автоанализа образа — стена с вычетом пауз, CPU
/// пула, пик памяти; отказы снимков — отдельно от сделанных.
#[derive(Debug)]
struct AaRun {
    meter: vect_perf::PhaseMeter,
    image: String,
    sha: Option<String>,
    failed: usize,
}

/// LOG-1: итог вкладки — открытие, поиск, прогоны автоанализа; пишется,
/// когда вкладку закрывают (или программа выходит), если образ
/// анализировался.
#[derive(Debug)]
struct PerfSession {
    image: String,
    sha: Option<String>,
    started: Instant,
    stats: vect_perf::SessionStats,
    peak: Option<u64>,
}

impl PerfSession {
    fn add_peak(&mut self, peak: Option<u64>) {
        self.peak = self.peak.max(peak);
    }

    fn report(&self, outcome: vect_perf::Outcome) -> Option<vect_perf::PerfReport> {
        let analysed = self.stats.discovery.is_some() || self.stats.autoanalyze_runs > 0;
        analysed.then(|| vect_perf::PerfReport {
            phase: vect_perf::Phase::Session,
            image: self.image.clone(),
            sha: self.sha.clone(),
            outcome,
            wall: self.started.elapsed(),
            cpu: None,
            peak_private: self.peak,
            detail: vect_perf::Detail::Session(self.stats.clone()),
        })
    }
}

/// Detected sample facts shown after open + autoanalyze offer.
#[derive(Debug, Clone)]
struct SampleOffer {
    image_id: u64,
    probe: SampleProbe,
    /// Filled once `Msg::Functions` arrives; None while still discovering.
    function_count: Option<usize>,
}

pub struct App {
    phase: Phase,
    splash_at: Instant,
    entered_main: bool,
    is_maximized: bool,
    nav: NavState,
    settings: Settings,
    settings_open: bool,
    settings_tab: settings::SettingsTab,
    project_open: bool,
    project_modal: ProjectModalState,
    console_open: bool,
    console_state: ConsoleState,
    graph_open: bool,
    hex_open: bool,
    xrefs_open: bool,
    /// Debug-context tool window: exception / threads / handles /
    /// unloaded — только для минидампа (chip неактивен для PE).
    debug_open: bool,
    /// Pseudocode (C) floating tool window.
    c_open: bool,
    imports_open: bool,
    exports_open: bool,
    types_open: bool,
    pub(crate) search_open: bool,
    /// Hold `LoadFunctions` until the open-sample modal is dismissed.
    hold_functions_load: bool,
    /// Kick autoanalyze for these images once their functions finish loading.
    pending_autoanalyze: HashSet<u64>,
    /// Project samples stay locked until the user selects them and dismisses
    /// the open-sample offer (Later or Autoanalyze). Scratch unlocks the same way.
    analysis_unlocked: HashSet<u64>,
    /// Section names from the last successful `SampleProbe` per image.
    sample_sections: HashMap<u64, Vec<crate::sample_probe::SectionInfo>>,
    /// [`vect_image::DumpMeta`] минидампа: exception / threads / handles
    /// / unloaded — приходит одним `Msg::Opened` вслед за открытием.
    /// Для PE — записи нет; `show_debug` смотрит на её наличие.
    dump_meta: HashMap<u64, vect_image::DumpMeta>,
    /// P7.4: отпечаток фактов rdex открытого образа (`vect_db::discovery_facts`,
    /// из `Msg::Opened`) — штамп сохраняемого индекса функций.
    index_facts: HashMap<u64, String>,
    /// RV-D 16: отпечаток файла и seed'ов, снятый воркером до чтения образа
    /// (`Msg::Opened::source`), — штамп сохраняемого индекса функций.
    index_sources: HashMap<u64, vect_project::IndexSource>,
    /// Отпечаток файла образа, чей sha256 сверен с записью проекта
    /// (`Msg::ChecksumVerified::verified`).
    verified_files: HashMap<u64, vect_project::FileMeta>,
    /// Навигатор текущего образа: статусы колонок считаются заново только по
    /// `NavKey` (образ, ширина, версия карты снимков), не на каждый кадр.
    nav_cache: NavCache,
    /// Открытый диалог переименования функции.
    rename: Option<RenameState>,
    /// Непрерывный листинг: документ на образ и чанки, уже запрошенные у
    /// воркера (чтобы не просить дважды). Позиция и курсор — у виджета, в
    /// `ImageTables::listing`.
    pub(crate) docs: HashMap<u64, ListingDoc>,
    pub(crate) doc_requested: HashSet<(u64, u64)>,
    /// RV-H H4: сколько заданий `Job::ListingChunk` ушло воркеру за сессию —
    /// счётчик для замеров и тестов «листинг не перезапрашивает по кругу».
    pub(crate) chunk_jobs: u64,
    /// RV-H H4 (16): чанки, которые воркер не построил, — `(образ, ключ)`.
    /// Прежде отказ снимал отметку «запрошен», и видимый чанк просился
    /// снова на следующем кадре — каждый кадр, пока он на экране (паника
    /// сборки — паника на кадр). Теперь повтор — через нарастающую паузу
    /// (1, 2, 4 … 30 с) или сразу, если что-то изменилось: новое поколение
    /// документа (имена, комментарии), слот открыт заново, явный пересчёт.
    pub(crate) chunk_failures: HashMap<(u64, u64), ChunkFailure>,
    /// Ближайший повтор упавшего видимого чанка — кадр просит перерисовку
    /// к нему (иначе простаивающий UI не повторил бы никогда).
    chunk_retry_wake: Option<Instant>,
    /// RV-H H4 (31): самый дальний конец секций образа для [`Self::va_bits`],
    /// пока разрядность не известна: ключ списка секций
    /// ([`sections_key`]) и конец. `va_bits` зовётся ~12 раз за кадр, а у
    /// дампа секций 10^4–10^5.
    far_section: std::cell::Cell<Option<(SectionsKey, u64)>>,
    #[cfg(test)]
    far_section_scans: std::cell::Cell<u64>,
    /// Перекрёстные ссылки по адресу на образ — ответы воркера на `X` в
    /// листинге, и адреса, по которым ответ ещё в пути.
    pub(crate) xrefs: HashMap<u64, XrefCache>,
    /// RV-H H7: разобранный образ открытого слота вкладки (`Msg::Opened`, тот
    /// же `Arc`, что держит база, — памяти не добавляет): байты hex-панели.
    pub(crate) slot_images: HashMap<u64, Arc<vect_image::Image>>,
    pub(crate) xrefs_requested: HashSet<(u64, u64)>,
    /// Tabs with unsaved function-index / edits.
    dirty_tabs: HashSet<u64>,
    /// Local filter for the Functions virtual table (name or RVA).
    function_filter: String,
    /// Состояние таблиц и листинга образа — Сегменты, Функции, Импорты (со
    /// свёрнутыми DLL), Экспорты, Типы (с выбранным типом), виджет
    /// листинга: сортировка, прокрутка, выделение, курсор. Вкладки его не
    /// делят; закрытие вкладки его отпускает.
    pub(crate) tables: HashMap<u64, ImageTables>,
    import_filter: String,
    export_filter: String,
    type_filter: String,
    /// STR-UI: счёт ссылок на строки, уже запрошенный у пула, —
    /// `(образ, версия функций)`. Ответ без счёта (discovery, паника) метку
    /// не снимает: та же версия не запрашивается по кругу.
    string_xrefs_requested: HashSet<(u64, u64)>,
    /// Last checksum mismatch warning (shown until next successful activate).
    checksum_warning: Option<String>,
    /// Live-watcher `.vectre`: `Some`, пока открыт проект. Другой процесс
    /// (MCP-tool) переписал файл — debounced-callback шлёт
    /// `Job::ReloadProjectOverlay` без ожидания `Ctrl+R`. На закрытии /
    /// смене проекта `None` — dropping разрывает notify-подписку и
    /// debounce-поток завершается через `raw_rx.recv() == Disconnected`.
    /// `Option<Result<...>>`, чтобы отказ `notify::start` (WSL без
    /// inotify, права fs) не мешал ручному Ctrl+R.
    project_watcher: Option<crate::watcher::ProjectWatcher>,
    /// After Accept opens another project, activate this sample id once.
    pending_hub_sample: Option<u64>,
    sample_offer: Option<SampleOffer>,
    /// Автоанализ на образ: несколько образцов анализируются одновременно,
    /// каждый со своей очередью, счётчиком и паузой.
    autoanalyze: HashMap<u64, AutoanalyzeState>,
    /// Задания автоанализа, отправленные воркеру и ещё не вернувшиеся
    /// (Snapshot / Failed / Superseded), по всем образам. Полоса образа
    /// гаснет, когда пусты и его очередь, и его часть этого множества — не
    /// на первом же ответе после последней отправки.
    autoanalyze_inflight: HashSet<(u64, u64)>,
    /// LOG-1: итог вкладки на образ (с первого `LoadFunctions`).
    perf_sessions: HashMap<u64, PerfSession>,
    /// D2-B3 (аудит 2026-09-23): счётчик открытия образа на `image_id`.
    /// Бампается на каждом `Msg::Opened`. `image_id` = SHA-256 файла,
    /// close+reopen того же файла даёт **тот же** id, но light-снимки
    /// первой сессии всё ещё в полёте — они возвращались с валидным
    /// `image_id` и бампили `done` чужого прогона автоанализа.
    /// Теперь `Job::Snapshot` несёт `open_gen`, а App отбрасывает
    /// ответы с `open_gen != current`.
    image_open_gen: HashMap<u64, u64>,
    /// UI-V-1 (аудит 2026-09-23): эпоха вкладки образа — уникальна за
    /// сессию, выдаётся при первом задании вкладки и забывается вместе с
    /// ней ([`Self::forget_image`]). Каждое задание образа уходит воркеру
    /// со своей эпохой, каждый ответ возвращается с ней; ответ чужой эпохи
    /// (закрытая вкладка, образ 1 прошлого проекта при образе 1 нового)
    /// отбрасывается в [`Self::poll_worker`] — id образов проекта малы и у
    /// разных проектов совпадают, одного id для «чей ответ» мало.
    image_epoch: HashMap<u64, u64>,
    next_epoch: u64,
    /// UI-C-12: образы, чьи seed'ы «Make function here» не прочитались —
    /// их индекс функций посчитан без seed'ов и в проект не сохраняется.
    index_incomplete: HashSet<u64>,
    /// UI-C-10: «Сохранить» ждёт ответа писателя — тост успеха только по
    /// `Ok`, не в момент нажатия.
    save_now_pending: HashSet<u64>,
    /// UI-C-16: образ, выбранный в хабе, пока список образов проекта ещё
    /// читается писателем — открыть, когда он придёт.
    pending_open_sample: Option<u64>,
    /// UI-C-9: правки пользователя, отправленные писателю и ещё не
    /// подтверждённые (`Msg::Renamed` / `Msg::CommentSet`). Reload
    /// проекта, прочитанный до их записи, накладывается под них — иначе
    /// свежая правка мигала бы старым значением до следующего reload.
    ///
    /// RV-H H3 (20): стражи живут, пока жив проект, — закрытие вкладки их
    /// не снимает (иначе reload, прочитанный до записи, стирал имя
    /// закрытой вкладки: overlay образа проекта переживает вкладку). Ответ
    /// писателя снимает ровно свою правку — по номеру ([`Unacked::ticket`]),
    /// а смена проекта — все.
    pub(crate) unacked_renames: Vec<Unacked>,
    pub(crate) unacked_comments: Vec<Unacked>,
    /// MG-1: seed'ы «Сделать функцией» образов проекта (`image_id` → ключи
    /// `VA − база`), как их знает App: с диска при открытии и reload,
    /// плюс свои правки. Всё множество образа уходит живому слоту
    /// (`Job::ApplySeeds`); reload сравнивается с ним. Живёт, пока жив
    /// проект, как стражи `unacked_*`.
    pub(crate) project_seeds: BTreeMap<u64, BTreeSet<u64>>,
    /// MG-1: seed'ы «Сделать функцией», отправленные писателю и ещё не
    /// подтверждённые: reload, прочитанный до их записи, не снимает их с
    /// живого слота. MG-4: по номеру правки, как `unacked_renames`.
    pub(crate) unacked_seeds: Vec<UnackedSeed>,
    /// MG-1: номер множества seed'ов для `Job::ApplySeeds::rev` (растёт).
    seed_rev: u64,
    /// Номер следующей правки, уходящей писателю (растёт всю сессию).
    next_ticket: u64,
    /// Ctrl+R / кнопка: тост «перечитано» и без изменений.
    manual_reload: bool,
    /// UI-C-17: настройки изменены и ещё не записаны.
    settings_dirty_at: Option<Instant>,
    /// Кэш VA → имя функции на образ, разделяемый через `Arc` со всеми
    /// заданиями воркера (`Job::Snapshot::names`, `Job::Xrefs::names`,
    /// `Job::ListingChunk::names`). Автоанализ 28k-функционального
    /// образа рассылал бы 28k × 28k = 800M String-клонов через MPSC,
    /// если карта клонировалась бы полностью (F1 аудита autoanalyze).
    /// Ключ — версия имён образа (`ViewState::names_version`, RV-H H3):
    /// карта пересобирается ([`Self::names_arc`]), когда версия сменилась,
    /// а не по списку событий, который каждый раз надо было помнить
    /// (раньше «Make function» и reload его забывали).
    names_arc_cache: HashMap<u64, (u64, Arc<BTreeMap<u64, String>>)>,
    /// Окно поиска: поля, флаги и поиски образов ([`crate::search_window`]).
    search_state: crate::search_window::SearchState,
    /// Global activity — project open, sample probe — not tied to a tab.
    analysis: AnalysisState,
    /// Activity per image: functions discovery, autoanalyze, search. The
    /// strip shows the current tab's; a busy background tab shows a dot.
    image_analysis: HashMap<u64, AnalysisState>,
    confirm: ConfirmState,
    /// Set for one frame when exit-confirm is accepted; [`Self::ui`]
    /// turns it into [`ChromeAction::ConfirmedExit`].
    exit_confirmed: bool,
    pub(crate) view: ViewState,
    pub(crate) worker: Worker,
    tiles: Tree<Pane>,
    persisted_tiles: Tree<Pane>,
    tiles_dirty_at: Option<Instant>,
    /// Bumped on each interactive Snapshot request; stale Msg dropped.
    snapshot_gen: u64,
    error: Option<String>,
    toasts: ToastState,
    /// Звуковые сигналы; устройство открывается при первом из них.
    sound: Sound,
    /// Фон-канвас пака Night Rider (тайлинговый hex `#3A4E68`): загружается
    /// один раз в первом кадре из [`egui_theme_night_rider::PACK`] и рисуется
    /// в фоне окна каждый кадр. `None` — ещё не пробовали загрузить (первый
    /// кадр ещё не пришёл), `Some(Err)` — ошибка декодирования (в бинарнике
    /// он всегда валиден, поэтому реально попадает только `Some(Ok)`).
    canvas: Option<Result<egui_theme_kit::Canvas, String>>,
    /// Полоса вкладок образцов на `egui_tabs::TabControl` (A13). Sync с
    /// `view.images` — каждый кадр (`image_tabs`); события (`Activate`,
    /// `CloseRequested`, `Reordered`) — обратно в App.
    sample_tabs: crate::sample_tabs::SampleTabs,
    /// MG-3: GUI-хост MCP — жизненный цикл, вкладки агента, контекст,
    /// команды (`app_agent.rs`).
    pub(crate) agent: agent::AgentSide,
    /// Писать ли настройки в `VectRE.app` рядом с exe. `false` — App без
    /// окна для тестов (`App::headless`): тест не трогает файл программы.
    persist_settings: bool,
}

fn format_bytes(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} MiB ({n})", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KiB ({n})", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let n = s.chars().count();
    if n <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(1) / 2;
    let left: String = s.chars().take(keep).collect();
    let right: String = s.chars().skip(n - keep).collect();
    format!("{left}…{right}")
}

fn sample_offer_row(ui: &mut Ui, label: &str, value: &str) {
    ui.label(RichText::new(label).size(11.5).color(muted()));
    ui.add(egui::Label::new(RichText::new(value).size(11.5).color(ink())).wrap().selectable(true));
    ui.end_row();
}

impl App {
    pub fn new(wake: impl Fn() + Send + 'static) -> Self {
        Self::with_settings(settings::store::load_or_init(), true, wake)
    }

    /// App без окна (тесты, фича `test-harness`): настройки — данные, не
    /// `VectRE.app` рядом с exe, и на диск не пишутся.
    #[cfg(any(test, feature = "test-harness"))]
    pub(crate) fn headless(settings: Settings, wake: impl Fn() + Send + 'static) -> Self {
        Self::with_settings(settings, false, wake)
    }

    fn with_settings(
        settings: Settings,
        persist_settings: bool,
        wake: impl Fn() + Send + 'static,
    ) -> Self {
        // Будильник UI делят пул и GUI-хост MCP: `wake` не обязан быть
        // `Sync` (прокси winit) — под замком.
        let wake = std::sync::Mutex::new(wake);
        let wake: crate::mcp_host::Waker = Arc::new(move || {
            if let Ok(w) = wake.lock() {
                w();
            }
        });
        let tiles = tiles::load(&settings.tiles.layout);
        Self {
            phase: Phase::Splash,
            splash_at: Instant::now(),
            entered_main: false,
            is_maximized: false,
            nav: NavState::default(),
            settings,
            settings_open: false,
            settings_tab: settings::SettingsTab::Program,
            project_open: false,
            project_modal: ProjectModalState::for_app(),
            console_open: false,
            console_state: ConsoleState::default(),
            graph_open: false,
            hex_open: false,
            xrefs_open: false,
            debug_open: false,
            c_open: false,
            imports_open: false,
            exports_open: false,
            types_open: false,
            search_open: false,
            hold_functions_load: false,
            pending_autoanalyze: HashSet::new(),
            analysis_unlocked: HashSet::new(),
            sample_sections: HashMap::new(),
            dump_meta: HashMap::new(),
            index_facts: HashMap::new(),
            index_sources: HashMap::new(),
            verified_files: HashMap::new(),
            nav_cache: NavCache::default(),
            rename: None,
            docs: HashMap::new(),
            doc_requested: HashSet::new(),
            chunk_jobs: 0,
            chunk_failures: HashMap::new(),
            chunk_retry_wake: None,
            far_section: std::cell::Cell::new(None),
            #[cfg(test)]
            far_section_scans: std::cell::Cell::new(0),
            xrefs: HashMap::new(),
            slot_images: HashMap::new(),
            xrefs_requested: HashSet::new(),
            dirty_tabs: HashSet::new(),
            function_filter: String::new(),
            tables: HashMap::new(),
            import_filter: String::new(),
            export_filter: String::new(),
            type_filter: String::new(),
            string_xrefs_requested: HashSet::new(),
            checksum_warning: None,
            project_watcher: None,
            pending_hub_sample: None,
            sample_offer: None,
            autoanalyze: HashMap::new(),
            autoanalyze_inflight: HashSet::new(),
            perf_sessions: HashMap::new(),
            image_open_gen: HashMap::new(),
            image_epoch: HashMap::new(),
            next_epoch: 0,
            index_incomplete: HashSet::new(),
            save_now_pending: HashSet::new(),
            pending_open_sample: None,
            unacked_renames: Vec::new(),
            unacked_comments: Vec::new(),
            project_seeds: BTreeMap::new(),
            unacked_seeds: Vec::new(),
            seed_rev: 0,
            next_ticket: 0,
            manual_reload: false,
            settings_dirty_at: None,
            names_arc_cache: HashMap::new(),
            search_state: crate::search_window::SearchState::default(),
            analysis: AnalysisState::default(),
            image_analysis: HashMap::new(),
            confirm: ConfirmState::default(),
            exit_confirmed: false,
            view: ViewState::new(),
            worker: Worker::spawn({
                let wake = Arc::clone(&wake);
                move || wake()
            }),
            persisted_tiles: tiles.clone(),
            tiles,
            tiles_dirty_at: None,
            snapshot_gen: 0,
            error: None,
            toasts: ToastState::default(),
            sound: Sound::new(),
            // Загрузим в первом же кадре — здесь нет `Context`.
            canvas: None,
            sample_tabs: {
                let mut tabs = crate::sample_tabs::SampleTabs::default();
                tabs.set_theme(crate::theme::tab_theme());
                tabs
            },
            agent: agent::AgentSide::new(wake),
            persist_settings,
        }
    }

    /// Только `send(Job)`: `Project::open` / magic — на рабочем потоке.
    pub fn queue_open(&mut self, path: PathBuf) {
        self.worker.send(Job::Open { path });
    }

    /// Аргументы старта и пути второго запуска (MG-7): каждый — как
    /// «Файл → Открыть» ([`App::queue_open`]): те же пробы, отказы и тосты.
    pub(crate) fn open_paths(&mut self, paths: Vec<PathBuf>) {
        for path in paths {
            self.queue_open(path);
        }
    }

    pub fn queue_add_image(&mut self, project: PathBuf, path: PathBuf) {
        self.worker.send(Job::AddImage { project, path });
    }

    pub fn wants_animation(&self) -> bool {
        matches!(self.phase, Phase::Splash)
            || self.analysis.is_busy()
            || self.image_analysis.values().any(AnalysisState::is_busy)
    }

    pub fn take_entered_main(&mut self) -> bool {
        std::mem::take(&mut self.entered_main)
    }

    /// Тесты: сплэш уже отстоял `SPLASH_HOLD` — следующий кадр входит в
    /// главный экран без ожидания реального времени.
    #[cfg(test)]
    pub(crate) fn end_splash_hold(&mut self) {
        self.splash_at = Instant::now().checked_sub(SPLASH_HOLD).unwrap_or(self.splash_at);
    }

    pub fn set_is_maximized(&mut self, v: bool) {
        self.is_maximized = v;
    }

    /// CloseRequested (taskbar, Alt+F4, titlebar ✕ via `WM_CLOSE`). Splash
    /// exits immediately; main opens the confirm dialog.
    pub(crate) fn request_exit(&mut self) -> ExitDecision {
        match self.phase {
            Phase::Splash => ExitDecision::Immediate,
            Phase::Main => {
                self.confirm.open(ConfirmKind::ExitApp);
                ExitDecision::PendingConfirmation
            }
        }
    }

    fn take_confirmed_exit(&mut self) -> bool {
        std::mem::take(&mut self.exit_confirmed)
    }

    /// Current UI language. Looked up every frame so Settings can switch
    /// chrome without a restart.
    #[must_use]
    pub(crate) fn locale(&self) -> Locale {
        self.settings.application.language
    }

    /// UI-C-23: забрать закрытые файловые диалоги App.
    fn poll_dialogs(&mut self) {
        if let Some(Some(path)) = crate::dialogs::take_one(DLG_OPEN) {
            self.queue_open(path);
        }
    }

    /// UI-C-6: логика кадра без отрисовки — окно свёрнуто или закрыто
    /// другими: ответы воркера разбираются, автоанализ подаёт задания.
    pub(crate) fn tick_background(&mut self) {
        self.poll_worker();
        self.agent_tick();
        self.request_missing();
        self.console_state
            .autosave_tick(self.settings.application.autosave_logs, Some(&self.agent.journal));
    }

    /// One egui frame on the root `Ui`. Returns any chrome action the
    /// titlebar/resize layer raised this frame.
    #[must_use]
    pub fn ui(&mut self, ui: &mut Ui) -> Option<ChromeAction> {
        {
            let _prof = prof_core::profile_scope!("app::poll_worker", category = "ui");
            self.poll_worker();
        }
        // MG-3: команды и контекст GUI-хоста MCP — сразу после ответов пула
        // (слот, открытый этим кадром, уже виден агенту).
        self.agent_tick();
        // LOG-1: строка отчёта о времени — на языке интерфейса.
        crate::perf_log::set_locale(self.locale());
        self.console_state
            .autosave_tick(self.settings.application.autosave_logs, Some(&self.agent.journal));
        self.poll_dialogs();
        self.flush_settings(false);
        if self.settings_dirty_at.is_some() {
            ui.ctx().request_repaint_after(SETTINGS_SAVE_DEBOUNCE);
        }
        {
            let _prof = prof_core::profile_scope!("app::request_missing", category = "ui");
            self.request_missing();
        }
        self.paint_backdrop(ui);
        let action = match self.phase {
            Phase::Splash => {
                self.splash(ui);
                None
            }
            Phase::Main => self.main(ui),
        };
        // MG-4 (спек MG §6.3): правки пользователя этого кадра (имя,
        // комментарий, «Сделать функцией») — агенту сразу, а не со следующим
        // кадром, которого у неподвижного окна может долго не быть.
        self.publish_agent_frame();
        action
    }

    /// Тайлинговый фон-канвас пака под всем окном. Загружается лениво в
    /// первом кадре из [`egui_theme_kit::default_pack`] (в реестре у нас
    /// один пак — Night Rider) и рисуется поверх wgpu-clear в собственном
    /// фоновом слое. Панели c прозрачным Frame показывают его; панели c
    /// сплошным `ground()` — закрывают: там канвас не нужен (карточка).
    fn paint_backdrop(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx();
        if self.canvas.is_none() {
            self.canvas = egui_theme_kit::Canvas::from_pack(ctx, egui_theme_kit::default_pack());
            match &self.canvas {
                Some(Ok(c)) => tracing::info!("canvas loaded, size {:?}", c.size()),
                Some(Err(e)) => tracing::warn!("canvas load failed: {e}"),
                None => tracing::warn!("pack has no canvas_png"),
            }
        }
        let Some(Ok(canvas)) = &self.canvas else {
            return;
        };
        // Рисуем в painter корневого Ui: он попадает в основной frame-list
        // раньше, чем панели вызывают свой show. Панели с прозрачным Frame
        // (`Frame::NONE`) не рисуют фон и оставляют канвас видимым; панели
        // с `ground()` заливкой закрывают его.
        canvas.paint(ui.painter(), ui.max_rect());
    }

    fn splash(&mut self, ui: &mut Ui) {
        Frame::new().fill(ground()).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(120.0);
                let loc = self.locale();
                ui.label(RichText::new("VectRE").size(28.0).color(ink()));
                ui.label(RichText::new(loc.t(Key::SplashTagline)).size(11.0).color(muted()));
                ui.add_space(16.0);
                let status = if self.view.images().is_empty() {
                    loc.t(Key::SplashIdle)
                } else {
                    loc.t(Key::SplashLoading)
                };
                ui.label(RichText::new(status).color(hero_crest()));
            });
        });
        if self.splash_at.elapsed() >= SPLASH_HOLD {
            self.phase = Phase::Main;
            self.entered_main = true;
        }
    }

    fn main(&mut self, ui: &mut Ui) -> Option<ChromeAction> {
        // Capture the full window rect before any panel shrinks it, so
        // edge-resize hit zones span the whole window. A border-drag
        // takes priority over a titlebar action.
        let tokens = &vect_theme::NXT_DARK;
        self.consume_file_drops(ui);
        let window_rect = ui.max_rect();
        let resize = chrome::show_resize(ui, window_rect, self.is_maximized);
        let action = chrome::show_titlebar(ui, tokens, self.is_maximized);

        // Bottom bar before the left rail, otherwise the rail eats the
        // strip the status bar owns (same order as E-NxT MainShell).
        let status_line = self.status_line();
        let locale = self.locale();
        // MG-6: точка «MCP» — пока GUI-хост слушает; число — вызовов за 60 с.
        let mcp = matches!(self.agent.status(), HostStatus::Running { .. })
            .then(|| self.agent.journal.last_minute());
        let mut open_mcp = false;
        StatusBar {
            version: status_bar::crate_version(),
            status_text: (!status_line.is_empty()).then_some(status_line.as_str()),
            console_open: &mut self.console_open,
            mcp,
            open_mcp: &mut open_mcp,
            locale,
        }
        .show(ui, tokens);
        if open_mcp {
            self.console_open = true;
            self.console_state.mcp_channel = true;
        }

        let vis = self.settings.application.nav_visibility;
        let toggle_visible = crate::nav::apply_visibility_mode(&mut self.nav, vis, ui);
        if let Some(action) = crate::nav::show(ui, tokens, &mut self.nav, toggle_visible, locale) {
            match action {
                NavAction::Section(NavItem::Settings) => {
                    self.settings_open = !self.settings_open;
                }
                NavAction::Section(NavItem::Project) => {
                    self.project_open = !self.project_open;
                }
                NavAction::Section(item) => {
                    self.nav.selected = item;
                }
            }
        }

        {
            let _prof = prof_core::profile_scope!("app::section", category = "ui");
            match self.nav.selected {
                NavItem::Workspace => self.analysis_shell(ui),
                item => self.nav_placeholder(ui, item),
            }
        }
        let tool_windows = prof_core::profile_scope!("app::tool_windows", category = "ui");
        self.show_settings(ui, tokens);
        self.show_project(ui, tokens);
        self.show_console(ui, tokens);
        self.consume_tool_hotkeys(ui);
        self.show_graph(ui, tokens);
        self.show_c(ui, tokens);
        self.show_hex(ui, tokens);
        self.show_xrefs(ui, tokens);
        self.show_debug(ui, tokens);
        self.show_imports(ui, tokens);
        self.show_exports(ui, tokens);
        self.show_types(ui, tokens);
        self.show_strings(ui);
        self.show_search(ui, tokens);
        self.show_sample_offer(ui, tokens);
        self.show_rename(ui);
        drop(tool_windows);
        {
            let ctx = ui.ctx().clone();
            self.toasts.show(&ctx, tokens);
            if let Some((kind, choice)) = confirm::show(&ctx, &mut self.confirm, locale) {
                match (kind, choice) {
                    (ConfirmKind::ExitApp, ConfirmChoice::Confirm) => {
                        self.exit_confirmed = true;
                    }
                    (ConfirmKind::CloseTab { image_id }, ConfirmChoice::Confirm)
                    | (ConfirmKind::CloseTabDirty { image_id }, ConfirmChoice::Discard) => {
                        self.close_sample_tab(image_id);
                    }
                    (ConfirmKind::CloseTabDirty { image_id }, ConfirmChoice::Confirm) => {
                        // Запись уходит писателю до закрытия; её ошибка
                        // придёт тостом и после закрытия вкладки.
                        let _ = self.persist_function_index(image_id);
                        self.close_sample_tab(image_id);
                    }
                    (ConfirmKind::PauseAutoanalyze { image_id }, ConfirmChoice::Confirm) => {
                        self.confirm_pause(image_id);
                    }
                    _ => {}
                }
            }
        }
        if self.take_confirmed_exit() {
            self.save_settings();
            self.flush_settings(true);
            return Some(ChromeAction::ConfirmedExit);
        }
        resize.map(ChromeAction::BeginResize).or(action)
    }

    /// «Настройки» — инструментальное окно (`egui-window`), не модалка:
    /// шестерёнка в заголовке, крестик, ресайз; при первом открытии — по
    /// центру, дальше окно помнит, где его оставили.
    fn show_settings(&mut self, ui: &mut Ui, tokens: &vect_theme::Tokens) {
        if !self.settings_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let title = self.locale().t(Key::SettingsTitle);
        let spec = settings_window(ctx.viewport_rect());
        let mut changed = false;
        let mut mcp = settings::view::McpPanel {
            status: self.agent.status(),
            show_token: self.agent.show_token,
            restart: false,
        };
        tool_window("vect_settings_window_v1", title, ICON_SETTINGS, &mut self.settings_open, spec)
            .show(&ctx, |ui| {
                changed = settings::view::show(
                    ui,
                    tokens,
                    &mut self.settings,
                    &mut self.settings_tab,
                    &mut mcp,
                );
            });
        self.agent.show_token = mcp.show_token;
        if mcp.restart {
            self.agent.request_restart();
        }
        if changed {
            self.save_settings();
        }
    }

    /// «Проект» — `egui_modal::Modal` с хабом [`project_hub`]: Отмена /
    /// Принять в футере крейта, Esc и крестик в заголовке — Отмена (с
    /// подтверждением, если есть отложенные правки), Enter — Принять; клик
    /// по подложке хаб не закрывает. Пока план исполняется, карточка
    /// «занята» (крейт гасит кнопки, крестик, Esc и Enter).
    ///
    /// UIFIX-1, что именно отменяет Отмена / крестик / Esc: план хаба
    /// ([`project_hub::ProjectModalState::pending`]) — всё, что ещё не
    /// исполнено (создание, переименование, удаление проектов, добавление,
    /// перенос, удаление семплов): он забывается, файлы не трогаются.
    /// Не отменяется то, что хаб делает сразу и что откатывать нечем:
    /// «Закрыть проект рабочей области» (файлы не меняются), проект,
    /// добавленный в список через «Открыть…» (только список недавних),
    /// хэши свободных семплов, которые прочитала проба, и шаги уже
    /// принятого плана — их записал писатель `.vectre`, крестик во время
    /// исполнения выключен, а после ошибки хаб открыт с её текстом.
    ///
    /// Открыт ли хаб, решает `project_open`, а не флаг модалки: «Принять»
    /// с планом не закрывает карточку до конца исполнения, «Отмена» с
    /// планом — до подтверждения.
    fn show_project(&mut self, ui: &mut Ui, tokens: &vect_theme::Tokens) {
        if !self.project_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let mut open = true;
        let mut req = HubRequest::None;
        // Enter, пока курсор в поле (фильтр, имя проекта), принадлежит
        // полю, а не «Принять»: та — только кликом.
        let typing = ctx.egui_wants_keyboard_input();
        let busy = self.project_modal.is_busy();
        let pending = self.project_modal.pending();
        let mut accepted = false;
        let out = Modal::new("vect_project_hub_v1")
            .theme(crate::theme::modal_theme())
            .title(locale.t(Key::ProjectTitle))
            .width(project_hub::WIDTH)
            .max_width(project_hub::WIDTH)
            .close_on_backdrop(false)
            .close_button(true)
            .busy(busy)
            .open(&mut open)
            .show(&ctx, |ui, m| {
                let env = HubEnv {
                    settings: &self.settings,
                    view: &self.view,
                    unlocked: &self.analysis_unlocked,
                };
                req = project_hub::show(ui, tokens, locale, &env, &mut self.project_modal);
                m.footer(
                    ui,
                    |ui, s| {
                        let _ =
                            s.button(ui, locale.t(Key::HubCancel), ButtonKind::Default).cancel();
                    },
                    |ui, s| {
                        let label = if pending == 0 {
                            locale.t(Key::HubAccept).to_owned()
                        } else {
                            locale.t(Key::HubAcceptN).replace("{n}", &pending.to_string())
                        };
                        let accept = s.button(ui, label, ButtonKind::Primary);
                        if typing {
                            accepted = accept.plain().clicked();
                        } else {
                            let _ = accept.primary();
                        }
                    },
                );
            });
        // UI-X-1: списки образов, которых хаб ещё не знает, читает писатель
        // проекта — не UI-поток на каждом кадре.
        for project in self.project_modal.take_peek_wanted() {
            self.send_job(Job::PeekProjectImages { project });
        }
        if out.clicked_primary || accepted {
            req = HubRequest::Accept(self.project_modal.focus());
        } else if !open && !busy && self.project_modal.request_cancel() {
            self.close_hub();
            return;
        }
        match req {
            HubRequest::None => {}
            HubRequest::Accept(focus) => self.hub_accept(focus),
            HubRequest::RememberProject(path) => {
                self.settings.remember_project(&path);
                self.save_settings();
            }
            HubRequest::CloseWorkspaceProject => self.close_workspace_project(),
        }
        if let Some(outcome) = project_hub::show_confirm(&ctx, &mut self.project_modal, locale) {
            match outcome {
                ConfirmOutcome::Apply(focus) => self.hub_start(focus),
                ConfirmOutcome::Discard => self.close_hub(),
            }
        }
        self.drive_hub();
    }

    fn close_hub(&mut self) {
        self.project_open = false;
        self.project_modal.on_closed();
    }

    /// Закрыть проект рабочей области (файлы не меняются).
    fn close_workspace_project(&mut self) {
        self.forget_project_state();
        self.view.close_project();
        self.project_watcher = None;
        self.invalidate_search();
    }

    /// «Принять»: разрушительный план — сначала подтверждение.
    fn hub_accept(&mut self, focus: Option<project_hub::Focus>) {
        if self.project_modal.is_busy() {
            return;
        }
        let current = self.view.project_path().map(Path::to_path_buf);
        if let Some(focus) = self.project_modal.request_accept(current.as_deref(), focus) {
            self.hub_start(focus);
        }
    }

    /// Исполнить план; пустой — сразу открыть выбранное и закрыть хаб.
    fn hub_start(&mut self, focus: Option<project_hub::Focus>) {
        let current = self.view.project_path().map(Path::to_path_buf);
        if !self.project_modal.start(current.as_deref(), focus.clone()) {
            self.close_hub();
            self.open_hub_focus(focus);
        }
    }

    /// Шаги плана хаба: по одному действию писателю `.vectre`, каждое со
    /// своей меткой; ответ с этой меткой разбирает [`Self::on_hub_reply`].
    fn drive_hub(&mut self) {
        loop {
            match self.project_modal.exec_next() {
                None | Some(ExecNext::Wait) => return,
                Some(ExecNext::Effects(effects)) => self.apply_hub_effects(effects),
                Some(ExecNext::Send { tag, action }) => {
                    self.send_hub_action(tag, action);
                    return;
                }
                Some(ExecNext::Done { focus, errors }) => {
                    self.invalidate_search();
                    // С ошибками хаб остаётся открытым: они в его строке
                    // состояния, дерево перечитано с диска.
                    if errors.is_empty() {
                        self.close_hub();
                        self.open_hub_focus(focus);
                    }
                    return;
                }
            }
        }
    }

    /// Действие шага — писателю с меткой шага вместо эпохи вкладки:
    /// писатель вернёт её с ответом (см. `project_hub::exec`).
    fn send_hub_action(&mut self, tag: u64, action: project_hub::Action) {
        let job = match action {
            project_hub::Action::File(op) => {
                if let ProjectFileOp::Delete { path, .. } = &op
                    && self.view.project_path().is_some_and(|c| project_hub::same_path(c, path))
                {
                    // Файл уходит — сохранять индекс некуда; образы проекта
                    // забываются до удаления, чтобы писатель его не держал.
                    self.dirty_tabs.clear();
                    self.close_workspace_project();
                }
                Job::ProjectFile { op }
            }
            project_hub::Action::Add { project, path } => Job::AddImage { project, path },
            project_hub::Action::Remove { project, image_id } => {
                Job::RemoveImage { project, image_id }
            }
            project_hub::Action::Move { from, image_id, to } => {
                Job::MoveImage { from, image_id, to }
            }
        };
        self.worker.send_tagged(tag, job);
    }

    /// Ответ воркера с его меткой: метка шага хаба — [`Self::on_hub_reply`],
    /// остальное — обычный разбор.
    fn handle_tagged(&mut self, epoch: u64, msg: Msg) {
        if project_hub::is_hub_tag(epoch) {
            self.on_hub_reply(epoch, msg);
        } else if agent::is_agent_tag(epoch) {
            self.on_agent_reply(epoch, msg);
        } else {
            self.handle_msg(msg);
        }
    }

    /// Итог задания шага хаба — по метке, без догадок: успех / ошибка
    /// именно этого шага. Ошибка — в строку состояния хаба, не тостом.
    fn on_hub_reply(&mut self, tag: u64, msg: Msg) {
        let outcome: Result<(), &str> = match &msg {
            Msg::ProjectFileDone { result, .. } => {
                result.as_ref().map(|_| ()).map_err(String::as_str)
            }
            Msg::AddedImage { .. } | Msg::RemovedImage { .. } | Msg::MovedImage { .. } => Ok(()),
            Msg::OpenFailed { err } => Err(err.as_str()),
            // Ход задания (Progress), тост паники — как у любого задания.
            _ => {
                self.handle_msg(msg);
                return;
            }
        };
        let claim = self.project_modal.exec_reply(tag, outcome);
        match msg {
            Msg::ProjectFileDone { op, result, released } => {
                if result.is_ok() {
                    self.on_project_file_done(op, result, released);
                }
            }
            Msg::AddedImage { .. } | Msg::OpenFailed { .. } => {
                self.analysis.finish();
                self.project_modal.forget_peeks();
            }
            Msg::MovedImage { from, image_id, .. } => {
                self.analysis.finish();
                self.after_move(&from, image_id);
            }
            Msg::RemovedImage { image_id } => {
                self.analysis.finish();
                // Id образа — нумерация *его* проекта: вкладку закрываем,
                // только если это проект рабочей области.
                let here = claim.as_ref().is_some_and(|c| match &c.action {
                    project_hub::Action::Remove { project, .. } => self
                        .view
                        .project_path()
                        .is_some_and(|cur| project_hub::same_path(cur, project)),
                    _ => false,
                });
                if here {
                    self.drop_removed_image(image_id);
                } else {
                    self.project_modal.forget_peeks();
                }
            }
            _ => {}
        }
        match claim {
            Some(claim) => self.apply_hub_effects(claim.effects),
            None => tracing::debug!(tag, "stale hub step reply ignored"),
        }
    }

    /// Образ `image_id` ушёл из проекта `from` в другой (RV-D 14): вкладку
    /// закрываем, только если `from` — проект рабочей области (id — его
    /// нумерация); просмотры хаба устарели в любом случае.
    fn after_move(&mut self, from: &Path, image_id: u64) {
        if self.view.project_path().is_some_and(|cur| project_hub::same_path(cur, from)) {
            self.drop_removed_image(image_id);
        }
        self.project_modal.forget_peeks();
    }

    fn apply_hub_effects(&mut self, effects: Vec<project_hub::Effect>) {
        for effect in self.project_modal.apply_effects(effects) {
            match effect {
                project_hub::Effect::RememberRecent(path) => self.settings.remember_project(&path),
                project_hub::Effect::ForgetRecent(path) => self
                    .settings
                    .application
                    .recent_projects
                    .retain(|p| !project_hub::same_path(Path::new(p), &path)),
                project_hub::Effect::FreeAdd(_) | project_hub::Effect::FreeRemove(_) => {}
            }
            self.save_settings();
        }
    }

    /// Открыть выбранное в хабе после «Принять».
    fn open_hub_focus(&mut self, focus: Option<project_hub::Focus>) {
        let Some(focus) = focus else {
            return;
        };
        let current = self.view.project_path().map(Path::to_path_buf);
        let is_current =
            |p: &Path| current.as_deref().is_some_and(|c| project_hub::same_path(c, p));
        match focus {
            project_hub::Focus::Project(path) => {
                if !is_current(&path) {
                    self.nav.selected = NavItem::Workspace;
                    self.queue_open(path);
                }
            }
            project_hub::Focus::Sample { project, image_id } => {
                self.nav.selected = NavItem::Workspace;
                if is_current(&project) {
                    self.open_project_sample(image_id);
                } else {
                    self.pending_hub_sample = Some(image_id);
                    self.queue_open(project);
                }
            }
            project_hub::Focus::Free(path) => {
                self.nav.selected = NavItem::Workspace;
                self.queue_open(path);
            }
        }
    }

    /// UI-V-1 / UI-X-2: образ ушёл из проекта рабочей области — вкладка,
    /// все кэши и проектные аннотации (overlay, комментарии) вместе с ним.
    fn drop_removed_image(&mut self, image_id: u64) {
        self.view.remove_image_tab(image_id);
        self.view.drop_image_annotations(image_id);
        self.forget_image(image_id);
        self.project_modal.forget_peeks();
        self.invalidate_search();
    }

    /// Итог файловой операции над `.vectre` (создание, переименование,
    /// удаление) — выполнена писателем проекта, не UI-потоком.
    fn on_project_file_done(
        &mut self,
        op: ProjectFileOp,
        result: Result<(), String>,
        released: Vec<ImageTab>,
    ) {
        if let Err(err) = result {
            self.toasts.push_error(err);
            return;
        }
        match op {
            ProjectFileOp::Create(path) => {
                self.settings.remember_project(&path);
                self.project_modal.forget_peeks();
                self.save_settings();
            }
            ProjectFileOp::Rename { from, to } => {
                self.settings
                    .application
                    .recent_projects
                    .retain(|p| !project_hub::same_path(Path::new(p), &from));
                self.settings.remember_project(&to);
                self.project_modal.forget_peeks();
                if self.view.project_path().is_some_and(|c| project_hub::same_path(c, &from)) {
                    self.view.set_project_path_only(to.clone());
                    // Live-watcher переезжает на новый файл.
                    self.project_watcher = None;
                    self.spawn_project_watcher(to);
                }
                self.save_settings();
            }
            ProjectFileOp::Delete { path, .. } => {
                // RV-H 11: семплы файла, прочитанные писателем перед
                // удалением, — в свободные (вдобавок к тем, что знал план).
                self.project_modal.release_samples(&released);
                self.settings
                    .application
                    .recent_projects
                    .retain(|p| !project_hub::same_path(Path::new(p), &path));
                self.project_modal.forget_peeks();
                self.save_settings();
            }
        }
    }

    fn show_console(&mut self, ui: &mut Ui, tokens: &vect_theme::Tokens) {
        if !ui.ctx().text_edit_focused() && ui.ctx().input(|i| i.key_pressed(egui::Key::Backtick)) {
            self.console_open = !self.console_open;
        }
        if !self.console_open {
            // Закрытой консоли новые записи кольца и журнала MCP кадр не
            // будят.
            if let Some(ring) = crate::logs::global_ring() {
                ring.wake_on_push(false);
            }
            self.agent.journal.wake_on_record(false);
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let host = match self.agent.status() {
            HostStatus::Running { addr } => Some(addr),
            _ => None,
        };
        let mut changed = false;
        {
            let mut mcp = crate::console_mcp::McpChannel {
                journal: &self.agent.journal,
                host,
                settings: &mut self.settings.mcp,
            };
            let state = &mut self.console_state;
            tool_window(
                "vect_console_v2",
                locale.t(Key::ConsoleTitle),
                ICON_TERMINAL,
                &mut self.console_open,
                CONSOLE_WINDOW,
            )
            .show(&ctx, |ui| {
                changed = crate::console::show(ui, tokens, state, locale, Some(&mut mcp));
            });
        }
        if !self.console_open {
            self.agent.journal.wake_on_record(false);
        }
        if changed {
            self.save_settings();
        }
    }

    fn consume_tool_hotkeys(&mut self, ui: &Ui) {
        if ui.ctx().text_edit_focused() {
            return;
        }
        // F3 под указателем над окном профайлера — поиск зоны egui-prof, не
        // окно графа (EXT-1).
        let over_profiler = crate::profiling::pointer_over_window(ui.ctx());
        let (f2, f3, f4, f5, f6, ctrl_f, ctrl_s, ctrl_r) = ui.ctx().input(|i| {
            (
                i.key_pressed(egui::Key::F2),
                i.key_pressed(egui::Key::F3) && !over_profiler,
                i.key_pressed(egui::Key::F4),
                i.key_pressed(egui::Key::F5),
                i.key_pressed(egui::Key::F6),
                i.key_pressed(egui::Key::F) && i.modifiers.command,
                i.key_pressed(egui::Key::S) && i.modifiers.command,
                i.key_pressed(egui::Key::R) && i.modifiers.command,
            )
        });
        if self.view.current_tab().is_some() {
            if f2 {
                self.begin_rename();
            }
            if f3 {
                self.graph_open = !self.graph_open;
            }
            if f4 {
                self.hex_open = !self.hex_open;
            }
            if f5 {
                self.xrefs_open = !self.xrefs_open;
            }
            if f6 {
                self.c_open = !self.c_open;
            }
            if ctrl_s {
                self.save_now();
            }
        }
        if ctrl_f {
            self.search_open = true;
        }
        if ctrl_r {
            self.reload_project_overlay();
        }
    }

    fn show_graph(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.graph_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let mut click: Option<u64> = None;
        let title = match self.view.current_row() {
            Some(row) => {
                let name =
                    if row.name.is_empty() { format!("{:#x}", row.addr) } else { row.name.clone() };
                format!("{}:{:#x} - {}", name, row.addr, locale.t(Key::PaneGraph))
            }
            None => locale.t(Key::PaneGraph).to_owned(),
        };
        let analysis_open = self.sample_analysis_open(self.view.current_tab());
        // Состояние CFG-графа и его настройки — те же, что у панели
        // `Pane::Graph`: одна «камера» и один тулбар на образ, окно и
        // панель показывают один и тот же вид.
        let (state, cfg_config, cache) = match self.view.current_tab() {
            Some(id) => {
                let t = self.tables.entry(id).or_default();
                (Some(&mut t.cfg_graph), Some(&mut t.cfg_config), Some(&mut t.cfg_graph_cache))
            }
            None => (None, None, None),
        };
        tool_window("vect_graph_v1", &title, ICON_ACCOUNT_TREE, &mut self.graph_open, GRAPH_WINDOW)
            .show(&ctx, |ui| {
                cfg_graph_pane(
                    ui,
                    &self.view,
                    locale,
                    &mut click,
                    analysis_open,
                    state,
                    cfg_config,
                    cache,
                );
            });
        if let Some(start) = click {
            self.view.select_graph_block(start);
            self.listing_goto(start);
        }
    }

    fn show_c(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        // Empty hub / no sample: never float a lone C window (even if
        // `c_open` was left true from a previous tab). F6 / toolbar C
        // already require `current_tab()`.
        if !self.c_open {
            return;
        }
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let title = match self.view.current_row() {
            Some(row) => {
                let name =
                    if row.name.is_empty() { format!("{:#x}", row.addr) } else { row.name.clone() };
                format!("{}:{:#x} - {}", name, row.addr, locale.t(Key::PaneC))
            }
            None => locale.t(Key::PaneC).to_owned(),
        };
        let mut open = true;
        tool_window("vect_c_v1", &title, ICON_CODE, &mut open, C_WINDOW)
            .show(&ctx, |ui| self.c_body(ui, image_id));
        self.c_open &= open;
    }

    /// Тело панели C вкладки `image_id` (окно C, замер кадра): состояния
    /// без снимка, текст, события за кадр.
    pub(crate) fn c_body(&mut self, ui: &mut Ui, image_id: u64) {
        let frame = crate::c_view::CFrame {
            image_id,
            view: &self.view,
            locale: self.locale(),
            analysis_open: self.sample_analysis_open(Some(image_id)),
            va_bits: self.va_bits() as u8,
            xrefs: self.xrefs.get(&image_id).unwrap_or(&crate::c_view::NO_XREFS),
            listing_cursor: self.listing_cursor(image_id),
        };
        let pane = &mut self.tables.entry(image_id).or_default().c_pane;
        if let Some(ev) = crate::c_view::show(ui, &frame, pane) {
            self.on_c_frame(image_id, ev);
        }
    }

    /// События панели C за кадр: клик по строке — переход по импорту или
    /// подсветка её адресов в листинге (как до H7); `N` — переименование,
    /// `;` — комментарий инструкции строки (пути листинга); переход по
    /// имени не своей функции — к ней; `X` — перекрёстки; `Ctrl+F` — поиск.
    pub(crate) fn on_c_frame(&mut self, image_id: u64, ev: egui_listing::ListingEvents) {
        if let Some(index) = ev.clicked {
            let line = u32::try_from(index).unwrap_or(u32::MAX).saturating_add(1);
            if !self.view.click_import_in_c_line(line) {
                self.select_c_line(line);
            }
        }
        if let Some(r) = ev.symbol_renamed {
            self.rename_from_listing(image_id, r);
        }
        if let Some(c) = ev.comment_edited
            && let Some(addr) = c.address
        {
            let _ = self.apply_comment(image_id, addr, &c.text, false);
        }
        if let Some(t) = ev.follow_failed {
            self.follow_from_c(image_id, crate::listing_pane::link_addr(t));
        }
        if let Some(addr) = ev.xrefs_shown {
            self.request_xrefs(image_id, addr);
        }
        if ev.find_requested {
            self.search_open = true;
        }
    }

    /// Ссылка C ведёт за пределы текста: имя другой функции — она
    /// выбирается и листинг встаёт на неё; данные — листинг на адрес.
    fn follow_from_c(&mut self, image_id: u64, addr: u64) {
        if let Some(rva) = self.view.row_at_addr(image_id, addr).map(|r| r.rva) {
            let _ = self.view.select_function(rva);
        }
        self.listing_goto(addr);
    }

    /// Клик по строке C: подсветка листинга — адреса её спанов, курсор
    /// листинга — на первый из них. Сама строка C от этого не прыгает:
    /// курсор листинга, пришедший с этого клика, панель C не подводит.
    fn select_c_line(&mut self, line: u32) {
        let addrs = self.view.select_c_line(line);
        if let Some(first) = addrs.iter().copied().min() {
            if let Some(id) = self.view.current_tab() {
                self.tables.entry(id).or_default().c_pane.skip = Some(first);
            }
            self.listing_goto(first);
        }
    }

    fn show_hex(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.hex_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let mut open = true;
        let title = self.locale().t(Key::PaneHex);
        tool_window("vect_hex_v1", title, ICON_TAG, &mut open, HEX_WINDOW)
            .show(&ctx, |ui| self.hex_body(ui));
        self.hex_open &= open;
    }

    /// Тело hex-панели текущей вкладки (окно Hex, замер кадра): байты
    /// образа открытого слота, курсор листинга — курсор hex; клик по
    /// байту, переход hex (`Ctrl+G`, история, поиск) и Enter — листинг на
    /// адрес; шаги курсора клавиатурой листинг не ведут.
    pub(crate) fn hex_body(&mut self, ui: &mut Ui) {
        let locale = self.locale();
        let image_id = self.view.current_tab();
        let image = image_id.and_then(|id| self.slot_images.get(&id).cloned());
        let (Some(id), Some(image)) = (image_id, image) else {
            let key = if self.sample_analysis_open(image_id) {
                Key::StateComputing
            } else {
                Key::SampleLockedHint
            };
            ui.label(RichText::new(locale.t(key)).color(muted()));
            return;
        };
        let cfg = crate::hex_pane::config(self.va_bits() as u8, locale);
        let cursor = self.listing_cursor(id);
        let insn_len = cursor.map_or(1, |a| self.insn_len_at(id, a));
        let functions: &[FunctionRow] = match self.view.functions_of(id) {
            Some(LoadState::Ready(rows)) => rows,
            _ => &[],
        };
        let names = crate::hex_pane::HexNames {
            functions,
            data_names: self.view.data_names_of(id),
            names_version: self.view.names_version(id),
        };
        let pane = &mut self.tables.entry(id).or_default().hex;
        pane.ensure(&image);
        pane.apply_pending();
        pane.follow_listing(cursor, insn_len);
        let Some(ev) = crate::hex_pane::show(ui, id, pane, &cfg, &names) else {
            return;
        };
        let clicked = ui.input(|i| i.pointer.any_click());
        let target = ev.navigated.or(ev.activated).or(ev.cursor_moved.filter(|_| clicked));
        if let Some(addr) = target {
            self.view.select_listing(addr);
            self.listing_goto(addr);
        }
    }

    /// Длина инструкции (строки листинга) по адресу — связанный диапазон
    /// hex; строки ещё нет — один байт.
    fn insn_len_at(&self, image_id: u64, addr: u64) -> u64 {
        let Some(doc) = self.docs.get(&image_id) else {
            return 1;
        };
        let len = doc
            .line_of_addr(addr)
            .and_then(|i| doc.line(i))
            .filter(|l| l.address == Some(addr))
            .map_or(1, |l| l.bytes.len() as u64);
        len.max(1)
    }

    /// Окно Перекрёстки: Flow-граф на `egui-graph`. Центр — текущая
    /// функция, слева `xrefs_to` (кто её вызывает), справа `xrefs_from`
    /// (кого вызывает она). Клик по любому узлу — переход к функции
    /// (`select_function` + `focus_current_function`). Manual layout,
    /// направление LeftRight — читается по стрелкам «слева→в центр→справа».
    fn show_xrefs(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.xrefs_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let mut clicked_addr: Option<u64> = None;
        // Состояние графа — на образ (как у CFG-панели).
        let image_id = self.view.current_tab();
        let current_row = self.view.current_row().cloned();
        let names_version = image_id.map_or(0, |id| self.view.names_version(id));
        tool_window(
            "vect_xrefs_v1",
            locale.t(Key::XrefsHeader),
            ICON_ALT_ROUTE,
            &mut self.xrefs_open,
            XREFS_WINDOW,
        )
        .show(&ctx, |ui| match self.view.current_snapshot() {
            None | Some(LoadState::Loading) => {
                ui.label(RichText::new(locale.t(Key::StateComputing)).color(muted()));
            }
            Some(LoadState::Failed(err)) => {
                ui.label(RichText::new(err).color(danger()));
            }
            Some(LoadState::Ready(snap)) => {
                let Some(row) = current_row.as_ref() else {
                    ui.label(RichText::new(locale.t(Key::StateEmpty)).color(muted()));
                    return;
                };
                if snap.xrefs_from.is_empty() && snap.xrefs_to.is_empty() {
                    ui.label(RichText::new(locale.t(Key::StateEmpty)).color(muted()));
                    return;
                }
                let name = if row.name.is_empty() {
                    format!("sub_{:X}", row.addr)
                } else {
                    row.name.clone()
                };
                let theme = crate::graph::graph_theme();
                let (state, cfg, cache) = match image_id {
                    Some(id) => {
                        let t = self.tables.entry(id).or_default();
                        (
                            Some(&mut t.xref_graph),
                            Some(&mut t.xref_config),
                            Some(&mut t.xref_graph_cache),
                        )
                    }
                    None => (None, None, None),
                };
                if let (Some(state), Some(cfg), Some(cache)) = (state, cfg, cache) {
                    // Кэш flow-графа xrefs: пересобираем при смене функции
                    // (и тогда `state.fit_all()`, как demo.rs при
                    // регенерации графа) или имён — её собственного (строка)
                    // и соседей (снимок, RV-H H3). Раньше `Graph::new()`
                    // строился каждый кадр — вместе с `fit_on_change=true`
                    // затирал зум пользователя мгновенно.
                    let key = GraphKey::new(row.addr, (names_version, snap.names_version));
                    if cache.as_ref().map(|(k, _)| *k) != Some(key) {
                        let g = crate::graph::xref_flow_graph(
                            &name,
                            row.addr,
                            &snap.xrefs_from,
                            &snap.xrefs_to,
                        );
                        let same_function = cache.as_ref().is_some_and(|(k, _)| k.func == key.func);
                        *cache = Some((key, g));
                        if !same_function {
                            state.fit_all();
                        }
                    }
                    let g = &cache.as_ref().expect("cache set above").1;
                    let out = crate::graph::toolbar_ui(ui, locale, cfg);
                    crate::graph::apply_toolbar(out, state);
                    let events = egui_graph::graph_view(
                        ui,
                        egui::Id::new(("xrefs", image_id.unwrap_or(0))),
                        g,
                        cfg,
                        &theme,
                        state,
                    );
                    if let Some(id) = events.clicked
                        && let Some(node) = g.node(id)
                    {
                        clicked_addr = Some(node.payload);
                    }
                    if let Some(id) = events.activated
                        && let Some(node) = g.node(id)
                    {
                        clicked_addr = Some(node.payload);
                    }
                }
            }
        });
        if let Some(addr) = clicked_addr {
            let rva =
                self.view.current_image().map_or(addr, |img| crate::view::rva_of(addr, img.base));
            if self.view.select_function(rva) {
                self.focus_current_function();
            } else {
                // Функция не найдена (сторонний адрес) — просто перепрыгнем
                // листингом.
                self.listing_goto(addr);
            }
        }
    }

    /// Окно «Debug context» для минидампа: exception (клик по адресу
    /// → listing_goto), таблицы нитей / хендлов / выгруженных модулей.
    /// Показывается только пока есть `DumpMeta` текущего образа; для
    /// PE — chip заблокирован ещё в toolbar.
    fn show_debug(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.debug_open {
            return;
        }
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        let Some(meta) = self.dump_meta.get(&image_id) else {
            // Пользователь переключил вкладку на PE — окно оставили
            // открытым, но данных нет: тихо ничего не рисуем (chip
            // сам сбросит `debug_open` при закрытии окна).
            return;
        };
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let bits = self.va_bits();
        // Индекс `function_start → name` из discovery + PDB overlay
        // текущего образа. Frame.function.0 из rdex — это begin
        // RUNTIME_FUNCTION; discovery присвоила ему имя, если PDB
        // содержал его. Пустой мап работает — debug_pane печатает
        // `sub_XXXX+off`, как WinDbg без символов.
        let symbols: crate::debug_pane::SymbolIndex = match self.view.functions_of(image_id) {
            Some(crate::view::LoadState::Ready(rows)) => rows
                .iter()
                .filter(|f| !f.name.is_empty())
                .map(|f| (f.addr, f.name.clone()))
                .collect(),
            _ => Default::default(),
        };
        let mut events = crate::debug_pane::DebugPaneEvents::default();
        tool_window(
            "vect_debug_v1",
            locale.t(Key::PaneDebug),
            egui_material_icons::icons::ICON_BUG_REPORT,
            &mut self.debug_open,
            DEBUG_WINDOW,
        )
        .show(&ctx, |ui| {
            events = crate::debug_pane::show(ui, locale, bits, meta, &symbols);
        });
        if events.copied_stacks {
            self.toasts.push_info(locale.t(Key::DebugStacksCopied).to_owned());
        }
        if let Some(addr) = events.jump {
            self.view.select_listing(addr);
            self.listing_goto(addr);
        }
    }

    /// Общее для трёх каталожных окон за кадр.
    fn catalog_ctx(&self) -> CatalogCtx {
        CatalogCtx {
            locale: self.locale(),
            bits: self.va_bits(),
            analysis_open: self.sample_analysis_open(self.view.current_tab()),
        }
    }

    fn show_imports(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.imports_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let cx = self.catalog_ctx();
        let mut jump = None;
        tool_window(
            "vect_imports_v1",
            cx.locale.t(Key::PaneImports),
            ICON_DOWNLOAD,
            &mut self.imports_open,
            IMPORTS_WINDOW,
        )
        .show(&ctx, |ui| {
            jump = crate::tools::imports_pane(
                ui,
                &cx,
                &self.view,
                &mut self.import_filter,
                &mut self.tables,
            );
        });
        if let Some(addr) = jump {
            self.jump_to_va(addr);
        }
    }

    fn show_exports(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.exports_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let cx = self.catalog_ctx();
        let mut jump = None;
        tool_window(
            "vect_exports_v1",
            cx.locale.t(Key::PaneExports),
            ICON_UPLOAD,
            &mut self.exports_open,
            EXPORTS_WINDOW,
        )
        .show(&ctx, |ui| {
            jump = crate::tools::exports_pane(
                ui,
                &cx,
                &self.view,
                &mut self.export_filter,
                &mut self.tables,
            );
        });
        if let Some(addr) = jump {
            self.jump_to_va(addr);
        }
    }

    fn show_types(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.types_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let cx = self.catalog_ctx();
        tool_window(
            "vect_types_v1",
            cx.locale.t(Key::PaneLocalTypes),
            ICON_DATA_OBJECT,
            &mut self.types_open,
            TYPES_WINDOW,
        )
        .show(&ctx, |ui| {
            crate::tools::types_pane(ui, &cx, &self.view, &mut self.type_filter, &mut self.tables);
        });
    }

    /// «Образ открыт» — `egui_modal::Modal` с иконкой Info: факты образа и
    /// футер «Не сейчас» / «Анализировать»; Enter — «Анализировать», Esc и
    /// крестик — «Не сейчас».
    ///
    /// UIFIX-1: клик по подложке карточку **не** закрывает — решение только
    /// явное. Прежде крейт (по умолчанию `close_on_backdrop`) считал случайный
    /// клик мимо карточки за «Позже», а запустить автоанализ потом было
    /// нечем. «Не сейчас» оставляет вкладку открытой и образ отпертым
    /// (функции грузятся, листинг работает); автоанализ — кнопкой
    /// «Запустить автоанализ» на панели инструментов ([`aa_start`]).
    fn show_sample_offer(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        let Some(offer) = self.sample_offer.clone() else {
            return;
        };
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let mut open = true;
        let p = &offer.probe;
        let kind = match p.kind {
            ImageKind::Pe => "PE",
            ImageKind::Minidump => "MDMP",
        };
        let bits = if p.bits == 0 { "?".into() } else { format!("x{}", p.bits) };
        let entry = p.entry.map(|e| format!("{e:#x}")).unwrap_or_else(|| "—".into());
        let entry_rva = p.entry_rva.map(|e| format!("{e:#x}")).unwrap_or_else(|| "—".into());
        let virt = if p.kind == ImageKind::Minidump {
            p.captured_bytes.unwrap_or(p.size_of_image)
        } else {
            p.size_of_image
        };
        let fn_n = offer.function_count.map(|n| n.to_string()).unwrap_or_else(|| "…".into());
        let sub = p.subsystem.map(sample_probe::subsystem_label).unwrap_or("—");
        let pdb = p
            .pdb
            .as_ref()
            .map(|x| x.file_name().and_then(|s| s.to_str()).unwrap_or("yes").to_string())
            .unwrap_or_else(|| "—".into());
        let sections = if p.sections.is_empty() {
            "—".into()
        } else {
            p.sections.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", ")
        };
        let modules = p.module_count.map(|n| n.to_string()).unwrap_or_else(|| "—".into());
        let v = &p.version;

        let path_shown = truncate_middle(&p.path.display().to_string(), 64);
        let ts_shown = match p.timestamp {
            Some(raw) => format!("{} ({raw:#010x})", sample_probe::format_timestamp(raw)),
            None => "—".into(),
        };

        let out = Modal::new("vect_sample_offer_v1")
            .theme(crate::theme::modal_theme())
            .title(locale.t(Key::SampleOfferTitle))
            .icon(ModalIcon::Info)
            .width(SAMPLE_OFFER_WIDTH)
            .close_on_backdrop(false)
            .close_button(true)
            .open(&mut open)
            .show(&ctx, |ui, m| {
                ui.label(RichText::new(&p.name).size(13.5).strong().color(ink()));
                ui.add_space(6.0);
                egui::ScrollArea::vertical().max_height(250.0).id_salt("sample_offer_scroll").show(
                    ui,
                    |ui| {
                        egui::Grid::new("sample_offer_grid")
                            .num_columns(2)
                            .spacing([14.0, 3.0])
                            .min_col_width(118.0)
                            .striped(false)
                            .show(ui, |ui| {
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelFile),
                                    &path_shown,
                                );
                                sample_offer_row(ui, locale.t(Key::SampleOfferLabelKind), kind);
                                sample_offer_row(ui, locale.t(Key::SampleOfferLabelBits), &bits);
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelBase),
                                    &format!("{:#x}", p.base),
                                );
                                sample_offer_row(ui, locale.t(Key::SampleOfferLabelEntry), &entry);
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelEntryRva),
                                    &entry_rva,
                                );
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelFileSize),
                                    &format_bytes(p.file_size),
                                );
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelVirtSize),
                                    &format_bytes(virt),
                                );
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelTimestamp),
                                    &ts_shown,
                                );
                                sample_offer_row(ui, locale.t(Key::SampleOfferLabelSubsystem), sub);
                                sample_offer_row(ui, locale.t(Key::SampleOfferLabelPdb), &pdb);
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelSections),
                                    &sections,
                                );
                                if p.kind == ImageKind::Minidump {
                                    sample_offer_row(
                                        ui,
                                        locale.t(Key::SampleOfferLabelModules),
                                        &modules,
                                    );
                                }
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelFunctions),
                                    &fn_n,
                                );
                                if let Some(s) = &v.file_version {
                                    sample_offer_row(ui, locale.t(Key::SampleOfferLabelVerFile), s);
                                }
                                if let Some(s) = &v.product_version {
                                    sample_offer_row(
                                        ui,
                                        locale.t(Key::SampleOfferLabelVerProduct),
                                        s,
                                    );
                                }
                                if let Some(s) = &v.company {
                                    sample_offer_row(
                                        ui,
                                        locale.t(Key::SampleOfferLabelVerCompany),
                                        s,
                                    );
                                }
                                if let Some(s) = &v.description {
                                    sample_offer_row(ui, locale.t(Key::SampleOfferLabelVerDesc), s);
                                }
                                if let Some(s) = &v.original_filename {
                                    sample_offer_row(ui, locale.t(Key::SampleOfferLabelVerOrig), s);
                                }
                            });
                    },
                );
                ui.add_space(8.0);
                ui.label(RichText::new(locale.t(Key::SampleOfferBody)).size(12.0).color(ink_dim()));
                ui.add_space(4.0);
                m.footer(
                    ui,
                    |ui, s| {
                        let _ = s
                            .button(ui, locale.t(Key::SampleOfferLater), ButtonKind::Default)
                            .cancel();
                    },
                    |ui, s| {
                        let _ = s
                            .button(ui, locale.t(Key::SampleOfferAuto), ButtonKind::Primary)
                            .primary();
                    },
                );
            });

        if out.clicked_primary {
            self.dismiss_sample_offer(true);
        } else if !open {
            self.dismiss_sample_offer(false);
        }
    }

    fn dismiss_sample_offer(&mut self, autoanalyze: bool) {
        let image_id = self.sample_offer.as_ref().map(|o| o.image_id);
        self.sample_offer = None;
        self.hold_functions_load = false;
        if let Some(id) = image_id {
            self.analysis_unlocked.insert(id);
            tracing::info!(image_id = id, autoanalyze, "sample analysis unlocked");
            if autoanalyze {
                self.queue_autoanalyze(id);
            }
        }
    }

    /// Select a sample and, if analysis is still locked, run the light probe + offer.
    fn sample_analysis_open(&self, image_id: Option<u64>) -> bool {
        image_id.is_some_and(|id| self.analysis_unlocked.contains(&id))
    }

    /// Ensure `image_id` is a working tab, then activate. UI-C-16: the
    /// sample's record comes from the hub's list read by the project writer
    /// — never a `Project::open` on the UI thread; while that list is still
    /// being read, the choice waits in `pending_open_sample`.
    fn open_project_sample(&mut self, image_id: u64) {
        if !self.view.images().iter().any(|img| img.image_id == image_id) {
            let Some(project) = self.view.project_path().map(Path::to_path_buf) else {
                return;
            };
            match self.project_modal.peek(&project) {
                Some(project_hub::SamplesPeek::Ready(images)) => {
                    match images.iter().find(|img| img.image_id == image_id) {
                        Some(tab) => self.view.push_image_ex(tab.clone(), true),
                        None => {
                            tracing::warn!(image_id, "hub sample missing from .vectre");
                            return;
                        }
                    }
                }
                Some(project_hub::SamplesPeek::Failed(err)) => {
                    self.toasts.push_error(err.clone());
                    return;
                }
                Some(project_hub::SamplesPeek::Loading) => {
                    self.pending_open_sample = Some(image_id);
                    return;
                }
                None => {
                    self.pending_open_sample = Some(image_id);
                    self.project_modal.set_peek(project.clone(), project_hub::SamplesPeek::Loading);
                    self.send_job(Job::PeekProjectImages { project });
                    return;
                }
            }
        }
        self.activate_sample(image_id);
    }

    fn activate_sample(&mut self, image_id: u64) {
        self.activate_sample_with(image_id, None);
    }

    /// `fresh_digest` — SHA-256 the worker just computed for this file (a
    /// re-drop): equal to the tab's, it proves the content, and the UI thread
    /// does not read and hash the file a second time.
    fn activate_sample_with(&mut self, image_id: u64, fresh_digest: Option<[u8; 32]>) {
        if !self.view.select_tab(image_id) {
            return;
        }
        let proven = fresh_digest.is_some_and(|digest| {
            self.view.images().iter().any(|i| i.image_id == image_id && i.sha256 == digest)
        });
        if proven {
            self.checksum_warning = None;
        } else {
            self.verify_sample_checksum(image_id);
        }
        if self.analysis_unlocked.contains(&image_id) {
            return;
        }
        if self.sample_offer.as_ref().map(|o| o.image_id) == Some(image_id) {
            return;
        }
        let Some(img) = self.view.images().iter().find(|i| i.image_id == image_id) else {
            return;
        };
        let path = img.path.clone();
        tracing::info!(image_id, path = %path.display(), "activating sample — probe before analysis");
        self.kick_sample_probe(image_id, path);
    }

    /// D2-B1 (аудит 2026-09-23): раньше `std::fs::read` + `Sha256` бежали
    /// на UI-потоке — на 300 MB clmods.dll это сотни мс — секунды заморозки
    /// при каждом `activate_sample`. Теперь I/O + digest на воркере
    /// (`Job::VerifySampleChecksum`), ответ приходит через
    /// `Msg::ChecksumVerified` без блокировки кадра.
    fn verify_sample_checksum(&mut self, image_id: u64) {
        let Some(img) = self.view.images().iter().find(|i| i.image_id == image_id).cloned() else {
            return;
        };
        if !img.has_stored_hash() {
            return;
        }
        self.send_job(Job::VerifySampleChecksum {
            image_id,
            path: img.path.clone(),
            expected: img.sha256,
            name: img.name.clone(),
            expected_short: img.short_sha(),
        });
    }

    fn kick_sample_probe(&mut self, image_id: u64, path: std::path::PathBuf) {
        self.hold_functions_load = true;
        self.pending_autoanalyze.remove(&image_id);
        self.sample_offer = None;
        self.analysis.begin(
            crate::analysis::AnalysisTask::Open,
            crate::analysis::AnalysisPhase::Parsing,
            path.display().to_string(),
        );
        self.send_job(Job::ProbeSample { image_id, path });
    }

    fn show_search(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.search_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let image = self.view.current_tab();
        let bits = self.va_bits();
        let mut out = crate::search_window::BodyOut::default();
        let state = &mut self.search_state;
        tool_window(
            "vect_search_v1",
            locale.t(Key::SearchTitle),
            ICON_SEARCH,
            &mut self.search_open,
            SEARCH_WINDOW,
        )
        .show(&ctx, |ui| {
            out = crate::search_window::body(ui, locale, state, image, bits);
        });
        // Переход листинга к находке и запуск — после окна: замыкание держит
        // `&mut self.search_open` и `self.search_state`.
        if out.run || out.changed {
            self.run_search(out.run);
        }
        if let Some(hit) = out.goto {
            let _ = self.view.select_search_hit(&hit);
            self.listing_goto(hit.addr);
        }
    }

    /// Current analysis: Functions + image tabs + listing/graph/C/hex + xrefs.
    fn analysis_shell(&mut self, ui: &mut Ui) {
        // У листинга в фокусе `Alt+←/→` — его собственная история переходов
        // (адресная, IDA); история функций каркаса — когда фокус не там.
        if !ui.ctx().text_edit_focused() && !self.listing_has_focus(ui.ctx()) {
            let (back, forward) = ui.ctx().input(|i| {
                let alt = i.modifiers.alt;
                (
                    alt && i.key_pressed(egui::Key::ArrowLeft),
                    alt && i.key_pressed(egui::Key::ArrowRight),
                )
            });
            let moved = (back && self.view.nav_back()) || (forward && self.view.nav_forward());
            if moved {
                self.focus_current_function();
            }
        }
        // Sample tabs only appear once an image/project is open. Until then
        // show a quiet home — not empty Listing/Graph/C/Hex with "computing".
        if self.view.images().is_empty() {
            egui::CentralPanel::default().frame(Frame::NONE).show(ui, |ui| self.empty_home(ui));
            return;
        }
        // Раскладка по макету владельца (2026-09-18): верхние ряды — вкладки,
        // навигатор, чипы инструментов — идут ДО левой колонки, поэтому
        // занимают всю ширину; колонка Секции/Функции начинается под ними.
        // Ребро сплиттера — у дальнего края зазора; радиус захвата не меньше
        // зазора, так что тянуть можно за любую его точку (см. `SPLIT_GRAB_RADIUS`).
        {
            let style = ui.style_mut();
            style.interaction.resize_grab_radius_side = SPLIT_GRAB_RADIUS;
            style.interaction.resize_grab_radius_corner = 10.0;
        }
        // Верхние ряды тулбаров/вкладок/навигатора — прозрачные (`Frame::NONE`),
        // чтобы под ними был виден фон-канвас пака (`paint_backdrop`). Их
        // собственная графика (чипы, вкладки, кнопки) — сама себя рисует.
        egui::Panel::top("tabs_row")
            .show_separator_line(false)
            .frame(Frame::NONE)
            .show(ui, |ui| self.image_tabs(ui));
        egui::Panel::top("nav_row")
            .show_separator_line(false)
            .frame(Frame::NONE)
            .show(ui, |ui| self.paint_ida_strip(ui));
        egui::Panel::top("tools_row")
            .show_separator_line(false)
            .frame(Frame::NONE)
            .show(ui, |ui| self.paint_tools_strip(ui));

        // Колонка без собственной рамки и без линии-разделителя: рамки — у
        // двух её блоков (Сегменты, Функции). Справа у колонки нет внутреннего
        // поля: от правой рамки блоков до рамки контента — ровно зазор
        // `LEFT_GAP` во внешнем поле панели, такой же, как между блоками, с
        // вертикальным грипом «⋮» по центру высоты. Зазор входит в панель, и
        // её ребро-сплиттер лежит у его дальнего края. Размеры панели —
        // внешние, с зазором: видимая колонка 400 px по умолчанию и не уже
        // 320 — три колонки Функций с именем не уже 140 px.
        let gap = f32::from(LEFT_GAP);
        let left = egui::Panel::left("left_stack")
            .resizable(true)
            .default_size(400.0 + gap)
            .min_size(320.0 + gap)
            .show_separator_line(false)
            .frame(
                // Прозрачно: сами блоки Сегменты/Функции внутри — с рамкой и
                // своим фоном (`pane_box` + `TableTheme.bg`). Фон-канвас пака
                // виден в промежутках между блоками и между колонкой и
                // контентом (`LEFT_GAP`).
                Frame::NONE
                    .inner_margin(Margin {
                        left: LEFT_PAD,
                        right: 0,
                        top: LEFT_PAD,
                        bottom: LEFT_PAD,
                    })
                    .outer_margin(Margin { right: LEFT_GAP, ..Margin::ZERO }),
            )
            .show(ui, |ui| self.left_stack(ui));
        // `rect` панели включает внешнее поле — зазор; грип по его центру.
        let r = left.response.rect;
        crate::shell::grip_dots(ui, egui::pos2(r.right() - gap / 2.0, r.center().y), false);

        // Контент — такой же блок в рамке, как два левых: те же 6 px до ряда
        // чипов, статус-бара и правого края окна (слева — зазор), верх вровень
        // с «Сегментами», низ — с «Функциями». Блок без заголовка: рамка
        // заполняет весь остаток, плитки рисуются внутри неё и клипуются ею;
        // сами плитки внешней обводки не рисуют (egui_tiles — только превью
        // перетаскивания, Листинг — рамка без штриха), линии не двоятся.
        egui::CentralPanel::default()
            .frame(Frame::NONE.inner_margin(Margin {
                left: 0,
                right: LEFT_PAD,
                top: LEFT_PAD,
                bottom: LEFT_PAD,
            }))
            .show(ui, |ui| crate::shell::pane_box(ui, |_| {}, |ui| self.workspace(ui)));
    }

    /// Левая колонка по макету: два обрамлённых блока — Сегменты над
    /// Функциями — и зазор `LEFT_GAP` между ними с горизонтальным грипом
    /// «• • •»; за зазор тянется сплиттер. Блок Сегментов — верхняя панель с
    /// зазором в нижнем поле, блок Функций — весь остаток. Оба всегда открыты.
    fn left_stack(&mut self, ui: &mut Ui) {
        let header_h = crate::shell::PANEL_HEADER_H;
        let gap = f32::from(LEFT_GAP);
        // Default: 7 строк таблицы + её шапка + заголовок блока + зазор.
        // Точно 7 узлов Сегментов помещаются без прокрутки при первом
        // запуске; пользовательский ресайз egui сохраняет в memory —
        // повторный запуск ту величину и покажет.
        let default_seven =
            header_h + crate::vtable::VT_ROW_H + 7.0 * crate::vtable::VT_ROW_H + gap;
        let top = egui::Panel::top("segments")
            .resizable(true)
            .default_size(default_seven)
            // Не ниже заголовка блока, шапки таблицы и двух строк (шапка
            // `virtual_table` — той же высоты, что строка).
            .min_size(header_h + 3.0 * crate::vtable::VT_ROW_H + gap)
            .show_separator_line(false)
            .frame(Frame::NONE.inner_margin(Margin { bottom: LEFT_GAP, ..Margin::ZERO }))
            .show(ui, |ui| self.segments_box(ui));
        let r = top.response.rect;
        crate::shell::grip_dots(ui, egui::pos2(r.center().x, r.bottom() - gap / 2.0), true);
        self.functions_box(ui);
    }

    /// Блок «Сегменты»: заголовок по центру, таблица Имя | Старт.
    fn segments_box(&mut self, ui: &mut Ui) {
        let title = self.locale().t(Key::SectionsHeader);
        crate::shell::pane_box(
            ui,
            |ui| crate::shell::pane_header(ui, title),
            |ui| self.sections_pane(ui),
        );
    }

    /// Блок «Функции»: заголовок «Функции    [всего/проанализировано]», поиск
    /// и таблица до низа блока; стрелки навигации — в чипах.
    fn functions_box(&mut self, ui: &mut Ui) {
        let title = self.locale().t(Key::SymbolsHeader);
        let (total, analyzed) = match (self.view.current_tab(), self.view.current_functions()) {
            (Some(id), Some(LoadState::Ready(rows))) => (rows.len(), self.analyzed_count(id)),
            _ => (0, 0),
        };
        let count = crate::shell::functions_count_text(total, analyzed);
        crate::shell::pane_box(
            ui,
            |ui| crate::shell::pane_header_split(ui, title, &count),
            |ui| self.functions(ui),
        );
    }

    /// egui-winit already maps OS drag-drop into `raw.dropped_files` /
    /// `hovered_files`. One policy for the whole shell:
    /// - `.vectre` → open that project
    /// - image + project open → persist via `AddImage`
    /// - image otherwise → open as scratch
    fn consume_file_drops(&mut self, ui: &Ui) {
        let (hovered, dropped) =
            ui.ctx().input(|i| (i.raw.hovered_files.clone(), i.raw.dropped_files.clone()));
        // Хаб открыт — файлы его: в выделенный проект или в свободные
        // (отложенной правкой, как всё в хабе).
        if self.project_open {
            let paths: Vec<PathBuf> = dropped.iter().map(|f| f.path().to_path_buf()).collect();
            if !paths.is_empty() {
                self.project_modal.drop_files(paths);
            }
            return;
        }
        if !hovered.is_empty() {
            paint_drop_overlay(ui, self.locale(), self.view.project_path().is_some(), &hovered);
        }
        for file in dropped {
            self.handle_dropped_path(file.path().to_path_buf());
        }
    }

    fn handle_dropped_path(&mut self, path: PathBuf) {
        match classify_drop(&path, self.view.project_path().is_some()) {
            DropAction::Open => self.queue_open(path),
            DropAction::AddToProject => {
                if let Some(project) = self.view.project_path().map(Path::to_path_buf) {
                    self.queue_add_image(project, path);
                } else {
                    self.queue_open(path);
                }
            }
        }
    }

    fn empty_home(&mut self, ui: &mut Ui) {
        let loc = self.locale();
        ui.vertical_centered(|ui| {
            ui.add_space(96.0);
            ui.label(RichText::new("VectRE").size(26.0).color(ink()));
            ui.add_space(8.0);
            ui.label(RichText::new(loc.t(Key::HomeTitle)).size(15.0).color(ink_dim()));
            ui.add_space(6.0);
            ui.label(RichText::new(loc.t(Key::HomeBody)).size(12.0).color(muted()));
            ui.add_space(24.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                // Center the button row roughly.
                let total = 280.0;
                ui.add_space(((ui.available_width() - total) * 0.5).max(0.0));
                if ui
                    .add_sized([140.0, 28.0], egui::Button::new(loc.t(Key::HomeOpenProject)))
                    .clicked()
                {
                    crate::dialogs::spawn(
                        ui.ctx(),
                        DLG_OPEN,
                        crate::dialogs::Kind::File,
                        vectre_dialog(&self.settings.resolved_projects_dir()),
                    );
                }
                if ui
                    .add_sized([140.0, 28.0], egui::Button::new(loc.t(Key::HomeOpenFile)))
                    .clicked()
                {
                    crate::dialogs::spawn(
                        ui.ctx(),
                        DLG_OPEN,
                        crate::dialogs::Kind::File,
                        sample_dialog(&self.settings.resolved_artifacts_dir()),
                    );
                }
            });

            let recent = self.settings.application.recent_projects.clone();
            if !recent.is_empty() {
                ui.add_space(36.0);
                ui.label(
                    RichText::new(loc.t(Key::ProjectRecent)).size(11.0).color(muted()).strong(),
                );
                ui.add_space(8.0);
                for path in recent.iter().take(5) {
                    if ui
                        .add(
                            egui::Button::new(RichText::new(path).size(12.0).color(ink_dim()))
                                .frame(false),
                        )
                        .clicked()
                    {
                        self.queue_open(PathBuf::from(path));
                    }
                }
            }
        });
    }

    /// STR-UI: чип «Строки» — открыть окно строк текущей вкладки или, если
    /// оно уже открыто, поднять его наверх. Строки образа запрашиваются
    /// сразу (не с первым кадром окна). `false` — вкладки образца нет.
    pub(crate) fn open_strings_window(&mut self) -> bool {
        let Some(image_id) = self.view.current_tab() else {
            return false;
        };
        let win = &mut self.tables.entry(image_id).or_default().strings;
        win.raise = win.open;
        win.open = true;
        self.request_strings_data(image_id);
        true
    }

    /// Окно строк вкладки открыто.
    pub(crate) fn strings_window_open(&self, image_id: u64) -> bool {
        self.tables.get(&image_id).is_some_and(|t| t.strings.open)
    }

    /// Данные окна строк: сами строки (`Job::LoadStrings`, раз на образ,
    /// когда слот открыт) и счёт ссылок на них (`Job::StringXrefs`, раз на
    /// версию функций, когда discovery кончилась).
    fn request_strings_data(&mut self, image_id: u64) {
        if self.view.needs_strings_load(image_id) && self.view.is_slot_open(image_id) {
            self.view.set_strings_loading(image_id);
            self.send_job(Job::LoadStrings { image_id });
        }
        if matches!(self.view.strings_of(image_id), Some(LoadState::Ready(_)))
            && self.view.functions_final(image_id)
        {
            let fver = self.view.functions_version(image_id);
            let have = self.view.string_xrefs_of(image_id).map(|(v, _)| v);
            if have != Some(fver) && self.string_xrefs_requested.insert((image_id, fver)) {
                self.send_job(Job::StringXrefs { image_id, functions_version: fver });
            }
        }
    }

    /// Почему в колонке XREF ещё нет чисел (`None` — есть).
    fn string_xrefs_note(&self, image_id: u64) -> Option<Key> {
        if self.view.string_xrefs_of(image_id).is_some() {
            return None;
        }
        if !self.view.functions_final(image_id) {
            return Some(Key::StringsXrefsWait);
        }
        Some(Key::StringsXrefsPending)
    }

    /// STR-UI: окно строк **текущей** вкладки. Окна других вкладок держат
    /// своё состояние (`ImageTables::strings`) и показываются, когда их
    /// вкладка снова текущая: переход из окна — в листинг этого образа.
    fn show_strings(&mut self, ui: &mut Ui) {
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        if !self.strings_window_open(image_id) {
            return;
        }
        self.request_strings_data(image_id);
        let loc = self.locale();
        let name = self
            .view
            .images()
            .iter()
            .find(|i| i.image_id == image_id)
            .map_or_else(String::new, |i| i.name.clone());
        let title = loc.t(Key::StringsWindowTitle).replace("{name}", &name);
        let note = self.string_xrefs_note(image_id).map(|k| loc.t(k));
        let analysis_open = self.sample_analysis_open(Some(image_id));
        let bits = self.va_bits();
        let ctx = ui.ctx().clone();
        let fr = crate::strings_window::StringsFrame {
            image_id,
            title: &title,
            loc,
            bits,
            analysis_open,
            state: self.view.strings_of(image_id),
            xrefs: self.view.string_xrefs_of(image_id).map(|(_, c)| c),
            xrefs_note: note,
        };
        let win = &mut self.tables.entry(image_id).or_default().strings;
        let action = crate::strings_window::show(&ctx, &fr, win);
        match action {
            Some(crate::strings_window::StringsAction::Listing(addr)) => self.jump_to_va(addr),
            Some(crate::strings_window::StringsAction::Hex(addr, len)) => {
                // RV-H H7: Hex — вид образа: курсор на строке, выделены её байты.
                self.view.select_listing(addr);
                self.listing_goto(addr);
                self.hex_open = true;
                self.tables.entry(image_id).or_default().hex.pending =
                    Some(addr..addr.saturating_add(len.max(1)));
            }
            Some(crate::strings_window::StringsAction::Xrefs(addr)) => {
                self.show_string_xrefs(image_id, addr);
            }
            None => {}
        }
    }

    /// «Показать ссылки» из окна строк: листинг на адрес строки и панель
    /// `X` листинга на нём — та же, что по `X` (ответ воркера ляжет в неё).
    fn show_string_xrefs(&mut self, image_id: u64, addr: u64) {
        self.jump_to_va(addr);
        let (to, from) = self
            .xrefs
            .get(&image_id)
            .and_then(|m| m.get(&addr))
            .map(|x| (x.to.clone(), x.from.clone()))
            .unwrap_or_default();
        let title = match self.view.strings_of(image_id) {
            Some(LoadState::Ready(rows)) => {
                let i = rows.partition_point(|r| r.addr < addr);
                rows.get(i)
                    .filter(|r| r.addr == addr)
                    .map(|r| crate::strings_window::escape_text(&r.text, 40))
                    .unwrap_or_default()
            }
            _ => String::new(),
        };
        // `egui-listing` не даёт открыть панель извне иначе, как полем
        // состояния (просьба — `VECTRE-FEEDBACK.md`, `open_xrefs`).
        self.tables.entry(image_id).or_default().listing.xref_popup =
            Some(egui_listing::state::XrefPopup { addr, title, to, from });
        self.request_xrefs(image_id, addr);
    }

    /// «Пауза» на панели инструментов: идущий автоанализ — только после
    /// подтверждения (`ConfirmKind::PauseAutoanalyze`); стоящий на паузе —
    /// продолжается сразу, как и раньше.
    pub(crate) fn on_pause_chip(&mut self, image_id: u64) {
        let paused = self.autoanalyze.get(&image_id).is_some_and(|s| s.paused);
        if paused {
            self.set_autoanalyze_paused(image_id, false);
        } else if self.aa_active(image_id) {
            self.confirm.open(ConfirmKind::PauseAutoanalyze { image_id });
        }
    }

    /// «Да» в подтверждении паузы. Пока диалог был открыт, автоанализ мог
    /// кончиться — тогда ставить нечего.
    pub(crate) fn confirm_pause(&mut self, image_id: u64) {
        if self.aa_running(image_id) {
            self.set_autoanalyze_paused(image_id, true);
        }
    }

    /// Автоанализ образа идёт: есть работа и он не на паузе. Это то, что
    /// «Пауза» останавливает, — и то, когда она горит жёлтым.
    pub(crate) fn aa_running(&self, image_id: u64) -> bool {
        self.aa_active(image_id) && !self.autoanalyze.get(&image_id).is_some_and(|s| s.paused)
    }

    /// STR-UI: есть ли у образа то, что запишет «Сохранить» (Ctrl+S), — от
    /// этого кнопка зелёная.
    ///
    /// Записи проекта в VectRE почти все немедленные: переименование,
    /// комментарий, «Сделать функцией» уходят писателю сразу. Пока писатель
    /// не ответил, они «неподтверждённые» (`unacked_*`), но не
    /// «несохранённые»: «Сохранить» их не пишет и не ускоряет, а ошибка их
    /// записи приходит тостом. Копится и пишется по «Сохранить» (а также
    /// автосохранением, при закрытии вкладки и на выходе) одно — индекс
    /// функций образа (`Job::PersistFunctionIndex`): он «грязный»
    /// (`dirty_tabs`) с прихода нового списка функций в открытом проекте до
    /// ответа писателя `Ok`, и снова — после ошибки записи.
    ///
    /// Итого `true` ⇔ открыт проект, образ не scratch, его индекс в
    /// `dirty_tabs` и сохранить его можно: пользовательские функции образа
    /// прочитаны (`index_incomplete` — индекс без них не пишется, о чём уже
    /// сказал тост `SeedsUnreadable`). Вкладка без проекта (scratch) —
    /// всегда `false`: сохранять некуда, кнопка там выключена.
    pub(crate) fn has_unsaved(&self, image_id: u64) -> bool {
        self.view.project_path().is_some()
            && !is_scratch(image_id)
            && self.dirty_tabs.contains(&image_id)
            && !self.index_incomplete.contains(&image_id)
    }

    fn nav_placeholder(&self, ui: &mut Ui, item: NavItem) {
        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(vect_theme::NXT_DARK.ground.to_color32()))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(48.0);
                    ui.label(
                        RichText::new(item.label(self.locale()))
                            .size(16.0)
                            .color(vect_theme::NXT_DARK.ink.to_color32()),
                    );
                });
            });
    }

    /// UI-C-17 (аудит 2026-09-23): настройки меняются потоком (ползунок,
    /// ввод пути) — запись на диск отложена на [`SETTINGS_SAVE_DEBOUNCE`]
    /// после последней правки, а не на каждый кадр. Выход пишет сразу.
    fn save_settings(&mut self) {
        self.snapshot_tiles();
        self.settings_dirty_at.get_or_insert_with(Instant::now);
    }

    /// Записать настройки, если правка отлежалась (или `force`).
    fn flush_settings(&mut self, force: bool) {
        let Some(at) = self.settings_dirty_at else {
            return;
        };
        if !force && at.elapsed() < SETTINGS_SAVE_DEBOUNCE {
            return;
        }
        self.settings_dirty_at = None;
        if !self.persist_settings {
            return;
        }
        if let Err(e) = settings::store::save(&self.settings) {
            tracing::warn!("failed to save VectRE.app: {e}");
        }
    }

    fn snapshot_tiles(&mut self) {
        match tiles::to_json(&self.tiles) {
            Ok(json) => {
                self.settings.tiles.layout = json;
                self.persisted_tiles = self.tiles.clone();
                self.tiles_dirty_at = None;
            }
            Err(e) => tracing::warn!("cannot serialize workspace tiles: {e}"),
        }
    }

    fn note_tiles_change(&mut self, ui: &Ui) {
        if self.tiles == self.persisted_tiles {
            return;
        }
        if self.tiles_dirty_at.is_none() {
            self.tiles_dirty_at = Some(Instant::now());
        }
        let released = ui.input(|i| i.pointer.any_released());
        let due = self.tiles_dirty_at.is_some_and(|t| t.elapsed() >= TILES_SAVE_DEBOUNCE);
        if released || due {
            self.save_settings();
        }
    }

    fn status_line(&self) -> String {
        let mut parts = Vec::new();
        match self.view.status() {
            Some(crate::view::ViewStatus::NotInProject) => {
                parts.push(self.locale().t(Key::StatusNotInProject).to_string());
            }
            Some(crate::view::ViewStatus::RenameSessionOnly) => {
                parts.push(self.locale().t(Key::StatusRenameSessionOnly).to_string());
            }
            Some(crate::view::ViewStatus::FollowFailed(addr)) => {
                let va = crate::shell::format_va(addr, self.va_bits());
                parts.push(self.locale().t(Key::StatusFollowFailed).replace("{addr}", &va));
            }
            Some(crate::view::ViewStatus::RenameLabelUnsupported) => {
                parts.push(self.locale().t(Key::StatusRenameLabelUnsupported).to_string());
            }
            Some(crate::view::ViewStatus::XrefsWaitDiscovery) => {
                parts.push(self.locale().t(Key::StatusXrefsWaitDiscovery).to_string());
            }
            None => {}
        }
        if let Some(path) = self.view.project_path() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let n = self.view.images().len();
            parts.push(format!(
                "{} {} · {}",
                self.locale().t(Key::LibraryProject),
                name,
                self.locale().library_images(n)
            ));
        }
        if let Some(img) = self.view.current_image() {
            parts.push(format!("{} {}", self.locale().t(Key::StatusSample), img.name));
        }
        if let Some(cursor) = self.listing_cursor_text() {
            parts.push(cursor);
        }
        if let Some(row) = self.view.current_row() {
            parts.push(format!("{}  RVA {}", row.name, crate::view::rva_text(row.rva)));
        }
        parts.join("  ·  ")
    }

    /// Тело блока «Сегменты» (заголовок рисует блок): таблица Имя | Старт до
    /// низа блока или «Нет сегментов». Выделена строка сегмента, в котором
    /// стоит листинг.
    fn sections_pane(&mut self, ui: &mut Ui) {
        let loc = self.locale();
        // Ширина VA — по разрядности образа: 8 hex-цифр у x86, 16 у x64.
        let bits = self.va_bits();
        let pos = self.listing_position();
        let Some((image_id, sections)) = self
            .view
            .current_tab()
            .and_then(|id| Some((id, self.sample_sections.get(&id)?)))
            .filter(|(_, s)| !s.is_empty())
        else {
            pane_state_line(ui, loc.t(Key::SectionsEmpty), muted());
            return;
        };

        let tables = self.tables.entry(image_id).or_default();
        if tables.synced_pos != pos {
            let inside = pos.and_then(|p| {
                sections.iter().position(|s| section_has_va(s) && s.start <= p && p < s.end)
            });
            match inside {
                Some(idx) => tables.segments.replace_selection([idx]),
                None => tables.segments.clear_selection(),
            }
            tables.synced_pos = pos;
        }

        let theme = crate::theme::table_theme();
        let cols = crate::vtable::segment_columns(loc, bits);
        // Ни фильтра, ни сортировки — индекс тождественный, версии строк не нужно.
        let events = egui_vtable::virtual_table_with(
            ui,
            egui::Id::new(("segments", image_id)),
            sections,
            &SegmentCtx { bits, loc },
            0,
            &cols,
            &crate::vtable::table_config(),
            &theme,
            &mut tables.segments,
        );
        self.handle_segment_events(image_id, &events);
    }

    /// Позиция листинга для выделения в Сегментах: подсвеченный адрес, а без
    /// него — старт текущей функции.
    fn listing_position(&self) -> Option<u64> {
        self.view
            .highlighted_listing_addrs()
            .first()
            .copied()
            .or_else(|| self.view.current_row().map(|r| r.addr))
    }

    /// Клик или Enter по строке Сегментов — переход в начало сегмента
    /// ([`Self::jump_to_section`]); строка без VA переходить некуда.
    fn handle_segment_events(&mut self, image_id: u64, events: &TableEvents) {
        let Some(idx) = events.clicked.or(events.activated) else {
            return;
        };
        let Some((start, end)) = self
            .sample_sections
            .get(&image_id)
            .and_then(|s| s.get(idx))
            .filter(|s| section_has_va(s))
            .map(|s| (s.start, s.end))
        else {
            return;
        };
        self.jump_to_section(start, end);
    }

    /// Клик по секции — переход, не Hex: первая функция, начинающаяся внутри
    /// `[start, end)`, а без функций (`.rdata`, `.pdata`) — начало секции:
    /// документ листинга покрывает все секции, данные там есть; выбор
    /// функции не меняется. (Раньше искалась функция *до* адреса, и для
    /// секции перед первой функцией открывался Hex.)
    fn jump_to_section(&mut self, start: u64, end: u64) {
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        let first_inside = match self.view.functions_of(image_id) {
            Some(LoadState::Ready(rows)) => rows
                .iter()
                .filter(|r| r.addr >= start && r.addr < end)
                .min_by_key(|r| r.addr)
                .map(|r| (r.rva, r.addr)),
            _ => None,
        };
        let addr = match first_inside {
            Some((rva, addr)) => {
                let _ = self.view.select_function(rva);
                addr
            }
            None => start,
        };
        self.view.select_listing(addr);
        self.listing_goto(addr);
    }

    /// Jump listing to a VA: nearest function at/before addr, highlight, scroll.
    fn jump_to_va(&mut self, addr: u64) {
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        let best = self.view.row_containing(image_id, addr).map(|r| r.rva);
        if let Some(rva) = best {
            let _ = self.view.select_function(rva);
        }
        self.view.select_listing(addr);
        self.listing_goto(addr);
        // Also surface hex if the VA is outside the current function's code.
        if best.is_none() {
            self.hex_open = true;
        }
    }

    /// Чанк непрерывного листинга от воркера.
    ///
    /// UI-V-3: чанк, запрошенный до сброса документа (rename, reload,
    /// финальный список функций), несёт старые имена — его поколение не
    /// совпадает, и он отбрасывается; запрос того же ключа после сброса
    /// остаётся в `doc_requested` и ответит сам.
    fn on_listing_chunk(
        &mut self,
        image_id: u64,
        key: u64,
        generation: u64,
        lines: Vec<egui_listing::Line>,
        arrows: Vec<ChunkArrow>,
    ) {
        let Some(doc) = self.docs.get_mut(&image_id) else {
            self.doc_requested.remove(&(image_id, key));
            return;
        };
        if doc.generation() != generation {
            tracing::debug!(image_id, key, "stale listing chunk dropped");
            return;
        }
        self.doc_requested.remove(&(image_id, key));
        self.chunk_failures.remove(&(image_id, key));
        doc.insert_chunk(key, lines, arrows);
    }

    /// RV-H H4 (16): воркер не построил чанк — заглушка с причиной и пауза
    /// до повтора, нарастающая с каждым отказом того же поколения.
    fn on_listing_chunk_failed(&mut self, image_id: u64, key: u64, err: &str) {
        tracing::debug!(image_id, key, %err, "listing chunk not computed; will ask again later");
        self.doc_requested.remove(&(image_id, key));
        let text = format!("{}: {err}", self.locale().t(Key::ListingChunkFailed));
        let Some(doc) = self.docs.get_mut(&image_id) else { return };
        let generation = doc.generation();
        doc.mark_failed(key, &text);
        let attempts = match self.chunk_failures.get(&(image_id, key)) {
            Some(f) if f.generation == generation => f.attempts.saturating_add(1),
            _ => 1,
        };
        let retry_at = Instant::now() + chunk_retry_after(attempts);
        self.chunk_failures
            .insert((image_id, key), ChunkFailure { generation, attempts, retry_at });
    }

    /// Документ листинга образа — по секциям из пробы. Пока секций нет,
    /// документа нет (панель показывает «считается»).
    fn ensure_doc(&mut self, image_id: u64) {
        if self.docs.contains_key(&image_id) {
            return;
        }
        let Some(list) = self.sample_sections.get(&image_id) else {
            return;
        };
        if list.is_empty() {
            return;
        }
        let sections = list
            .iter()
            // UI-V-6: калибровка средней длины инструкции идёт только по
            // исполняемым секциям — с `false` везде она не работала вовсе.
            .map(|s| DocSection {
                name: s.name.clone(),
                start: s.start,
                end: s.end,
                executable: s.executable,
            })
            .collect();
        // Заглушка несчитанного чанка — на языке интерфейса; виджет сам
        // ставит перед ней `; `.
        let pending = format!("… {}", self.locale().t(Key::StateComputing));
        self.docs.insert(image_id, ListingDoc::new(sections, pending));
    }

    /// Запросить у воркера чанки, которых ещё не просили (с именами и
    /// комментариями образа).
    pub(crate) fn request_chunks(&mut self, image_id: u64, keys: &[u64]) {
        // D3: воркер держит слот сразу после `Msg::Opened` (до конца discovery);
        // ранее ждали финального `Msg::Functions`, и `computing` висел
        // минутами на упакованных образах.
        if !self.analysis_unlocked.contains(&image_id) || !self.view.is_slot_open(image_id) {
            return;
        }
        let generation = self.docs.get(&image_id).map_or(0, ListingDoc::generation);
        // UI-V-12: сначала — что ещё не просили; пока чанки в пути, кадр не
        // собирает ни имён, ни комментариев. RV-H H4 (16): упавший чанк того
        // же поколения ждёт своей паузы.
        let now = Instant::now();
        let mut fresh: Vec<u64> = Vec::new();
        for &k in keys {
            if let Some(f) = self.chunk_failures.get(&(image_id, k))
                && f.generation == generation
                && now < f.retry_at
            {
                let at = self.chunk_retry_wake.map_or(f.retry_at, |w| w.min(f.retry_at));
                self.chunk_retry_wake = Some(at);
                continue;
            }
            if self.doc_requested.insert((image_id, k)) {
                fresh.push(k);
            }
        }
        if fresh.is_empty() {
            return;
        }
        let names = self.names_arc(image_id);
        let comments = self.view.comments_of(image_id);
        for key in fresh {
            self.chunk_jobs += 1;
            self.send_job(Job::ListingChunk {
                image_id,
                key,
                names: Arc::clone(&names),
                comments: Arc::clone(&comments),
                generation,
            });
        }
    }

    /// Открыть диалог имени для текущей функции.
    fn begin_rename(&mut self) {
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        let Some(row) = self.view.current_row() else {
            return;
        };
        self.rename = Some(RenameState { image_id, rva: row.rva, text: row.name.clone() });
    }

    /// Применить имя из диалога (см. [`Self::apply_rename`]).
    fn commit_rename(&mut self) {
        let Some(state) = self.rename.take() else {
            return;
        };
        let name = state.text.trim().to_string();
        if name.is_empty() {
            return;
        }
        self.apply_rename(state.image_id, state.rva, name);
    }

    /// B9b «Make function here» (P в IDA): пометить `addr` как начало
    /// функции. Оптимистично: сразу добавляем FunctionRow в
    /// `view.functions`, чтобы пользователь видел строку в таблице
    /// Функций и мог кликнуть — CFG соберётся через `Function::new(...)`
    /// без ожидания полного re-discovery. Далее в фоне worker пишет
    /// seed в `.vectre` (`Job::MakeFunction`); при неудаче
    /// `Msg::UserFunctionAdded { Err }` откатит строку и покажет toast.
    ///
    /// Отказы (без toast'а действия, только тихо в лог):
    /// - Образ не в проекте (проекта нет или вкладка scratch, RV-H H3) →
    ///   toast `MakeFunctionNoProject` (seed персистится в `.vectre`; без
    ///   проекта — не место сохранять).
    /// - Адрес не в исполняемой секции → toast `MakeFunctionNotCode`.
    /// - Строка с таким `addr` уже есть → тихий debug (P дважды на
    ///   одном месте — no-op).
    pub(crate) fn make_function_here(&mut self, image_id: u64, addr: u64) {
        let Some(project) = self.annotation_project(image_id) else {
            let loc = self.locale();
            self.toasts.push_info(loc.t(Key::MakeFunctionNoProject));
            return;
        };
        // Проверка исполняемости — через кэш sample_sections
        // (`ProbeSample` уже прошёл, если вкладка открыта).
        let executable = self.sample_sections.get(&image_id).is_some_and(|secs| {
            secs.iter().any(|s| s.executable && (s.start..s.end).contains(&addr))
        });
        if !executable {
            let loc = self.locale();
            self.toasts.push_info(loc.t(Key::MakeFunctionNotCode));
            return;
        }
        let _ = self.write_user_function(project, image_id, addr, false);
    }

    /// Запись «Сделать функцией» — общий путь пользователя (P) и агента
    /// (MG-4, `make_function`): оптимистичная строка, seed писателю
    /// (`Job::MakeFunction` с номером правки), всё множество seed'ов —
    /// живому слоту. Строка с этим адресом уже есть — пользователю ничего
    /// (P дважды — no-op), агенту (`always`) seed пишется всё равно: у
    /// отдельного сервера `make_function` найденной обходом функции — новый
    /// seed. Возвращает номер правки, если задание ушло писателю, и `rev`
    /// множества seed'ов, ушедшего живому слоту.
    pub(crate) fn write_user_function(
        &mut self,
        project: PathBuf,
        image_id: u64,
        addr: u64,
        always: bool,
    ) -> Option<(u64, Option<u64>)> {
        let base = self.view.image_base(image_id)?;
        let rva = crate::view::rva_of(addr, base);
        let row_added = self.view.add_user_function_row(image_id, addr);
        if row_added {
            // Новое имя `sub_ADDR`: листинг (и вызовы этого адреса в других
            // чанках) пересобирается; чанк под адресом просится сразу (UI-V-10).
            self.names_changed(image_id);
            self.refresh_chunk(image_id, ListingDoc::chunk_key(addr));
        } else if !always {
            tracing::debug!(image_id, addr, "make function: row already present");
            return None;
        }
        let ticket = self.next_ticket();
        self.send_job(Job::MakeFunction { project, image_id, rva, ticket });
        // MG-1: и живому слоту — без переоткрытия образа (барьер записи пула;
        // discovery идёт — seed ждёт её конца).
        self.project_seeds.entry(image_id).or_default().insert(rva);
        self.unacked_seeds.push(UnackedSeed { ticket, image_id, rva, row_added });
        let rev = self.push_seeds(image_id);
        Some((ticket, rev))
    }

    /// Rollback оптимистичного `add_user_function_row` — вызывается из
    /// `Msg::UserFunctionAdded { Err }`.
    fn rollback_user_function(&mut self, image_id: u64, rva: u64) {
        let Some(base) = self.view.image_base(image_id) else { return };
        let addr = crate::view::va_of(rva, base);
        if self.view.remove_user_function_row(image_id, addr) {
            self.names_changed(image_id);
            self.refresh_chunk(image_id, ListingDoc::chunk_key(addr));
        }
    }

    /// Проект, в который пишутся аннотации образа: открытый проект, если
    /// образ — его (RV-H H3, находка 8). Вкладка scratch живёт рядом с
    /// проектом, но в нём её нет: её имена и комментарии — только в
    /// памяти сессии, `.vectre` о них не знает (раньше они уходили туда под
    /// фиктивным id и оставались сиротами).
    pub(crate) fn annotation_project(&self, image_id: u64) -> Option<PathBuf> {
        if is_scratch(image_id) {
            return None;
        }
        self.view.project_path().map(Path::to_path_buf)
    }

    /// Новое имя функции — из диалога F2 или `N` в листинге: строка и
    /// overlay; всё, что показывает имена, — заново (версия имён, RV-H H3);
    /// образ проекта — в `.vectre` через воркер, scratch — только в сессии.
    pub(crate) fn apply_rename(&mut self, image_id: u64, rva: u64, name: String) {
        if self.view.row_index(image_id, rva).is_none() {
            return;
        }
        let _ = self.write_rename(image_id, rva, name);
    }

    /// Запись имени функции — общий путь пользователя (F2, `N`) и агента
    /// (MG-4, `rename`): overlay и строка вида, версия имён, образ проекта —
    /// писателю с номером правки (его и возвращает), scratch — только в
    /// сессии. Пустое `name` снимает overlay (агент; у пользователя пустое
    /// имя не доходит). Строки может ещё не быть — overlay ляжет на неё.
    pub(crate) fn write_rename(&mut self, image_id: u64, rva: u64, name: String) -> Option<u64> {
        let name = name.trim().to_owned();
        // Имя сменилось — версия имён образа выросла (снимки, перекрёстки, C
        // перепечатываются), чанки листинга пересобираются.
        if self.view.set_function_name(image_id, rva, &name) {
            self.names_changed(image_id);
        }
        match self.annotation_project(image_id) {
            Some(project) => {
                let ticket = self.next_ticket();
                self.unacked_renames.push(Unacked { ticket, image_id, rva, text: name.clone() });
                self.send_job(Job::RenameFunction { project, image_id, rva, name, ticket });
                Some(ticket)
            }
            None => {
                self.view.set_status(Some(crate::view::ViewStatus::RenameSessionOnly));
                None
            }
        }
    }

    /// Запись комментария — общий путь листинга и агента (MG-4,
    /// `set_comment`): вид (строка чанка — сразу), образ проекта — писателю с
    /// номером правки (его и возвращает), scratch — только в сессии. Пустой
    /// `text` снимает комментарий. Вид не изменился — писателю ничего, если
    /// не `always` (агент: у отдельного сервера каждая запись — строка
    /// журнала проекта).
    pub(crate) fn apply_comment(
        &mut self,
        image_id: u64,
        addr: u64,
        text: &str,
        always: bool,
    ) -> Option<u64> {
        let text = text.trim().to_owned();
        if self.view.set_comment(image_id, addr, &text) {
            // Комментарий применён in-memory; в чанке документа — тоже, с
            // немедленным бампом `version()`, иначе кэш строк виджета покажет
            // старый текст до прихода нового чанка.
            if let Some(doc) = self.docs.get_mut(&image_id) {
                doc.patch_line_comment(addr, &text);
            }
            self.refresh_chunk(image_id, ListingDoc::chunk_key(addr));
        } else if !always {
            return None;
        }
        // B9a: сохраняем в проект, если образ — его (scratch — только в
        // сессии, RV-H H3). Ключ — из VA и базы образа.
        let project = self.annotation_project(image_id)?;
        let base = self.view.image_base(image_id)?;
        let rva = crate::view::rva_of(addr, base);
        let ticket = self.next_ticket();
        self.unacked_comments.push(Unacked { ticket, image_id, rva, text: text.clone() });
        self.send_job(Job::SetComment { project, image_id, rva, text, ticket });
        Some(ticket)
    }

    fn show_rename(&mut self, ui: &mut Ui) {
        if self.rename.is_none() {
            return;
        }
        let loc = self.locale();
        let ctx = ui.ctx().clone();
        let Some(state) = self.rename.as_mut() else {
            return;
        };
        let mut apply = false;
        let mut cancel = false;
        // UIFIX-1: окно имени — не модалка, его Enter / Esc читаются из
        // общего ввода, и рисуется оно раньше подтверждений. Пока сверху
        // модалка (выход, закрытие вкладки, пауза), её Enter / Esc — её:
        // прежде Esc в подтверждении выхода заодно бросал набранное имя, а
        // Enter — применял его. И фокус окно в это время себе не тянет.
        let blocked = egui_modal::is_blocking(&ctx);
        let (enter, esc) = if blocked {
            (false, false)
        } else {
            ctx.input(|i| (i.key_pressed(egui::Key::Enter), i.key_pressed(egui::Key::Escape)))
        };
        // Диалог живёт в `Option<RenameState>`, флага нет: крестик окна
        // опускает локальный `open`, и это — отмена.
        let mut open = true;
        tool_window("vect_rename_v1", loc.t(Key::RenameTitle), ICON_EDIT, &mut open, RENAME_WINDOW)
            .show(&ctx, |ui| {
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut state.text)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
                if !blocked && !edit.has_focus() && !edit.lost_focus() {
                    edit.request_focus();
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(loc.t(Key::RenameHint)).size(10.5).color(muted()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(loc.t(Key::RenameApply)).clicked() {
                            apply = true;
                        }
                        if ui.button(loc.t(Key::RenameCancel)).clicked() {
                            cancel = true;
                        }
                    });
                });
            });
        if enter {
            apply = true;
        }
        if esc || !open {
            cancel = true;
        }
        if apply {
            self.commit_rename();
        } else if cancel {
            self.rename = None;
        }
    }

    /// Листинг едет к текущей функции (клик в «Функциях», перекрёстки,
    /// история ◀ ▶).
    fn focus_current_function(&mut self) {
        if let Some(addr) = self.view.current_row().map(|r| r.addr) {
            self.listing_goto(addr);
        }
    }

    /// Explicit "Save now" — write the current tab's function index to the
    /// open project. Comments and renames already persist through the
    /// journal as the operator makes them; this call is for the function
    /// index, which normally lands only when an autoanalyze pass finishes.
    /// Surfaces a toast so the operator sees what actually happened —
    /// silent success is worse than a warn, and this button is the one an
    /// operator hits when they are worried something did not save.
    fn save_now(&mut self) {
        let loc = self.locale();
        let Some(id) = self.view.current_tab() else {
            return;
        };
        if self.view.project_path().is_none() {
            self.toasts.push_warn(loc.t(Key::SaveNoProject));
            return;
        }
        if !self.view.functions_final(id) {
            self.toasts.push_warn(loc.t(Key::SaveNotReady));
            return;
        }
        // UI-C-10: «сохранено» — по ответу писателя, не по нажатию.
        if self.persist_function_index(id) {
            self.save_now_pending.insert(id);
        } else if self.index_incomplete.contains(&id) {
            // Молча ничего не сделать на явное «Сохранить» нельзя.
            let why = loc.t(Key::SaveBlockedSeeds);
            self.toasts.push_warn(loc.t(Key::IndexNotSaved).replace("{err}", why));
        }
    }

    /// Trigger a background reload of the project overlay (names +
    /// comments). Cheap: two redb reads on the worker thread; the UI
    /// applies the result in [`Msg::ProjectOverlayReloaded`] without
    /// touching open tabs or snapshots.
    fn reload_project_overlay(&mut self) {
        let loc = self.locale();
        let Some(path) = self.view.project_path().map(Path::to_path_buf) else {
            self.toasts.push_warn(loc.t(Key::ReloadNoProject));
            return;
        };
        self.manual_reload = true;
        self.send_job(Job::ReloadProjectOverlay { project: path });
    }

    /// Live-watcher `.vectre` файла: заводит `ProjectWatcher` и
    /// подключает его debounced-callback к воркеру. Callback шлёт
    /// `Job::ReloadProjectOverlay` из notify-потока — тем же путём,
    /// что и Ctrl+R / кнопка «reload»; UI-thread не трогается.
    ///
    /// Отказ `notify::start` (WSL без inotify, права fs, «не тот»
    /// backend) — молчаливый: `project_watcher` останется `None`,
    /// user всё ещё может нажать Ctrl+R. Ошибка идёт в `tracing::warn!`
    /// — не toast: watcher — фонa, а не действие пользователя.
    fn spawn_project_watcher(&mut self, path: PathBuf) {
        let sender = self.worker.sender();
        let watch_path = path.clone();
        // Клонируем path в замыкание — при каждом debounced-callback
        // отправляем свежую копию (Job::ReloadProjectOverlay владеет
        // PathBuf). `move ||` держит sender + path Arc-подобно
        // (WorkerSender это Clone-обёртка над Arc<JobInbox>).
        //
        // UI-C-9: событие о файле, который ровно такой, каким его оставил
        // наш писатель, — эхо собственной записи: перечитывать нечего.
        let on_change = move || {
            if sender.is_own_echo(&watch_path) {
                tracing::debug!(path = %watch_path.display(), "own write echo — no reload");
                return;
            }
            sender.send(Job::ReloadProjectOverlay { project: watch_path.clone() });
        };
        match crate::watcher::ProjectWatcher::start(path.clone(), on_change) {
            Ok(w) => {
                tracing::debug!(path = %path.display(), "project file watcher armed");
                self.project_watcher = Some(w);
            }
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    %err,
                    "project file watcher unavailable — Ctrl+R reload still works"
                );
                self.project_watcher = None;
            }
        }
    }

    /// Поставить индекс функций образа в очередь писателя проекта.
    /// `false` — сохранять нечего или нельзя (нет проекта, scratch, список
    /// не готов, seed'ы не прочитались). UI-C-10: вкладка остаётся
    /// «грязной» до `Ok` писателя; ошибка оставляет её грязной и тостится.
    fn persist_function_index(&mut self, image_id: u64) -> bool {
        let Some(project) = self.view.project_path().map(Path::to_path_buf) else {
            return false;
        };
        if is_scratch(image_id) {
            return false;
        }
        if self.index_incomplete.contains(&image_id) {
            tracing::warn!(image_id, "function index not saved: user seeds were not read");
            return false;
        }
        let Some(LoadState::Ready(rows)) = self.view.functions_of(image_id) else {
            return false;
        };
        let Some(img) = self.view.images().iter().find(|i| i.image_id == image_id) else {
            return false;
        };
        let entry = self.view.entry_of(image_id);
        // P7.4: без отпечатка фактов (слот не открывался в этой сессии)
        // индекс не сохраняем — прочитать его всё равно было бы нечем сверить.
        let Some(facts) = self.index_facts.get(&image_id).filter(|f| !f.is_empty()).cloned() else {
            return false;
        };
        // RV-D 16: штамп — с момента анализа; без него индекс не сохраняем
        // (сохранённый с отпечатком «сейчас» мог бы описывать другой файл).
        let Some(mut source) = self.index_sources.get(&image_id).cloned() else {
            return false;
        };
        // Хеш образа сверен с записью проекта при том же размере/mtime, что
        // и при анализе: байты анализа — те, что в записи.
        if self.verified_files.get(&image_id) == Some(&source.file()) {
            source = source.with_content(img.sha256);
        }
        let index = FunctionIndex {
            facts,
            bits: img.bits,
            base: img.base,
            entry,
            rows: rows
                .iter()
                .map(|r| FunctionIndexRow { rva: r.rva, addr: r.addr, name: r.name.clone() })
                .collect(),
        };
        // Prefer entry from image meta if we stored it — bits/base already on ImageTab.
        self.send_job(Job::PersistFunctionIndex { project, image_id, index, source });
        true
    }

    fn maybe_autosave_after_autoanalyze(&mut self, image_id: u64) {
        let Some(state) = self.autoanalyze.get_mut(&image_id) else {
            return;
        };
        if !state.autosave || !state.queue.is_empty() {
            return;
        }
        state.autosave = false;
        if self.settings.application.autosave_functions_after_autoanalyze {
            let _ = self.persist_function_index(image_id);
        }
    }

    /// Разрядность для ширины VA в таблицах (8 или 16 hex-цифр): из вкладки
    /// образа — её заполняет проба, затем загрузка функций; пока она
    /// неизвестна — по самому дальнему адресу сегментов и функций (за
    /// `u32::MAX` → 64, иначе 32), а не «64 по умолчанию»: иначе «Старт»
    /// x86-образа печатал 16 цифр во время загрузки и 8 после неё.
    pub(crate) fn va_bits(&self) -> u32 {
        let known = self.view.current_image().map(|i| i.bits).filter(|b| matches!(b, 32 | 64));
        if let Some(bits) = known {
            return bits;
        }
        // RV-H H4 (31): строки отсортированы по адресу — дальняя последняя;
        // дальний конец секций — один проход на образ и список секций.
        let far_section = self.view.current_tab().map_or(0, |id| {
            let Some(list) = self.sample_sections.get(&id) else { return 0 };
            let key = sections_key(id, list);
            if let Some((k, far)) = self.far_section.get()
                && k == key
            {
                return far;
            }
            #[cfg(test)]
            self.far_section_scans.set(self.far_section_scans.get() + 1);
            let far = list.iter().map(|s| s.end).max().unwrap_or(0);
            self.far_section.set(Some((key, far)));
            far
        });
        let far_function = match self.view.current_functions() {
            Some(LoadState::Ready(rows)) => rows.last().map_or(0, |r| r.addr),
            _ => 0,
        };
        if far_section.max(far_function) > u64::from(u32::MAX) { 64 } else { 32 }
    }

    /// Сколько функций образа имеют снимок Ready (light или full) — счёт
    /// вида, который ведётся по ходу (RV-H H4 (14)).
    fn analyzed_count(&self, image_id: u64) -> usize {
        self.view.analyzed_count(image_id)
    }

    /// Тело блока «Функции» (заголовок рисует блок): состояние одной строкой
    /// — или поиск и таблица Имя | Старт до низа блока.
    fn functions(&mut self, ui: &mut Ui) {
        let loc = self.locale();
        let filter = crate::vtable::normalize_filter(&self.function_filter);
        let current_rva = self.view.current_rva();
        // Ширина VA — по разрядности образа: 8 hex-цифр у x86, 16 у x64.
        let bits = self.va_bits();
        let mut events = None;
        // Строки идут вместе с id вкладки: карта хранит их на каждый образ, а
        // состояние таблицы — по образу текущей вкладки.
        match self.view.current_functions_with_id() {
            None if !self.sample_analysis_open(self.view.current_tab()) => {
                pane_state_line(ui, loc.t(Key::SampleLockedHint), muted());
            }
            None | Some((_, LoadState::Loading)) => {
                // Воркер шлёт полный путь образа — в одну строку влезает
                // только имя файла. Ход загрузки — у состояния этого образа.
                let detail = self
                    .view
                    .current_tab()
                    .and_then(|id| self.image_analysis.get(&id))
                    .and_then(|s| s.current.as_ref())
                    .map(|c| loading_line(&c.detail).to_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| loc.t(Key::FunctionsLoading).to_owned());
                pane_state_line(ui, detail, muted());
            }
            Some((_, LoadState::Failed(err))) => {
                pane_state_line(ui, err, danger());
            }
            Some((image_id, LoadState::Ready(rows))) => {
                let total = rows.len();
                let rows_version = self.view.functions_version(image_id);
                let tables = self.tables.entry(image_id).or_default();
                // Фильтр — виджету; индекс он пересобирает только по смене
                // ключа (версия строк, фильтр, сортировка). Смена
                // фильтра снимает отметку синхронизации: отфильтрованную
                // функцию `scroll_to_row` не находит, и после снятия фильтра
                // таблица должна снова подъехать к ней.
                if tables.functions.filter() != filter {
                    tables.functions.set_filter(&filter);
                    tables.synced_rva = None;
                }
                // UI-V-17: «N из M» — индекс самого виджета
                // (`TableState::filtered_len`): тот же фильтр, та же сортировка,
                // те же `rows`/версия/колонки, что уйдут в `virtual_table` этого
                // кадра, поэтому второго прохода по строкам нет (и O(1) при
                // неизменном ключе), и нет кадра «пусто» после смены фильтра.
                let cols = crate::vtable::function_columns(loc, bits);
                let shown = tables.functions.filtered_len(rows, rows_version, &cols);
                // Поиск — над таблицей: таблица забирает всю высоту блока.
                // `shown / total` — только подсказкой поля при активном фильтре.
                let field = crate::vtable::filter_bar(
                    ui,
                    loc.t(Key::FunctionsFilterHint),
                    &mut self.function_filter,
                );
                if !filter.is_empty() {
                    field.on_hover_text(format!("{shown} / {total}"));
                }
                // Выделение таблицы — за выбранной функцией (листинг,
                // навигатор, поиск): подводится при смене, не каждый кадр.
                if tables.synced_rva != current_rva {
                    if let Some(idx) =
                        current_rva.and_then(|rva| rows.iter().position(|r| r.rva == rva))
                    {
                        tables.functions.replace_selection([idx]);
                        tables.functions.scroll_to_row(idx);
                    }
                    tables.synced_rva = current_rva;
                }
                if shown == 0 {
                    pane_state_line(ui, loc.t(Key::StateEmpty), muted());
                } else {
                    // Имя | Старт (ни сегмента, ни длины — решения владельца,
                    // A8 и A11). Ключ индекса — версия списка: снимки её не
                    // трогают, и автоанализ таблицу не пересортировывает.
                    let theme = crate::theme::table_theme();
                    events = Some((
                        image_id,
                        virtual_table(
                            ui,
                            egui::Id::new(("functions", image_id)),
                            rows,
                            rows_version,
                            &cols,
                            &crate::vtable::table_config(),
                            &theme,
                            &mut tables.functions,
                        ),
                    ));
                }
            }
        }
        if let Some((image_id, events)) = events {
            self.handle_function_events(image_id, &events);
        }
    }

    /// `(rva, addr)` строки `idx` (исходный порядок) списка функций образа.
    fn function_at(&self, image_id: u64, idx: usize) -> Option<(u64, u64)> {
        match self.view.functions_of(image_id)? {
            LoadState::Ready(rows) => rows.get(idx).map(|r| (r.rva, r.addr)),
            _ => None,
        }
    }

    /// Клик, Enter или двойной клик по строке Функций: функция выбирается,
    /// позиция листинга встаёт на её старт (как в [`Self::jump_to_section`] —
    /// иначе после клика по сегменту данных и повторного клика по той же
    /// функции Сегменты показывали бы старый сегмент); двойной клик —
    /// переименование, остальное — переход листинга. Виджет строку уже
    /// выделил: отмечаем выбор подведённым, чтобы кадр не прокручивал
    /// таблицу к ней.
    fn handle_function_events(&mut self, image_id: u64, events: &TableEvents) {
        let row = events.double_clicked.or(events.clicked).or(events.activated);
        let Some((rva, addr)) = row.and_then(|i| self.function_at(image_id, i)) else {
            return;
        };
        self.view.select_function(rva);
        self.view.select_listing(addr);
        if let Some(tables) = self.tables.get_mut(&image_id) {
            tables.synced_rva = Some(rva);
        }
        if events.double_clicked.is_some() {
            self.begin_rename();
        } else {
            self.focus_current_function();
        }
    }

    fn workspace(&mut self, ui: &mut Ui) {
        // Вкладки, навигатор и чипы — в `analysis_shell`, на всю ширину.
        // Errors/warnings surface as 5s toasts + Console, not a sticky banner.

        let image_id = self.view.current_tab();
        if let Some(id) = image_id {
            self.ensure_doc(id);
            // Накопленный внешний переход — виджету, до отрисовки кадра.
            self.take_pending_goto(id);
        }
        let locale = self.locale();
        let analysis_open = self.sample_analysis_open(image_id);
        let show_pane_header = !tiles::is_single_leaf(&self.tiles);
        let progress = image_id
            .and_then(|id| self.aa_progress(id))
            .map(|(done, total)| (done as u64, total as u64));
        let functions: &[FunctionRow] = match image_id.and_then(|id| self.view.functions_of(id)) {
            Some(LoadState::Ready(rows)) => rows,
            _ => &[],
        };
        // Каждая панель тянет своё состояние из `ImageTables`; три поля
        // структуры разделяются одним split-borrow, компилятор проверит
        // непересечение.
        let va_bits = self.va_bits() as u8;
        let (listing, cfg_graph, cfg_config, cfg_graph_cache) = match image_id {
            Some(id) => {
                let t = self.tables.entry(id).or_default();
                (
                    Some(&mut t.listing),
                    Some(&mut t.cfg_graph),
                    Some(&mut t.cfg_config),
                    Some(&mut t.cfg_graph_cache),
                )
            }
            None => (None, None, None, None),
        };
        let mut behavior = PaneBehavior {
            view: &self.view,
            locale,
            analysis_open,
            click_graph: None,
            show_pane_header,
            image_id,
            doc: image_id.and_then(|id| self.docs.get(&id)),
            functions,
            progress,
            xrefs: image_id.and_then(|id| self.xrefs.get(&id)),
            data_names: image_id.and_then(|id| self.view.data_names_of(id)),
            agent_marks: image_id.and_then(|id| self.view.agent_highlight(id)),
            listing,
            cfg_graph,
            cfg_config,
            cfg_graph_cache,
            va_bits,
            listing_out: None,
        };
        self.tiles.ui(&mut behavior, ui);
        let click_g = behavior.click_graph;
        let listing_out = behavior.listing_out.take();
        drop(behavior);
        if let Some(id) = image_id
            && let Some(out) = listing_out
        {
            self.on_listing_frame(id, out);
        }
        if let Some(at) = self.chunk_retry_wake.take() {
            ui.ctx().request_repaint_after(at.saturating_duration_since(Instant::now()));
        }
        self.note_tiles_change(ui);
        if let Some(start) = click_g {
            self.view.select_graph_block(start);
            self.listing_goto(start);
        }
    }

    /// Полоска инструментов по макету: под навигатором, на всю ширину,
    /// текстовые чипы. Сначала стрелки навигации, в конце — пауза автоанализа.
    fn paint_tools_strip(&mut self, ui: &mut Ui) {
        // Enable whenever a sample tab is open — not only when a .vectre project
        // path exists (scratch / single-file sessions still need Graph/Hex/Xrefs).
        let enabled = self.view.current_tab().is_some();
        let loc = self.locale();
        crate::shell::chrome_row(ui, |ui| {
            // Ряд ровно в высоту чипа: над и под ним — поля `chrome_row` (по
            // 4 px), все чипы и иконки одной высоты стоят по его центру.
            let row = egui::vec2(ui.available_width(), crate::shell::CHIP_H);
            let layout = egui::Layout::left_to_right(egui::Align::Center);
            ui.allocate_ui_with_layout(row, layout, |ui| {
                ui.set_height(crate::shell::CHIP_H);
                ui.spacing_mut().item_spacing.x = 6.0;
                if crate::shell::tool_chip_icon(
                    ui,
                    egui_material_icons::icons::ICON_ARROW_BACK,
                    false,
                    enabled && self.view.can_nav_back(),
                    &format!("{} (Alt+←)", loc.t(Key::NavBack)),
                ) && self.view.nav_back()
                {
                    self.focus_current_function();
                }
                if crate::shell::tool_chip_icon(
                    ui,
                    egui_material_icons::icons::ICON_ARROW_FORWARD,
                    false,
                    enabled && self.view.can_nav_forward(),
                    &format!("{} (Alt+→)", loc.t(Key::NavForward)),
                ) && self.view.nav_forward()
                {
                    self.focus_current_function();
                }
                ui.add_space(6.0);

                if crate::shell::tool_chip(
                    ui,
                    loc.t(Key::PaneGraph),
                    self.graph_open,
                    enabled,
                    "F3",
                ) {
                    self.graph_open = !self.graph_open;
                }
                if crate::shell::tool_chip(ui, loc.t(Key::PaneC), self.c_open, enabled, "F6") {
                    self.c_open = !self.c_open;
                }
                if crate::shell::tool_chip(ui, loc.t(Key::PaneHex), self.hex_open, enabled, "F4") {
                    self.hex_open = !self.hex_open;
                }
                if crate::shell::tool_chip(
                    ui,
                    loc.t(Key::AnalysisPhaseXrefs),
                    self.xrefs_open,
                    enabled,
                    "F5",
                ) {
                    self.xrefs_open = !self.xrefs_open;
                }
                if crate::shell::tool_chip(
                    ui,
                    loc.t(Key::PaneImports),
                    self.imports_open,
                    enabled,
                    "",
                ) {
                    self.imports_open = !self.imports_open;
                }
                if crate::shell::tool_chip(
                    ui,
                    loc.t(Key::PaneExports),
                    self.exports_open,
                    enabled,
                    "",
                ) {
                    self.exports_open = !self.exports_open;
                }
                if crate::shell::tool_chip(
                    ui,
                    loc.t(Key::PaneLocalTypes),
                    self.types_open,
                    enabled,
                    "",
                ) {
                    self.types_open = !self.types_open;
                }
                // STR-UI: окно строк текущего образца (своё у каждой вкладки).
                let strings_open =
                    self.view.current_tab().is_some_and(|id| self.strings_window_open(id));
                if crate::shell::tool_chip(
                    ui,
                    loc.t(Key::PaneStrings),
                    strings_open,
                    enabled,
                    loc.t(Key::StringsToolTip),
                ) {
                    self.open_strings_window();
                }
                // Debug: активен только для минидампа (DumpMeta есть).
                // Для PE chip приглушён — эти поля пустые.
                let debug_enabled = enabled
                    && self.view.current_tab().is_some_and(|id| self.dump_meta.contains_key(&id));
                if crate::shell::tool_chip(
                    ui,
                    loc.t(Key::PaneDebug),
                    self.debug_open,
                    debug_enabled,
                    "",
                ) {
                    self.debug_open = !self.debug_open;
                }

                // Пауза/продолжить автоанализ текущей вкладки — справа,
                // только пока он идёт; у других вкладок — своя пауза.
                // STR-UI: идущий — кнопка жёлтая, пауза — по подтверждению;
                // на паузе — «включена» (акцент), продолжить — сразу.
                // Рядом с ней — явная кнопка "Сохранить" (и Ctrl+S), чтобы
                // журнал переименований/комментариев принудительно ушёл в
                // `.vectre` даже если автосохранение выключено или мы ещё
                // не дошли до конца autoanalyze.
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let current = self.view.current_tab();
                    let aa_active = current.is_some_and(|id| self.aa_active(id));
                    let paused =
                        current.and_then(|id| self.autoanalyze.get(&id)).is_some_and(|s| s.paused);
                    let (icon, tip) = if paused {
                        (egui_material_icons::icons::ICON_PLAY_ARROW, loc.t(Key::AutoanalyzeResume))
                    } else {
                        (egui_material_icons::icons::ICON_PAUSE, loc.t(Key::AutoanalyzePause))
                    };
                    let tone = if paused {
                        crate::shell::ChipTone::On
                    } else if aa_active {
                        crate::shell::ChipTone::Warning
                    } else {
                        crate::shell::ChipTone::Plain
                    };
                    if crate::shell::tool_chip_icon_tone(ui, icon, tone, enabled && aa_active, tip)
                        .clicked()
                        && let Some(id) = current
                    {
                        self.on_pause_chip(id);
                    }
                    // UIFIX-1: автоанализ, который ещё не запускался, —
                    // рядом с «Паузой» (та работает, пока он идёт).
                    self.paint_aa_start_chip(ui, loc);
                    // Explicit Save — active whenever a project is open;
                    // green while the current tab has something it writes.
                    let save_active =
                        enabled && self.view.project_path().is_some() && current.is_some();
                    let dirty = current.is_some_and(|id| self.has_unsaved(id));
                    let save_tip = if self.view.project_path().is_none() {
                        loc.t(Key::SaveNoProject)
                    } else if dirty {
                        loc.t(Key::SaveHasUnsaved)
                    } else {
                        loc.t(Key::SaveNow)
                    };
                    let save_tone = if dirty {
                        crate::shell::ChipTone::Success
                    } else {
                        crate::shell::ChipTone::Plain
                    };
                    if crate::shell::tool_chip_icon_tone(
                        ui,
                        egui_material_icons::icons::ICON_SAVE,
                        save_tone,
                        save_active,
                        save_tip,
                    )
                    .clicked()
                    {
                        self.save_now();
                    }
                    // Explicit Reload — picks up changes another writer
                    // (an MCP tool in a separate process) made to the
                    // project's names and comments while this UI was open.
                    let reload_active = enabled && self.view.project_path().is_some();
                    let reload_tip = if self.view.project_path().is_some() {
                        loc.t(Key::ReloadFromDisk)
                    } else {
                        loc.t(Key::ReloadNoProject)
                    };
                    if crate::shell::tool_chip_icon(
                        ui,
                        egui_material_icons::icons::ICON_REFRESH,
                        false,
                        reload_active,
                        reload_tip,
                    ) {
                        self.reload_project_overlay();
                    }
                    // Поиск — то же, что Ctrl+F: открыть окно поиска.
                    if crate::shell::tool_chip_icon(
                        ui,
                        ICON_SEARCH,
                        self.search_open,
                        true,
                        loc.t(Key::SearchButtonTip),
                    ) {
                        self.search_open = true;
                    }
                });
            });
        });
    }

    fn paint_ida_strip(&mut self, ui: &mut Ui) {
        let tokens = &vect_theme::NXT_DARK;
        let locale = self.locale();
        let mut click_addr: Option<u64> = None;
        let width = crate::analysis::nav_inner_width(ui.available_width());
        // Отметка навигатора — верхняя видимая строка листинга; пока листинга
        // нет — начало текущей функции.
        let current = self
            .view
            .current_tab()
            .and_then(|id| self.listing_top_addr(id))
            .or_else(|| self.view.current_row().map(|r| r.addr));
        let nav = match (self.view.current_tab(), self.view.current_functions()) {
            (Some(image_id), Some(LoadState::Ready(rows))) if !rows.is_empty() => {
                // Секции — из пробы образа; без неё одна полоса по диапазону
                // функций (строки отсортированы по адресу). RV-H H4 (13):
                // копируются только при пересборке — ключ несёт их отпечаток.
                let probed = self.sample_sections.get(&image_id).filter(|l| !l.is_empty());
                let (lo, hi) = (
                    rows.first().map_or(0, |r| r.addr),
                    rows.last().map_or(0, |r| r.addr.saturating_add(16)),
                );
                let fingerprint = match probed {
                    Some(list) => crate::navmap::sections_fingerprint(
                        list.len(),
                        list[0].start,
                        list[list.len() - 1].end,
                    ),
                    None => crate::navmap::sections_fingerprint(0, lo, hi),
                };
                let sections = || -> Vec<NavSection> {
                    match probed {
                        Some(list) => list
                            .iter()
                            .map(|s| NavSection {
                                name: s.name.clone(),
                                start: s.start,
                                end: s.end,
                            })
                            .collect(),
                        None => vec![NavSection { name: String::new(), start: lo, end: hi }],
                    }
                };
                // UI-V-7: версия карты **этого** образа (автоанализ фоновой
                // вкладки навигатор не трогает), пересборка — не чаще 4 Гц.
                let key = NavKey {
                    image_id,
                    width,
                    version: self.view.image_map_version(image_id),
                    sections: fingerprint,
                };
                let view = &self.view;
                let (entry, retry) = self.nav_cache.get_or_build_throttled(
                    key,
                    &sections,
                    crate::navmap::NAV_REBUILD_MIN,
                    &mut |map| {
                        // Base pass: worst function status per column. Читаем
                        // nav_status_of (D2-B4, LRU 2026-09-23), а не сам
                        // snapshot — тот может быть эвиктнут; nav_status
                        // переживает LRU и хранит `suspicious_kinds`
                        // (маска Stage G: OpaquePredicate / Flattening /
                        // VmDispatcher / IndirectUnresolved / Overlapping /
                        // SelfModifying — навигатор красит Suspicious при
                        // любом ненулевом бите).
                        let statuses = map.column_statuses(rows.iter().map(|r| {
                            let status = match view.nav_status_of(image_id, r.rva) {
                                None => crate::analysis::MapStatus::Unknown,
                                Some(bits) => match bits.kind {
                                    crate::view::NavStatusKind::Loading => {
                                        crate::analysis::MapStatus::Loading
                                    }
                                    crate::view::NavStatusKind::Failed => {
                                        crate::analysis::MapStatus::Failed
                                    }
                                    crate::view::NavStatusKind::Ready => {
                                        if bits.suspicious_kinds != 0 {
                                            crate::analysis::MapStatus::Suspicious
                                        } else {
                                            crate::analysis::MapStatus::Ready
                                        }
                                    }
                                },
                            };
                            (r.addr, status)
                        }));
                        // Параллельный пас: OR масок suspicious_kinds по каждой
                        // колонке. Только Ready-nav_status → накапливаем;
                        // статусы других родов маску не читают (Failed / Loading
                        // говорят сами за себя).
                        let mut suspicious_kinds: Vec<u8> = vec![0; statuses.len()];
                        for r in rows {
                            if let Some(bits) = view.nav_status_of(image_id, r.rva)
                                && matches!(bits.kind, crate::view::NavStatusKind::Ready)
                                && bits.suspicious_kinds != 0
                                && let Some(col) = map.column_of(r.addr)
                                && let Some(slot) = suspicious_kinds.get_mut(col as usize)
                            {
                                *slot |= bits.suspicious_kinds;
                            }
                        }
                        // Packer / protector overlay больше не встраивается в
                        // `statuses`: navigator paint красит magenta band как
                        // независимый background-слой, чтобы Loading во время
                        // autoanalyze не перекрывал сигнал packed-секции (см.
                        // отчёт Grok 2026-09-22, `nav-r-clmods-auto.png`).
                        (statuses, suspicious_kinds)
                    },
                );
                if let Some(after) = retry {
                    ui.ctx().request_repaint_after(after);
                }
                Some(entry)
            }
            _ => None,
        };
        // Полоса — про текущую вкладку; `nav` держит `nav_cache`, поэтому
        // состояние берём по полям, не через `&self`.
        let strip =
            strip_analysis_of(&self.analysis, &self.image_analysis, self.view.current_tab());
        crate::analysis::paint_ida_nav_bar(
            ui,
            tokens,
            locale,
            strip,
            nav,
            current,
            &mut click_addr,
        );
        if let Some(addr) = click_addr {
            if let Some(rva) = self.view.function_row_for_addr(addr).map(|r| r.rva) {
                let _ = self.view.select_function(rva);
            }
            self.listing_goto(addr);
        }
    }

    fn close_sample_tab(&mut self, id: u64) {
        self.view.remove_image_tab(id);
        self.forget_image(id);
    }

    fn image_tabs(&mut self, ui: &mut Ui) {
        use crate::sample_tabs::SampleTabEvent;
        let current = self.view.current_tab();
        let project_tip = self.view.project_path().map(|p| p.display().to_string());
        // 1) Sync: полоса = `view.images` + активная = `current_tab`. Busy
        //    считаем только для фоновых вкладок — у текущей прогресс
        //    показывает навигатор, а не точка-статус.
        let busy_by_iid: HashMap<u64, (usize, usize)> = self
            .view
            .images()
            .iter()
            .filter(|img| current != Some(img.image_id))
            .filter_map(|img| self.aa_progress(img.image_id).map(|p| (img.image_id, p)))
            .collect();
        // D1-F3 (2026-09-23): раньше здесь были `view.images().to_vec()` +
        // `analysis_unlocked.clone()` — «поля разные, но компилятор не
        // разберётся». Разберётся: `sample_tabs`, `view`, `analysis_unlocked`
        // — независимые поля `App`, метод-вызов `self.sample_tabs.sync(...)`
        // берёт `&mut self.sample_tabs`, а `self.view.images()` /
        // `&self.analysis_unlocked` в аргументах — disjoint borrows, NLL их
        // пропускает. На 5–10 вкладок клоны копеечные, но `Vec<ImageTab>` +
        // `HashSet<u64>` без нужды дёргать аллокатор каждый кадр — расход,
        // от которого легко избавиться.
        self.sample_tabs.sync(
            self.view.images(),
            current,
            project_tip.as_deref(),
            &self.analysis_unlocked,
            |iid| busy_by_iid.get(&iid).copied(),
        );
        // 2) Отрисовка. Пустая полоса заменяется подсказкой «перетащи PE» —
        //    как до A13.
        crate::shell::chrome_row(ui, |ui| {
            if self.sample_tabs.is_empty() {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    ui.label(
                        RichText::new(self.locale().t(Key::TabsEmptyHint))
                            .size(11.0)
                            .color(muted()),
                    );
                });
                return;
            }
            for event in self.sample_tabs.render(ui) {
                match event {
                    SampleTabEvent::Activate(iid) => self.activate_sample(iid),
                    SampleTabEvent::CloseRequested(iid) => {
                        if self.dirty_tabs.contains(&iid) {
                            self.confirm.open(ConfirmKind::CloseTabDirty { image_id: iid });
                        } else {
                            self.confirm.open(ConfirmKind::CloseTab { image_id: iid });
                        }
                    }
                    SampleTabEvent::Reordered(order) => {
                        self.view.reorder_images(&order);
                    }
                }
            }
        });
    }

    fn poll_worker(&mut self) {
        // Drain once per frame and coalesce Progress (keep the latest per task).
        // Snapshots are not coalesced: a light and a full result for the same
        // rva may share a batch, and the full one must never lose to the light.
        let mut batch = Vec::new();
        while let Some((epoch, msg)) = self.worker.try_recv_tagged() {
            // UI-V-1: ответ вкладки, которой уже нет, или прежней вкладки с
            // тем же id (другой проект, повторное открытие) — не наш.
            if self.is_stale_reply(epoch, &msg) {
                if let Msg::Functions { image_id, .. } = &msg {
                    // Слот той эпохи мог остаться у воркера — отпустить его.
                    self.worker.send_tagged(epoch, Job::CloseImage { image_id: *image_id });
                }
                tracing::debug!(epoch, "worker reply of a forgotten tab epoch dropped");
                continue;
            }
            batch.push((epoch, msg));
        }
        if batch.is_empty() {
            return;
        }
        use std::collections::HashMap;
        let mut progress: HashMap<crate::analysis::AnalysisTask, usize> = HashMap::new();
        for (i, (_, msg)) in batch.iter().enumerate() {
            if let Msg::Progress { task, .. } = msg {
                progress.insert(*task, i);
            }
        }
        let mut skip = std::collections::HashSet::new();
        for (i, (_, msg)) in batch.iter().enumerate() {
            if let Msg::Progress { task, .. } = msg
                && progress.get(task).copied() != Some(i)
            {
                skip.insert(i);
            }
        }
        for (i, (epoch, msg)) in batch.into_iter().enumerate() {
            if skip.contains(&i) {
                continue;
            }
            self.handle_tagged(epoch, msg);
        }
    }

    fn handle_msg(&mut self, msg: Msg) {
        // UI-C-10: итог записи в проект нужен и после закрытия вкладки —
        // «не сохранено» не должно теряться вместе с ней.
        let msg = match self.handle_write_result(msg) {
            Some(msg) => msg,
            None => return,
        };
        // Ответы для закрытой вкладки: ни строк, ни снимков, ни полосы. Список
        // функций значит, что воркер только что открыл образ, — закрыть и его;
        // проба — снять задержку загрузки, которую ставила эта вкладка.
        if let Some(image_id) = msg_image(&msg)
            && !self.tab_open(image_id)
        {
            match msg {
                Msg::Functions { .. } => self.worker.send_tagged(
                    self.image_epoch.get(&image_id).copied().unwrap_or(0),
                    Job::CloseImage { image_id },
                ),
                Msg::SampleProbed { .. } => self.hold_functions_load = false,
                _ => {}
            }
            tracing::debug!(image_id, "late worker reply for a closed tab dropped");
            return;
        }
        match msg {
            Msg::Progress { task, phase, frac, detail } => {
                let state = self.analysis_for(task);
                if state.current.is_some() {
                    state.update_phase(phase, frac, detail);
                } else {
                    state.begin(task, phase, detail);
                }
            }
            Msg::OpenedProject { path, images, overlay, comments, user_functions } => {
                self.analysis.finish();
                self.settings.remember_project(&path);
                tracing::info!(
                    path = %path.display(),
                    samples = images.len(),
                    user_seed_images = user_functions.len(),
                    "project opened — working tabs stay empty until a sample is opened"
                );
                // Live-watcher: MCP-tool в другом процессе перезаписал
                // `.vectre` — UI автоматически reload'ит имена/комменты/
                // user-функции. Старый watcher (если проект менялся) —
                // drop до старта нового; на отказ notify (WSL без
                // inotify, права fs) молчим — ручной Ctrl+R остаётся
                // как fallback.
                //
                // UI-C-1 (аудит 2026-09-23): watcher заводится **после**
                // забывания старого проекта — раньше `forget_project_state`
                // ниже обнулял только что поднятый watcher, и записи MCP
                // больше не перечитывались.
                //
                // UI-V-1: сначала забыть образы старого проекта (пока
                // `view.project_path()` ещё старый — грязный индекс функций
                // уходит в свой `.vectre`), потом ставить новый.
                self.forget_project_state();
                self.project_watcher = None;
                self.spawn_project_watcher(path.clone());
                self.project_modal.forget_peeks();
                self.project_modal
                    .set_peek(path.clone(), project_hub::SamplesPeek::Ready(images.clone()));
                // Catalog lives in the hub / `.vectre`; workspace tabs are opt-in.
                self.view.set_project(path, Vec::new());
                for ((id, rva), name) in overlay {
                    self.view.set_overlay_name(id, rva, name);
                }
                // B9a: комментарии проекта — в очередь ожидания открытия
                // образов. `ViewState::set_image_meta` (по `Msg::Opened`)
                // сам разгрузит relevant для того image_id.
                self.view.queue_pending_comments(comments);
                // B9b / MG-1: seed'ы «Сделать функцией». В discovery образа они
                // входят через `Job::LoadFunctions` (воркер читает их из
                // `.vectre`); копия App — база сравнения reload'а и множество
                // для живого слота (`push_seeds`).
                self.project_seeds = seeds_by_image(user_functions);
                self.invalidate_search();
                self.save_settings();
                self.checksum_warning = None;
                self.sample_offer = None;
                self.hold_functions_load = false;
                if let Some(id) = self.pending_hub_sample.take()
                    && let Some(img) = images.into_iter().find(|img| img.image_id == id)
                {
                    self.view.push_image_ex(img, true);
                    self.activate_sample(id);
                }
            }
            Msg::ProjectOverlayReloaded { path, overlay, comments, user_functions } => {
                // A peer writer (typically an MCP tool in another process)
                // touched the project's names / comments: apply them to the
                // rows, listing and comments of the open tabs in place.
                let current_path = self.view.project_path().map(Path::to_path_buf);
                if current_path.as_deref() != Some(path.as_path()) {
                    tracing::info!(
                        arrived = %path.display(),
                        current = ?current_path.as_ref().map(|p| p.display()),
                        "overlay reload ignored: project changed under it"
                    );
                    return;
                }
                self.apply_project_reload(overlay, comments);
                // MG-1 (спек MG §6.4): seed'ы внешнего писателя (CLI, MCP) —
                // в живой слот без переоткрытия образа.
                self.apply_seeds_reload(user_functions);
                // Внешний писатель мог добавить / удалить образ.
                self.project_modal.forget_peeks();
            }
            Msg::ProjectOverlayFailed { path, err } => {
                // UI-C-22: reload прошлого проекта (watcher успел выстрелить
                // до смены) — не про текущий.
                if self.view.project_path() != Some(path.as_path()) {
                    tracing::debug!(path = %path.display(), %err, "stale overlay reload failure");
                    return;
                }
                // RV-H H3 (36): просьба пользователя отвечена — ошибкой; иначе
                // флаг дожил бы до следующего reload от watcher'а и тот
                // сказал бы «перечитано» ни с того ни с сего.
                self.manual_reload = false;
                let loc = self.locale();
                self.toasts.push_error(format!("{}: {err}", loc.t(Key::ReloadFailed)));
            }
            Msg::ProjectImages { path, result } => {
                let peek = match result {
                    Ok(images) => project_hub::SamplesPeek::Ready(images),
                    Err(err) => project_hub::SamplesPeek::Failed(err),
                };
                self.project_modal.set_peek(path.clone(), peek);
                if self.view.project_path() == Some(path.as_path())
                    && let Some(id) = self.pending_open_sample.take()
                {
                    self.open_project_sample(id);
                }
            }
            Msg::ProjectFileDone { op, result, released } => {
                self.on_project_file_done(op, result, released);
            }
            Msg::WorkerPanicked { err } => {
                self.toasts.push_error(err);
            }
            Msg::SeedsUnreadable { image_id, err } => {
                self.index_incomplete.insert(image_id);
                let loc = self.locale();
                self.toasts.push_warn(loc.t(Key::SeedsUnreadable).replace("{err}", &err));
            }
            Msg::OpenedScratch { image } => {
                self.analysis.finish();
                let id = image.image_id;
                let path = image.path.clone();
                let digest = image.sha256;
                let already_open = self.tab_open(id);
                // Открыт без проекта — в хабе он среди свободных семплов.
                self.project_modal.note_scratch(&image);
                // Adds a tab: the samples already open keep their analysis.
                self.view.add_scratch(image);
                self.invalidate_search();
                if already_open {
                    // Тот же файл брошен второй раз: его вкладка выбрана;
                    // проба и предложение анализа — только если он ещё заперт.
                    self.activate_sample_with(id, Some(digest));
                } else {
                    self.kick_sample_probe(id, path);
                }
            }
            Msg::AddedImage { image } => {
                self.analysis.finish();
                self.error = None;
                tracing::info!(
                    image_id = image.image_id,
                    name = %image.name,
                    "sample registered in .vectre only (no workspace tab)"
                );
                // Hub peeks the catalog; do not open a working tab.
                self.project_modal.forget_peeks();
            }
            Msg::RemovedImage { image_id } => {
                self.analysis.finish();
                self.error = None;
                self.drop_removed_image(image_id);
            }
            Msg::MovedImage { from, image_id, to, new_id } => {
                self.analysis.finish();
                self.error = None;
                tracing::info!(
                    image_id,
                    new_id,
                    from = %from.display(),
                    to = %to.display(),
                    "sample moved with its annotations"
                );
                self.after_move(&from, image_id);
            }
            Msg::OpenFailed { err } => {
                self.analysis.finish();
                tracing::error!(%err, "open failed");
                self.toasts.push_error(err);
                self.error = None;
                self.invalidate_search();
            }
            Msg::SampleProbed { image_id, probe } => {
                self.analysis.finish();
                match probe {
                    Ok(probe) => {
                        tracing::info!(
                            image_id,
                            kind = ?probe.kind,
                            "sample probe ok — offering analyze/later"
                        );
                        self.sample_sections.insert(image_id, probe.sections.clone());
                        // Разрядность и базу вкладка знает уже отсюда — VA в
                        // таблицах не меняют ширину, когда придёт список функций.
                        self.view.set_image_meta(image_id, probe.bits, probe.base);
                        self.sample_offer =
                            Some(SampleOffer { image_id, probe, function_count: None });
                    }
                    Err(err) => {
                        tracing::error!(image_id, error = %err, "sample probe failed");
                        // Still unlock so the user can dismiss via error path / select again.
                        self.toasts.push_error(format!("sample probe: {err}"));
                        self.hold_functions_load = false;
                    }
                }
            }
            Msg::Opened { image_id, bits, base, entry, dump_meta, facts, source, image, key } => {
                match &image {
                    Some(image) => self.slot_images.insert(image_id, Arc::clone(image)),
                    None => self.slot_images.remove(&image_id),
                };
                // MG-3: образ слота и ключ `imgN` — вкладка видна агенту.
                self.note_agent_slot(image_id, image, key);
                // RV-H H4 (16): слот открыт заново — «image is not loaded» и
                // прочие отказы прошлого слота повторяются сразу.
                self.chunk_failures.retain(|(img, _), _| *img != image_id);
                self.index_facts.insert(image_id, facts);
                match source {
                    Some(source) => self.index_sources.insert(image_id, source),
                    None => self.index_sources.remove(&image_id),
                };
                // D3: слот воркера открыт — линейная развёртка листинга уже
                // может строить чанки. Discovery ещё считается; финальный
                // `Msg::Functions` очистит документ и попросит чанки заново
                // с заголовками.
                //
                // B9a: `set_image_meta` внутри сам разгрузит
                // `pending_comments` для этого image_id (RVA → VA через
                // свежую `base`); App отдельной логики не держит.
                self.view.set_image_meta(image_id, bits, base);
                self.view.set_image_entry(image_id, entry);
                self.view.mark_slot_open(image_id);
                // Имена данных для `Ctrl+G` листинга — у воркера, по слоту.
                self.send_job(Job::DataNames { image_id });
                if let Some(meta) = dump_meta {
                    self.dump_meta.insert(image_id, *meta);
                }
                // D2-B3: новый физический прогон — все light-снимки прошлого
                // (in-flight из закрытой сессии того же файла) больше
                // неактуальны. Бампаем счётчик; ответы с прежним
                // `open_gen` отбросятся в Msg::Snapshot handler.
                *self.image_open_gen.entry(image_id).or_insert(0) += 1;
                // MG-1: seed'ы, записанные между чтением `.vectre` воркером и
                // этим ответом (внешний писатель), не потерять: слот сверит
                // множество App со своим после discovery (одинаковое — ничего).
                self.push_seeds(image_id);
            }
            Msg::FunctionsPartial { image_id, rows, .. } => {
                // Live fill while discovery is still naming functions. The image
                // is not in the worker's `opened` yet: no snapshots until `Functions`.
                self.view.extend_functions_partial(image_id, rows);
            }
            Msg::Functions { image_id, bits, base, entry, rows } => {
                self.image_state_mut(image_id).finish();
                self.view.set_image_meta(image_id, bits, base);
                // D4-D2: entry уходит внутрь `set_functions` — тот пишет её
                // на ImageTab (single source of truth). Отдельного `insert`
                // в App больше нет.
                let n = rows.len();
                self.view.set_functions(image_id, rows, entry);
                // D3: чанки, собранные линейной развёрткой, пересобираем с
                // заголовками функций — документ забывает старые, следующий
                // кадр перезапросит видимые.
                if let Some(doc) = self.docs.get_mut(&image_id) {
                    doc.clear_chunks();
                }
                self.doc_requested.retain(|(img, _)| *img != image_id);
                if let Some(offer) = self.sample_offer.as_mut()
                    && offer.image_id == image_id
                {
                    offer.function_count = Some(n);
                }
                // UI-C-10: грязная до подтверждения записи — и при автосохранении.
                if self.view.project_path().is_some() && !is_scratch(image_id) {
                    self.dirty_tabs.insert(image_id);
                }
                if self.settings.application.autosave_functions_after_discover {
                    let _ = self.persist_function_index(image_id);
                }
                if self.pending_autoanalyze.remove(&image_id) {
                    self.enqueue_autoanalyze(image_id);
                }
            }
            Msg::Perf { image_id, report } => {
                self.note_agent_report(image_id, &report);
                // Воркер уже опубликовал отчёт; здесь — итог вкладки.
                if let Some(session) = self.perf_sessions.get_mut(&image_id) {
                    session.add_peak(report.peak_private);
                    if report.outcome == vect_perf::Outcome::Completed {
                        match &report.detail {
                            vect_perf::Detail::Open(_) => session.stats.open = Some(report.wall),
                            vect_perf::Detail::Discovery(d) => {
                                session.stats.discovery = Some(report.wall);
                                session.stats.functions = Some(d.functions);
                            }
                            _ => {}
                        }
                    }
                }
            }
            Msg::FunctionIndexSaved { .. }
            | Msg::Renamed { .. }
            | Msg::CommentSet { .. }
            | Msg::UserFunctionAdded { .. } => {
                // Разобраны в `handle_write_result`.
            }
            Msg::ImageClosed { image_id } => {
                tracing::debug!(image_id, "worker released the image");
                // Память: карта имён образа, которого у воркера больше нет.
                self.names_arc_cache.remove(&image_id);
            }
            Msg::Snapshot { image_id, rva, snap, open_gen } => {
                // D2-B3: отбрасываем ответы прошлой сессии того же файла.
                // `image_id` = SHA-256, close+reopen дают тот же id, но
                // in-flight снимки первой сессии всё ещё возвращались и
                // затирали кэш свежего прогона (плюс бампили `done` не
                // на своём queue). Проверка стоит до `set_snapshot`.
                let current = self.image_open_gen.get(&image_id).copied().unwrap_or(0);
                if open_gen != current {
                    tracing::debug!(
                        image_id,
                        rva,
                        open_gen,
                        current,
                        "stale snapshot from prior open dropped"
                    );
                    // UI-V-9: флаг «ждём full» этого слота принадлежал
                    // отброшенному ответу — иначе функция навсегда
                    // осталась бы на light-снимке.
                    if !snap.light {
                        self.view.clear_full_upgrade_pending(image_id, rva);
                        self.view.clear_snapshot_if_loading(image_id, rva);
                    }
                    return;
                }
                // A finished snapshot is valid for its (image_id, rva) whoever asked
                // for it; dropping it by generation only threw away work (b507de0).
                let light = snap.light;
                self.view.set_snapshot(image_id, rva, snap);
                if light {
                    // Autoanalyze map fill.
                    self.autoanalyze_job_returned(image_id, rva, false);
                } else {
                    // Interactive full snapshot: it does not drive the strip.
                    self.kick_autoanalyze();
                    self.autoanalyze_settle(image_id);
                }
            }
            // Находки — своему образу, не только текущей вкладке; чужой `seq`
            // (отменённый или устаревший поиск) не принимается.
            Msg::Search { image_id, seq, hits } => {
                self.finish_if_search(image_id);
                self.search_state.finish(image_id, seq, Ok(hits));
            }
            Msg::SearchFailed { image_id, seq, err } => {
                self.finish_if_search(image_id);
                self.search_state.finish(image_id, seq, Err(err));
            }
            Msg::Superseded { image_id, rva } => {
                // The job behind this slot is gone; forget the slot so the next
                // visit asks again (F7 in docs/superpowers/plans/2026-09-18-stage-cleanup.md).
                self.view.clear_snapshot_if_loading(image_id, rva);
                self.view.clear_full_upgrade_pending(image_id, rva);
                self.autoanalyze_job_returned(image_id, rva, false);
            }
            Msg::Failed { image_id, rva, err } => {
                match rva {
                    Some(rva) => {
                        self.view.set_snapshot_failed(image_id, rva, err);
                        // A failure is finished work for the map too.
                        self.autoanalyze_job_returned(image_id, rva, true);
                    }
                    None => {
                        self.view.set_functions_failed(image_id, err);
                        // Заказанный автоанализ ждал этот список — ждать
                        // больше нечего (кнопка панели скажет почему).
                        self.pending_autoanalyze.remove(&image_id);
                        self.image_state_mut(image_id).finish();
                        self.kick_autoanalyze();
                        self.autoanalyze_settle(image_id);
                    }
                }
            }
            Msg::Catalog { image_id, imports, exports, types } => {
                self.view.set_catalog(image_id, imports, exports, types);
            }
            Msg::CatalogFailed { image_id, err } => {
                self.view.set_catalog_failed(image_id, err);
            }
            Msg::Strings { image_id, rows } => {
                self.view.set_strings(image_id, rows);
            }
            Msg::DataNames { image_id, names } => {
                self.view.set_data_names(image_id, names);
            }
            Msg::StringsFailed { image_id, err } => {
                self.view.set_strings_failed(image_id, err);
            }
            Msg::StringXrefs { image_id, functions_version, counts } => {
                if let Some(counts) = counts {
                    self.string_xrefs_requested.remove(&(image_id, functions_version));
                    // Счёт прежней версии функций устарел: следующий кадр
                    // окна попросит новый.
                    if functions_version == self.view.functions_version(image_id) {
                        self.view.set_string_xrefs(image_id, functions_version, counts);
                    }
                }
            }
            Msg::ListingChunk { image_id, key, lines, arrows, generation } => {
                self.on_listing_chunk(image_id, key, generation, lines, arrows);
            }

            Msg::SeedsApplied { image_id, rev, outcome } => {
                // MG-4: `make_function` агента ждёт своего seed'а во входе слота.
                self.agent_seeds_applied(image_id, rev, &outcome);
                match outcome {
                    SeedsOutcome::Failed(err) => {
                        tracing::warn!(image_id, %err, "user function seeds not applied to the live image");
                    }
                    outcome => tracing::debug!(image_id, rev, ?outcome, "live seeds"),
                }
            }
            Msg::FunctionsDelta { image_id, added, removed } => {
                // MG-1: функции живого слота после записи seed'ов — строки,
                // карта имён, листинг (заголовки новых функций).
                if self.view.apply_functions_delta(image_id, added, &removed) {
                    self.names_changed(image_id);
                }
            }
            Msg::ListingChunkFailed { image_id, key, err } => {
                self.on_listing_chunk_failed(image_id, key, &err);
            }
            Msg::Xrefs { image_id, addr, to, from, names_version } => {
                self.on_xrefs(image_id, addr, to, from, names_version);
            }
            Msg::ChecksumVerified { image_id, warning, verified } => {
                match verified {
                    Some(file) => self.verified_files.insert(image_id, file),
                    None => self.verified_files.remove(&image_id),
                };
                // D2-B1: ответ на асинхронный `Job::VerifySampleChecksum`.
                // Сообщение уже собрано на воркере (mismatch / IO-ошибка),
                // здесь только показываем toast и держим текст.
                match warning {
                    Some(msg) => {
                        tracing::warn!(image_id, "{msg}");
                        self.toasts.push_warn(msg.clone());
                        self.checksum_warning = Some(msg);
                    }
                    None => {
                        self.checksum_warning = None;
                    }
                }
            }
        }
    }

    /// Итоги записей в `.vectre`: тост на ошибке — даже если вкладки уже нет
    /// (UI-C-10); `FunctionIndexSaved` снимает «грязность» только на `Ok`.
    /// Возвращает сообщение, если его ещё надо разобрать обычным путём.
    fn handle_write_result(&mut self, msg: Msg) -> Option<Msg> {
        let loc = self.locale();
        match msg {
            Msg::FunctionIndexSaved { image_id, result } => {
                let explicit = self.save_now_pending.remove(&image_id);
                match result {
                    Ok(()) => {
                        tracing::debug!(image_id, "function index persist ack");
                        self.dirty_tabs.remove(&image_id);
                        if explicit {
                            self.toasts.push_info(loc.t(Key::SaveDone));
                        }
                    }
                    Err(err) => {
                        if self.tab_open(image_id)
                            && self.view.project_path().is_some()
                            && !is_scratch(image_id)
                        {
                            self.dirty_tabs.insert(image_id);
                        }
                        self.toasts.push_warn(loc.t(Key::IndexNotSaved).replace("{err}", &err));
                    }
                }
                None
            }
            Msg::Renamed { image_id, rva, result, ticket } => {
                self.unacked_renames.retain(|u| u.ticket != ticket);
                // MG-4: запись агента — ответ ему по подтверждению писателя.
                self.agent_write_acked(ticket, result.clone().map(|()| true));
                // D3-C1/D4-D3: in-memory rename применён, а на диск не
                // записалось — без тоста старое имя вернулось бы молча.
                if let Err(err) = result {
                    tracing::warn!(image_id, rva, %err, "rename not saved to the project");
                    self.toasts.push_warn(loc.t(Key::RenameNotSaved).replace("{err}", &err));
                }
                None
            }
            Msg::CommentSet { image_id, rva, result, ticket } => {
                self.unacked_comments.retain(|u| u.ticket != ticket);
                self.agent_write_acked(ticket, result.clone().map(|()| true));
                if let Err(err) = result {
                    tracing::warn!(image_id, rva, %err, "comment not saved to the project");
                    self.toasts.push_warn(loc.t(Key::CommentNotSaved).replace("{err}", &err));
                }
                None
            }
            Msg::UserFunctionAdded { image_id, rva, result, ticket } => {
                // MG-1: страж снимается и у закрытой вкладки (ответ до
                // `handle_msg` не дойдёт).
                let guard = self.unacked_seeds.iter().position(|u| u.ticket == ticket);
                let row_added = guard.is_some_and(|i| self.unacked_seeds.remove(i).row_added);
                self.agent_write_acked(ticket, result.clone());
                match &result {
                    Ok(true) => tracing::debug!(image_id, rva, "user function seed persisted"),
                    Ok(false) => {
                        tracing::debug!(image_id, rva, "user function seed already existed")
                    }
                    Err(err) => {
                        tracing::warn!(image_id, rva, %err, "user function seed not saved to the project");
                        self.toasts
                            .push_warn(loc.t(Key::MakeFunctionNotSaved).replace("{err}", err));
                        // Живой слот получил seed заранее — снять и там; строку
                        // открытой вкладки — только если её добавила эта правка
                        // (найденная обходом функция остаётся).
                        if let Some(seeds) = self.project_seeds.get_mut(&image_id) {
                            seeds.remove(&rva);
                        }
                        self.push_seeds(image_id);
                        if row_added && self.tab_open(image_id) {
                            self.rollback_user_function(image_id, rva);
                        }
                    }
                }
                None
            }
            other => Some(other),
        }
    }

    /// UI-C-11 / ENG-7: выход из программы. Грязные индексы функций
    /// открытого проекта уходят писателю, настройки — на диск, затем
    /// писатель дописывает очередь и пул останавливается (с таймаутом:
    /// бегущий discovery прервать нельзя, он умрёт с процессом).
    /// `false` — пул не остановился за `SHUTDOWN_WAIT`.
    pub(crate) fn shutdown(&mut self) -> bool {
        // MG-3 (спек MG §13): GUI-хост MCP — первым, пока пул жив: идущие
        // вызовы агента получают «VectRE GUI is closing», а не обрыв.
        self.shutdown_mcp_host();
        // LOG-1: идущие прогоны и итоги открытых вкладок — до остановки пула.
        let mut sessions: Vec<u64> = self.perf_sessions.keys().copied().collect();
        sessions.extend(self.autoanalyze.keys().copied());
        sessions.sort_unstable();
        sessions.dedup();
        for image_id in sessions {
            self.finish_perf_session(image_id, vect_perf::Outcome::AppExit);
        }
        let dirty: Vec<u64> = self.dirty_tabs.iter().copied().collect();
        for image_id in dirty {
            let _ = self.persist_function_index(image_id);
        }
        self.save_settings();
        self.flush_settings(true);
        let stopped = self.worker.shutdown(SHUTDOWN_WAIT);
        if !stopped {
            tracing::warn!("worker did not stop in {SHUTDOWN_WAIT:?}; exiting anyway");
        }
        stopped
    }

    /// MG-1 (спек MG §6.4): seed'ы «Сделать функцией», перечитанные с диска
    /// после внешнего писателя. Свои неподтверждённые накладываются сверху
    /// (reload мог прочитать файл до их записи). У образа, чьё множество
    /// сменилось: новые seed'ы открытой вкладки — строками сразу
    /// (`add_user_function_row`, как у «Сделать функцией»), всё множество —
    /// живому слоту (`Job::ApplySeeds`); снятые seed'ы снимает разница
    /// списка (`Msg::FunctionsDelta`), а не App: функция снятого seed'а
    /// может остаться найденной обходом (её вызывает другая).
    fn apply_seeds_reload(&mut self, user_functions: BTreeMap<u64, Vec<u64>>) {
        let mut disk = seeds_by_image(user_functions);
        for u in &self.unacked_seeds {
            disk.entry(u.image_id).or_default().insert(u.rva);
        }
        let mut images: BTreeSet<u64> = disk.keys().copied().collect();
        images.extend(self.project_seeds.keys().copied());
        for image_id in images {
            let now = disk.remove(&image_id).unwrap_or_default();
            let before = self.project_seeds.get(&image_id).cloned().unwrap_or_default();
            if now == before {
                continue;
            }
            let added: Vec<u64> = now.difference(&before).copied().collect();
            if now.is_empty() {
                self.project_seeds.remove(&image_id);
            } else {
                self.project_seeds.insert(image_id, now);
            }
            if !self.tab_open(image_id) {
                continue;
            }
            if let Some(base) = self.view.image_base(image_id) {
                for rva in added {
                    let addr = crate::view::va_of(rva, base);
                    if self.view.add_user_function_row(image_id, addr) {
                        self.names_changed(image_id);
                        self.refresh_chunk(image_id, ListingDoc::chunk_key(addr));
                    }
                }
            }
            self.push_seeds(image_id);
        }
    }

    /// MG-1: всё множество seed'ов образа проекта ([`Self::project_seeds`])
    /// — живому слоту его вкладки (`Job::ApplySeeds`, барьер записи пула).
    /// Scratch-вкладка и закрытая — ничего: у первой seed'ов нет, вторая
    /// прочитает их из `.vectre` при открытии.
    fn push_seeds(&mut self, image_id: u64) -> Option<u64> {
        if self.annotation_project(image_id).is_none() || !self.tab_open(image_id) {
            return None;
        }
        let seeds: Arc<[u64]> = self
            .project_seeds
            .get(&image_id)
            .map_or_else(|| Arc::from(Vec::new()), |s| s.iter().copied().collect());
        self.seed_rev += 1;
        let rev = self.seed_rev;
        self.send_job(Job::ApplySeeds { image_id, rev, seeds });
        Some(rev)
    }

    /// UI-V-2 / UI-C-9 (аудит 2026-09-23): применить overlay и комментарии,
    /// перечитанные с диска (внешний писатель — MCP). Имена — в строки
    /// Функций, комментарии открытых вкладок — сразу по VA; правки
    /// пользователя, ещё не подтверждённые писателем, накладываются сверху.
    /// У изменившихся образов листинг, перекрёстки, граф и кэш имён
    /// пересобираются, full-снимки их функций запрашиваются заново. Тост —
    /// только если что-то изменилось (или reload просил пользователь).
    fn apply_project_reload(
        &mut self,
        mut overlay: BTreeMap<(u64, u64), String>,
        mut comments: BTreeMap<(u64, u64), String>,
    ) {
        // F27: неподтверждённое снятие имени — «overlay нет», не overlay `""`
        // (строка показала бы пустое имя до следующего reload).
        for u in &self.unacked_renames {
            if u.text.trim().is_empty() {
                overlay.remove(&(u.image_id, u.rva));
            } else {
                overlay.insert((u.image_id, u.rva), u.text.clone());
            }
        }
        for u in &self.unacked_comments {
            if u.text.trim().is_empty() {
                comments.remove(&(u.image_id, u.rva));
            } else {
                comments.insert((u.image_id, u.rva), u.text.clone());
            }
        }
        let mut changed = self.view.replace_overlay(overlay);
        changed.extend(self.view.replace_comments(comments));
        // RV-H H3 (17): только изменившиеся образы. Прежде reload
        // (любой — watcher на каждую запись MCP) поднимал версии строк всех
        // вкладок и перезапускал все поиски: таблицы Функций
        // пересортировывались, а с версией имён ещё и текущий C
        // перепечатывался бы без причины. Снимки, поиск и граф сами
        // ключуются версией имён, которую подняли `replace_*`.
        for &image_id in &changed {
            self.names_changed(image_id);
        }
        let manual = std::mem::take(&mut self.manual_reload);
        if !changed.is_empty() || manual {
            let loc = self.locale();
            self.toasts.push_info(loc.t(Key::ReloadDone));
        }
    }

    /// Открытие файла / проекта, смена имён: задания в полёте отменены, их
    /// ответы устарели, а тот же запрос уйдёт заново.
    fn invalidate_search(&mut self) {
        self.search_state.invalidate();
    }

    fn request_missing(&mut self) {
        let ids: Vec<u64> = self.view.images().iter().map(|img| img.image_id).collect();
        for id in ids {
            if self.hold_functions_load {
                break;
            }
            if !self.analysis_unlocked.contains(&id) {
                continue;
            }
            if !self.view.needs_functions_load(id) {
                continue;
            }
            let Some(img) = self.view.images().iter().find(|i| i.image_id == id) else {
                continue;
            };
            let overlay = self.view.overlay_of_image(id);
            let path = img.path.clone();
            let pdb = sidecar_pdb_path(&img.path);
            let project = self.view.project_path().map(PathBuf::from);
            let sha = vect_perf::sha_prefix(&img.sha256);
            self.perf_sessions.entry(id).or_insert_with(|| PerfSession {
                image: img.name.clone(),
                sha: sha.clone(),
                started: Instant::now(),
                stats: vect_perf::SessionStats::default(),
                peak: None,
            });
            self.view.set_functions_loading(id);
            self.send_job(Job::LoadFunctions { image_id: id, path, pdb, overlay, project, sha });
        }
        if let Some((image_id, addr, rva)) = self.view.needs_snapshot() {
            // Keep a displayable (light) listing on screen while the full
            // decompile runs — wiping to Loading made map clicks feel like hangs.
            if self.view.has_displayable_snapshot(image_id, rva) {
                self.view.mark_full_upgrade_pending(image_id, rva);
            } else {
                self.view.set_snapshot_loading(image_id, rva);
            }
            let names = self.names_arc(image_id);
            let (prev_addr, next_addr) = self.view.neighbor_function_addrs();
            self.snapshot_gen = self.snapshot_gen.saturating_add(1);
            let generation = self.snapshot_gen;
            let open_gen = self.image_open_gen.get(&image_id).copied().unwrap_or(0);
            let names_version = self.view.names_version(image_id);
            self.send_job(Job::Snapshot {
                image_id,
                addr,
                rva,
                names,
                prev_addr,
                next_addr,
                light: false,
                background: false,
                generation,
                open_gen,
                names_version,
            });
        } else {
            self.kick_autoanalyze();
        }
        self.request_search();
        self.request_catalog();
    }

    fn catalog_wanted(&self) -> bool {
        self.imports_open || self.exports_open || self.types_open
    }

    fn request_catalog(&mut self) {
        if !self.catalog_wanted() {
            return;
        }
        let Some(id) = self.view.current_tab() else {
            return;
        };
        if !self.analysis_unlocked.contains(&id) {
            return;
        }
        if !self.view.needs_catalog_load(id) {
            return;
        }
        let Some(img) = self.view.images().iter().find(|i| i.image_id == id) else {
            return;
        };
        let path = img.path.clone();
        let pdb = sidecar_pdb_path(&img.path);
        self.view.set_catalog_loading(id);
        self.send_job(Job::LoadCatalog { image_id: id, path, pdb });
    }

    /// Progress state of one image (functions discovery, autoanalyze, search).
    fn image_state_mut(&mut self, image_id: u64) -> &mut AnalysisState {
        self.image_analysis.entry(image_id).or_default()
    }

    /// Where a worker task reports: global for open / probe, per image otherwise.
    fn analysis_for(&mut self, task: crate::analysis::AnalysisTask) -> &mut AnalysisState {
        match task.image_id() {
            None => &mut self.analysis,
            Some(image_id) => self.image_state_mut(image_id),
        }
    }

    /// The image still has a tab: worker replies for it are worth keeping.
    fn tab_open(&self, image_id: u64) -> bool {
        self.view.images().iter().any(|img| img.image_id == image_id)
    }

    /// What the navigator strip shows: the current tab's activity, else the
    /// global one (project open, probe).
    #[cfg(test)]
    fn strip_analysis(&self) -> &AnalysisState {
        strip_analysis_of(&self.analysis, &self.image_analysis, self.view.current_tab())
    }

    /// Autoanalyze of `image_id` still has work queued or in flight.
    fn aa_active(&self, image_id: u64) -> bool {
        self.autoanalyze.get(&image_id).is_some_and(|s| !s.queue.is_empty())
            || self.autoanalyze_inflight.iter().any(|(img, _)| *img == image_id)
    }

    /// `(done, total)` of a running autoanalyze — the tab dot's tip.
    fn aa_progress(&self, image_id: u64) -> Option<(usize, usize)> {
        if !self.aa_active(image_id) {
            return None;
        }
        self.autoanalyze.get(&image_id).map(|s| (s.done, s.total))
    }

    /// Эпоха вкладки `image_id` (см. поле `image_epoch`): выдаётся при
    /// первом обращении и живёт до [`Self::forget_image`].
    fn epoch_of(&mut self, image_id: u64) -> u64 {
        if let Some(&epoch) = self.image_epoch.get(&image_id) {
            return epoch;
        }
        self.next_epoch += 1;
        self.image_epoch.insert(image_id, self.next_epoch);
        self.next_epoch
    }

    /// Послать задание воркеру: задание образа — с эпохой его вкладки,
    /// остальное (проект, открытие файла) — без эпохи.
    pub(crate) fn send_job(&mut self, job: Job) {
        let epoch = job_image(&job).map_or(0, |id| self.epoch_of(id));
        self.worker.send_tagged(epoch, job);
    }

    /// Ответ задания эпохи `epoch` не про ту вкладку, что сейчас открыта
    /// под этим id (или вкладки нет): его нельзя применять.
    fn is_stale_reply(&self, epoch: u64, msg: &Msg) -> bool {
        epoch != 0
            && msg_image(msg).is_some_and(|id| self.image_epoch.get(&id).copied() != Some(epoch))
    }

    /// UI-V-1 / UI-X-2 (аудит 2026-09-23): одна процедура забывания образа
    /// на стороне App — закрытие вкладки, удаление образа из проекта, смена
    /// и закрытие проекта идут через неё. Воркер отпускает слот этой эпохи
    /// и выпалывает её задания; всё, что App держит по образу, уходит;
    /// эпоха забывается — ответы, что ещё в пути, будут отброшены, а
    /// вкладка с тем же id позже получит новую. Вид (`ViewState`) чистится
    /// своими `remove_image_tab` / `forget_image` у вызывающего: смена
    /// проекта снимает вкладки целиком.
    ///
    /// Новое поле «на образ» в `App` обязано чиститься здесь.
    fn forget_image(&mut self, image_id: u64) {
        self.finish_perf_session(image_id, vect_perf::Outcome::TabClosed);
        self.forget_agent_tab(image_id);
        self.search_state.forget(image_id);
        if let Some(epoch) = self.image_epoch.remove(&image_id) {
            self.worker.send_tagged(epoch, Job::CloseImage { image_id });
        } else if self.analysis_unlocked.contains(&image_id) {
            self.worker.send(Job::CloseImage { image_id });
        }
        self.autoanalyze.remove(&image_id);
        self.autoanalyze_inflight.retain(|(img, _)| *img != image_id);
        self.image_analysis.remove(&image_id);
        self.pending_autoanalyze.remove(&image_id);
        self.analysis_unlocked.remove(&image_id);
        self.sample_sections.remove(&image_id);
        self.dump_meta.remove(&image_id);
        self.index_facts.remove(&image_id);
        self.index_sources.remove(&image_id);
        self.verified_files.remove(&image_id);
        self.docs.remove(&image_id);
        self.doc_requested.retain(|(img, _)| *img != image_id);
        self.chunk_failures.retain(|(img, _), _| *img != image_id);
        self.xrefs.remove(&image_id);
        self.slot_images.remove(&image_id);
        self.xrefs_requested.retain(|(img, _)| *img != image_id);
        self.string_xrefs_requested.retain(|(img, _)| *img != image_id);
        self.dirty_tabs.remove(&image_id);
        self.tables.remove(&image_id);
        self.names_arc_cache.remove(&image_id);
        self.index_incomplete.remove(&image_id);
        self.save_now_pending.remove(&image_id);
        // RV-H H3 (20): стражи неподтверждённых правок — не здесь: они про
        // проект, не про вкладку (см. `unacked_renames`).
        // `image_open_gen` не удаляется: счётчик только растёт, иначе
        // ответ прошлого открытия совпал бы с новым `open_gen`.
        self.sample_tabs.close(image_id);
        if self.sample_offer.as_ref().map(|o| o.image_id) == Some(image_id) {
            self.sample_offer = None;
            self.hold_functions_load = false;
        }
        if self.rename.as_ref().is_some_and(|r| r.image_id == image_id) {
            self.rename = None;
        }
    }

    /// A project was (re)opened or closed: its tabs are gone, scratch tabs
    /// keep their runs. Every image id App knows anything about that is not
    /// scratch is forgotten through [`Self::forget_image`] — including
    /// tabs that were never unlocked (UI-X-2). A dirty function index of the
    /// old project is persisted first, while `view.project_path()` still
    /// names it: the discovery result is not thrown away with the tab.
    ///
    /// The live watcher is not touched here (UI-C-1): the caller drops or
    /// re-arms it for the project that is now current.
    fn forget_project_state(&mut self) {
        // MG-4: запись агента в образ уходящего проекта — «the project
        // changed in the GUI», а не «closed».
        self.note_project_change();
        let mut ids: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        ids.extend(self.view.images().iter().map(|img| img.image_id));
        ids.extend(self.image_epoch.keys().copied());
        ids.extend(self.analysis_unlocked.iter().copied());
        ids.extend(self.autoanalyze.keys().copied());
        ids.extend(self.autoanalyze_inflight.iter().map(|&(id, _)| id));
        ids.extend(self.image_analysis.keys().copied());
        ids.extend(self.pending_autoanalyze.iter().copied());
        ids.extend(self.sample_sections.keys().copied());
        ids.extend(self.dump_meta.keys().copied());
        ids.extend(self.index_facts.keys().copied());
        ids.extend(self.index_sources.keys().copied());
        ids.extend(self.verified_files.keys().copied());
        ids.extend(self.docs.keys().copied());
        ids.extend(self.doc_requested.iter().map(|&(id, _)| id));
        ids.extend(self.chunk_failures.keys().map(|&(id, _)| id));
        ids.extend(self.xrefs.keys().copied());
        ids.extend(self.xrefs_requested.iter().map(|&(id, _)| id));
        ids.extend(self.string_xrefs_requested.iter().map(|&(id, _)| id));
        ids.extend(self.dirty_tabs.iter().copied());
        ids.extend(self.tables.keys().copied());
        ids.extend(self.names_arc_cache.keys().copied());
        ids.retain(|id| !is_scratch(*id));
        let dirty: Vec<u64> =
            self.dirty_tabs.iter().copied().filter(|id| !is_scratch(*id)).collect();
        for image_id in dirty {
            let _ = self.persist_function_index(image_id);
        }
        for image_id in ids {
            self.forget_image(image_id);
        }
        // Правки прежнего проекта к новому не относятся; их ответы придут
        // с номерами, которых здесь уже нет. Как и Ctrl+R прежнего проекта:
        // его ответ отбрасывается как чужой, флаг бы остался (RV-H H3, 36).
        self.unacked_renames.clear();
        self.unacked_comments.clear();
        self.project_seeds.clear();
        self.unacked_seeds.clear();
        self.manual_reload = false;
    }

    /// Номер следующей правки для писателя (см. [`Unacked::ticket`]).
    pub(crate) fn next_ticket(&mut self) -> u64 {
        self.next_ticket += 1;
        self.next_ticket
    }

    fn enqueue_autoanalyze(&mut self, image_id: u64) {
        let Some(LoadState::Ready(rows)) = self.view.functions_of(image_id) else {
            return;
        };
        let mut queue = VecDeque::new();
        for row in rows {
            match self.view.snapshot_state(image_id, row.rva) {
                Some(LoadState::Ready(s)) if !s.light => {}
                Some(LoadState::Loading) => {}
                _ => queue.push_back((row.addr, row.rva)),
            }
        }
        let total = queue.len();
        // LOG-1: прежний прогон, ещё не кончившийся, — перезапущен.
        self.finish_autoanalyze_run(image_id, vect_perf::Outcome::Restarted);
        let run = (total > 0).then(|| {
            let tab = self.view.images().iter().find(|i| i.image_id == image_id);
            AaRun {
                meter: vect_perf::PhaseMeter::start(vect_perf::CpuSource::Group(Arc::clone(
                    self.worker.pool(),
                ))),
                image: tab.map(|t| t.name.clone()).unwrap_or_default(),
                sha: tab.and_then(|t| vect_perf::sha_prefix(&t.sha256)),
                failed: 0,
            }
        });
        // A fresh run for this image only: other images' jobs stay in flight.
        self.autoanalyze_inflight.retain(|(img, _)| *img != image_id);
        // An empty queue is not a run: nothing to save, nothing to announce.
        self.autoanalyze.insert(
            image_id,
            AutoanalyzeState {
                queue,
                total,
                done: 0,
                paused: false,
                held: 0,
                run,
                autosave: total > 0,
                cue: total > 0,
            },
        );
        if total > 0 {
            self.image_state_mut(image_id).begin(
                crate::analysis::AnalysisTask::Snapshot { image_id },
                crate::analysis::AnalysisPhase::Listing,
                autoanalyze_detail(0, total),
            );
            self.report_autoanalyze_progress(image_id);
        } else if self.settings.application.autosave_functions_after_autoanalyze {
            let _ = self.persist_function_index(image_id);
        }
        self.kick_autoanalyze();
    }

    /// Feed the worker pool with light snapshots of every open image under
    /// one in-flight cap: the current tab first, then the other tabs in
    /// order; a paused image sends nothing.
    fn kick_autoanalyze(&mut self) {
        let max_inflight = autoanalyze_max_inflight();
        let current = self.view.current_tab();
        let order: Vec<u64> = current
            .into_iter()
            .chain(
                self.view.images().iter().map(|img| img.image_id).filter(|id| Some(*id) != current),
            )
            .collect();
        for &image_id in &order {
            if self.autoanalyze_inflight.len() >= max_inflight {
                break;
            }
            if self.kick_autoanalyze_of(image_id, max_inflight) {
                self.report_autoanalyze_progress(image_id);
            }
        }
        // Прогон образа кончается и здесь, а не только на его собственном
        // ответе: функция, которую уже снял интерактивный full-снимок,
        // уходит из очереди на kick по ответу **другого** образа (окно было
        // занято, когда пришёл сам full). Без этого полоса образа навсегда
        // оставалась «autoanalyze N-1 / N», без автосохранения и сигнала
        // (флейк `two_real_samples_analyze_side_by_side_without_a_project`
        // под нагрузкой).
        for image_id in order {
            self.autoanalyze_settle(image_id);
        }
    }

    /// Подать задания образа в окно in-flight. `true` — из очереди ушли
    /// функции, у которых уже есть full-снимок: они засчитаны в `done`, и
    /// полосе нужен новый счётчик.
    fn kick_autoanalyze_of(&mut self, image_id: u64, max_inflight: usize) -> bool {
        // Автоанализ текущей вкладки воркер берёт раньше остальных вкладок:
        // задание само говорит, фоновое оно или нет.
        let background = self.view.current_tab() != Some(image_id);
        // Разделяемый `Arc` — на каждое задание кладём `Arc::clone` вместо
        // 28k-entry `BTreeMap` (F1 аудита autoanalyze). Кэш `App` живёт до
        // rename / нового `Msg::Functions`, поэтому цикл не переспрашивает.
        // Хойстим до `get_mut(autoanalyze)`: `names_arc` берёт `&mut self`.
        let names = self.names_arc(image_id);
        // D2-B3: `open_gen` — счётчик открытий; в light-jobs идёт как тэг,
        // чтобы отбросить ответы старой сессии того же файла.
        let open_gen = self.image_open_gen.get(&image_id).copied().unwrap_or(0);
        let names_version = self.view.names_version(image_id);
        let epoch = self.epoch_of(image_id);
        let Some(state) = self.autoanalyze.get_mut(&image_id) else {
            return false;
        };
        if state.paused {
            return false;
        }
        let mut retired = false;
        let mut i = 0;
        while i < state.queue.len() {
            if self.autoanalyze_inflight.len() >= max_inflight {
                return retired;
            }
            let (addr, rva) = state.queue[i];
            match self.view.snapshot_state(image_id, rva) {
                Some(LoadState::Ready(s)) if !s.light => {
                    // Проанализирована (интерактивным full-снимком) — это
                    // сделанная работа прогона, а не пропавшая.
                    state.queue.remove(i);
                    state.done = (state.done + 1).min(state.total);
                    retired = true;
                    continue;
                }
                Some(LoadState::Loading) => {
                    // Someone else (an interactive click) is already computing it.
                    i += 1;
                    continue;
                }
                Some(LoadState::Ready(_)) | None | Some(LoadState::Failed(_)) => {
                    // Ready(light) / None / Failed - (re)probe lightly for the map.
                    state.queue.remove(i);
                    self.view.set_snapshot_loading(image_id, rva);
                    self.autoanalyze_inflight.insert((image_id, rva));
                    self.worker.send_tagged(
                        epoch,
                        Job::Snapshot {
                            image_id,
                            addr,
                            rva,
                            names: Arc::clone(&names),
                            prev_addr: None,
                            next_addr: None,
                            light: true,
                            background,
                            generation: 0,
                            open_gen,
                            names_version,
                        },
                    );
                    // removed at i; do not advance i
                    continue;
                }
            }
        }
        retired
    }

    /// Ответ воркера на задание автоанализа (снимок, отказ или обгон):
    /// снять с in-flight, продвинуть честный счётчик образа, подать
    /// следующее, погасить полосу образа, когда работы не осталось.
    ///
    /// D2-B5 (аудит 2026-09-23): если образ на паузе, in-flight ответы
    /// **всё равно** возвращаются (fire-and-forget: pause отменяет только
    /// новые kick, но не отменяет уже отправленные). Раньше `done`
    /// бампился на этих возвратах — полоса `autoanalyze N/M` двигалась
    /// после клика Pause, «пауза выглядит как не сработала».
    /// Теперь бампим только когда `!paused` — прогресс замирает мгновенно.
    fn autoanalyze_job_returned(&mut self, image_id: u64, rva: u64, failed: bool) {
        if self.autoanalyze_inflight.remove(&(image_id, rva))
            && let Some(state) = self.autoanalyze.get_mut(&image_id)
        {
            if failed && let Some(run) = &mut state.run {
                run.failed += 1;
            }
            if state.paused {
                state.held += 1;
            } else {
                state.done = (state.done + 1).min(state.total);
                self.report_autoanalyze_progress(image_id);
            }
        }
        self.kick_autoanalyze();
        self.autoanalyze_settle(image_id);
    }

    /// Пауза одного образа не завершает его автоанализ: полоса и очередь
    /// остаются, а продолжение сразу заполняет окно in-flight.
    fn set_autoanalyze_paused(&mut self, image_id: u64, paused: bool) {
        if let Some(strip) = self.image_analysis.get_mut(&image_id) {
            strip.set_paused(paused);
        }
        if let Some(state) = self.autoanalyze.get_mut(&image_id) {
            state.paused = paused;
            if let Some(run) = &mut state.run {
                if paused {
                    run.meter.pause();
                } else {
                    run.meter.resume();
                }
            }
            if !paused && state.held > 0 {
                // Вернувшиеся на паузе — сделанная работа (D2-B5 их только
                // придерживал, чтобы полоса замерла).
                state.done = (state.done + std::mem::take(&mut state.held)).min(state.total);
                self.report_autoanalyze_progress(image_id);
            }
        }
        if !paused {
            // Досчитанный прогон без работы кончается здесь же (settle).
            self.kick_autoanalyze();
        }
    }

    /// LOG-1: отчёт о прогоне автоанализа образа — завершён (очередь и
    /// полёт пусты) или остановлен (вкладка, выход, новый прогон). Один на
    /// прогон: замер снимается.
    fn finish_autoanalyze_run(&mut self, image_id: u64, outcome: vect_perf::Outcome) {
        let Some(state) = self.autoanalyze.get_mut(&image_id) else { return };
        let Some(run) = state.run.take() else { return };
        let m = run.meter.finish();
        let processed = (state.done + state.held).min(state.total);
        let failed = run.failed.min(processed);
        let report = vect_perf::PerfReport::measured(
            vect_perf::Phase::Autoanalyze,
            run.image,
            run.sha,
            outcome,
            &m,
            vect_perf::Detail::Walk(vect_perf::WalkStats {
                paused: m.paused,
                done: processed - failed,
                failed,
                cancelled: state.total - processed,
                total: state.total,
            }),
        );
        if let Some(session) = self.perf_sessions.get_mut(&image_id) {
            session.stats.autoanalyze_runs += 1;
            session.stats.autoanalyzed += processed;
            session.stats.autoanalyze_active += report.active();
            if let Some(cpu) = report.cpu {
                session.stats.pool_cpu =
                    Some(session.stats.pool_cpu.unwrap_or_default() + cpu.time);
            }
            session.add_peak(report.peak_private);
        }
        vect_perf::publish(report);
    }

    /// LOG-1: итог вкладки — при её закрытии или выходе, если образ
    /// анализировался; идущий прогон автоанализа пишется первым.
    fn finish_perf_session(&mut self, image_id: u64, outcome: vect_perf::Outcome) {
        self.finish_autoanalyze_run(image_id, outcome);
        if let Some(report) = self.perf_sessions.remove(&image_id).and_then(|s| s.report(outcome)) {
            vect_perf::publish(report);
        }
    }

    fn report_autoanalyze_progress(&mut self, image_id: u64) {
        let Some((done, total)) = self.autoanalyze.get(&image_id).map(|s| (s.done, s.total)) else {
            return;
        };
        let frac = if total == 0 { 1.0 } else { done as f32 / total as f32 };
        self.image_state_mut(image_id).update_phase(
            crate::analysis::AnalysisPhase::Listing,
            Some(frac),
            autoanalyze_detail(done, total),
        );
    }

    /// Полоса автоанализа образа гаснет только когда пусты и его очередь, и
    /// его задания в полёте — и только если полоса сейчас про автоанализ, а
    /// не про загрузку функций или поиск.
    fn autoanalyze_settle(&mut self, image_id: u64) {
        // Прогон кончился — отчёт, какой бы задачей ни была занята полоса.
        if !self.aa_active(image_id) {
            self.finish_autoanalyze_run(image_id, vect_perf::Outcome::Completed);
        }
        let aa_running = matches!(
            self.image_analysis.get(&image_id).and_then(|s| s.current.as_ref()).map(|c| c.task),
            Some(crate::analysis::AnalysisTask::Snapshot { .. })
        );
        if aa_running && !self.aa_active(image_id) {
            self.image_state_mut(image_id).finish();
            self.maybe_autosave_after_autoanalyze(image_id);
            self.maybe_cue_autoanalysis_complete(image_id);
        }
    }

    /// Сигнал о завершении прогона — один на образ на прогон, и только у
    /// прогона, в котором что-то было (пустая очередь — не «завершение»).
    /// Пауза сюда не доходит: с работой в очереди образ ещё активен; закрытая
    /// вкладка — тоже, её состояние снял [`Self::forget_image`].
    fn maybe_cue_autoanalysis_complete(&mut self, image_id: u64) {
        let Some(state) = self.autoanalyze.get_mut(&image_id) else {
            return;
        };
        if !state.cue || !state.queue.is_empty() {
            return;
        }
        state.cue = false;
        let locale = self.locale();
        self.sound.play(Cue::AutoanalysisComplete, locale);
    }

    /// Поиск закончился: гасить полосу образа только если она была про поиск.
    fn finish_if_search(&mut self, image_id: u64) {
        if matches!(
            self.image_analysis.get(&image_id).and_then(|s| s.current.as_ref()).map(|c| c.task),
            Some(crate::analysis::AnalysisTask::Search { .. })
        ) {
            self.image_state_mut(image_id).finish();
        }
    }

    /// Поиск по полям окна для текущей вкладки, если его ключ (режим,
    /// строка, функция, флаги) сменился: выбор другой функции при `insn` или
    /// «только в текущей функции» ищет заново сам.
    fn request_search(&mut self) {
        self.run_search(false);
    }

    /// `force` — «Искать» / Enter: повторить и тот же запрос. Прежний поиск
    /// образа отменяется ([`crate::search_window::SearchState::plan`]).
    fn run_search(&mut self, force: bool) {
        use crate::search_window::Plan;
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        if !matches!(self.view.functions_of(image_id), Some(LoadState::Ready(_))) {
            return;
        }
        let current = self.view.current_row().map(|r| r.addr);
        let names = self.view.names_version(image_id);
        match self.search_state.plan(image_id, current, names, force) {
            Plan::Keep | Plan::Cleared => {}
            Plan::NoFunction => {
                let msg = self.locale().t(Key::SearchNoFunction);
                if let Some(entry) = self.search_state.images.get_mut(&image_id) {
                    entry.state = Some(LoadState::Failed(msg.to_owned()));
                }
            }
            Plan::Send { seq, key, options } => {
                let overlay = self.view.overlay_of_image(image_id);
                let names = self.names_arc(image_id);
                self.send_job(Job::Search {
                    image_id,
                    seq,
                    mode: key.mode,
                    query: key.query,
                    addr: key.addr,
                    options,
                    overlay,
                    names,
                });
            }
        }
    }
}

/// Правка пользователя (имя или комментарий), отправленная писателю и ещё
/// не подтверждённая им (UI-C-9, RV-H H3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unacked {
    /// Номер правки: писатель возвращает его в ответе.
    pub ticket: u64,
    pub image_id: u64,
    pub rva: u64,
    pub text: String,
}

/// MG-1 / MG-4: seed «Сделать функцией», отправленный писателю и ещё не
/// подтверждённый им.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnackedSeed {
    /// Номер правки: писатель возвращает его в `Msg::UserFunctionAdded`.
    pub ticket: u64,
    pub image_id: u64,
    pub rva: u64,
    /// Строка Функций добавлена этой правкой (оптимистично): отказ писателя
    /// снимает её. Строка, которая была и до неё (функция найдена обходом,
    /// агент пометил её seed'ом), остаётся.
    pub row_added: bool,
}

/// Диалог переименования: какая функция и что набрано.
struct RenameState {
    image_id: u64,
    rva: u64,
    text: String,
}

struct PaneBehavior<'a> {
    view: &'a ViewState,
    locale: Locale,
    analysis_open: bool,
    click_graph: Option<u64>,
    /// Tab / || drag chrome — hidden when the dock is a single Listing leaf.
    show_pane_header: bool,
    /// Текущий образ: его документ листинга, функции (имена для `Ctrl+G`),
    /// ход автоанализа, кэш перекрёстков и состояние виджета листинга.
    image_id: Option<u64>,
    doc: Option<&'a ListingDoc>,
    functions: &'a [FunctionRow],
    progress: Option<(u64, u64)>,
    xrefs: Option<&'a XrefCache>,
    /// Имена данных для `Ctrl+G` (`Msg::DataNames`).
    data_names: Option<&'a crate::listing_source::DataNames>,
    /// MG-5: подсветка агента текущей вкладки — отметки в поле листинга.
    agent_marks: Option<&'a std::collections::BTreeSet<u64>>,
    listing: Option<&'a mut egui_listing::ListingState>,
    /// Состояние `egui-graph` панели CFG — своё у образа. Flow-xrefs
    /// живут в отдельном tool-окне и берут своё состояние прямо из
    /// `ImageTables`, здесь не пробрасывается.
    cfg_graph: Option<&'a mut egui_graph::GraphState>,
    /// Конфиг CFG-графа — свой у образа: `wheel_zooms`, миникарта,
    /// пульс — крутятся из тулбара графа.
    cfg_config: Option<&'a mut egui_graph::GraphConfig>,
    /// Кэш построенного CFG-графа: пересобирается только при смене
    /// функции (см. `cfg_graph_pane`). Раньше строился каждый кадр →
    /// зум/панорама пользователя затирались `fit_on_change`.
    cfg_graph_cache: Option<&'a mut Option<(GraphKey, egui_graph::Graph<u64>)>>,
    /// Разрядность образа (8 / 16 hex-цифр адреса) — прокидывается в
    /// `ListingConfig::addr_format` через `AddrFormat::seg_offset_bits`.
    va_bits: u8,
    /// События листинга за кадр — разбирает `App::on_listing_frame`.
    listing_out: Option<PaneOutput>,
}

impl Behavior<Pane> for PaneBehavior<'_> {
    fn simplification_options(&self) -> SimplificationOptions {
        // Default already has `all_panes_must_have_tabs: false`. Keep it
        // explicit so a lone Listing is never wrapped in a tab bar.
        SimplificationOptions {
            all_panes_must_have_tabs: false,
            prune_single_child_tabs: true,
            ..SimplificationOptions::default()
        }
    }

    fn tab_bar_height(&self, _style: &egui::Style) -> f32 {
        if self.show_pane_header { 24.0 } else { 0.0 }
    }

    fn is_tile_draggable(&self, _tiles: &egui_tiles::Tiles<Pane>, _tile_id: TileId) -> bool {
        self.show_pane_header
    }

    fn tab_title_for_pane(&mut self, pane: &Pane) -> WidgetText {
        self.locale
            .t(match pane {
                Pane::Listing => Key::PaneListing,
                Pane::Graph => Key::PaneGraph,
                Pane::C => Key::PaneC,
                Pane::Hex => Key::PaneHex,
            })
            .into()
    }

    fn pane_ui(&mut self, ui: &mut Ui, _tile_id: TileId, pane: &mut Pane) -> UiResponse {
        let drag = if self.show_pane_header {
            let title = self.locale.t(match *pane {
                Pane::Listing => Key::PaneListing,
                Pane::Graph => Key::PaneGraph,
                Pane::C => Key::PaneC,
                Pane::Hex => Key::PaneHex,
            });
            pane_drag_header(ui, title)
        } else {
            UiResponse::None
        };
        match *pane {
            // RV-H H7: C и Hex — инструментальные окна (`show_c` / `show_hex`); в
            // док их не вставляет ничто, а раскладка с ними мигрирует при
            // загрузке (`tiles::load`). Здесь — только подпись.
            Pane::C | Pane::Hex => {
                let key = if *pane == Pane::C { Key::PaneC } else { Key::PaneHex };
                ui.label(RichText::new(self.locale.t(key)).color(muted()));
            }
            Pane::Listing => {
                Frame::new().inner_margin(Margin::symmetric(0, 0)).show(ui, |ui| {
                    match (self.image_id, self.doc, self.listing.as_deref_mut()) {
                        (Some(image_id), Some(doc), Some(state)) => {
                            let empty = XrefCache::new();
                            let src = DocSource {
                                doc,
                                functions: self.functions,
                                progress: self.progress,
                                xrefs: self.xrefs.unwrap_or(&empty),
                                data_names: self.data_names,
                                agent_marks: self.agent_marks,
                            };
                            self.listing_out = Some(crate::listing_pane::show(
                                ui,
                                image_id,
                                self.va_bits,
                                &src,
                                state,
                            ));
                        }
                        _ => {
                            let key = if self.analysis_open {
                                Key::StateComputing
                            } else {
                                Key::SampleLockedHint
                            };
                            ui.label(RichText::new(self.locale.t(key)).color(muted()));
                        }
                    }
                });
            }
            Pane::Graph => {
                Frame::new().inner_margin(Margin::symmetric(10, 8)).show(ui, |ui| {
                    cfg_graph_pane(
                        ui,
                        self.view,
                        self.locale,
                        &mut self.click_graph,
                        self.analysis_open,
                        self.cfg_graph.as_deref_mut(),
                        self.cfg_config.as_deref_mut(),
                        self.cfg_graph_cache.as_deref_mut(),
                    )
                });
            }
        }
        drag
    }

    fn gap_width(&self, _style: &egui::Style) -> f32 {
        2.0
    }

    fn is_tab_closable(&self, _tiles: &egui_tiles::Tiles<Pane>, _tile_id: TileId) -> bool {
        // Built-in analysis panes — no tab close ×.
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropAction {
    Open,
    AddToProject,
}

fn is_vectre_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("vectre"))
        .unwrap_or(false)
}

fn classify_drop(path: &Path, project_open: bool) -> DropAction {
    if is_vectre_path(path) {
        DropAction::Open
    } else if project_open {
        DropAction::AddToProject
    } else {
        DropAction::Open
    }
}

fn paint_drop_overlay(ui: &Ui, locale: Locale, project_open: bool, hovered: &[egui::HoveredFile]) {
    let hint = if hovered.iter().any(|f| f.path.as_ref().is_some_and(|p| is_vectre_path(p))) {
        locale.t(Key::DropOpenProject)
    } else if project_open {
        locale.t(Key::DropAddToProject)
    } else {
        locale.t(Key::DropOpen)
    };
    let screen = ui.ctx().viewport_rect();
    egui::Area::new(egui::Id::new("vect_drop_overlay"))
        .order(egui::Order::Foreground)
        .fixed_pos(screen.min)
        .show(ui.ctx(), |ui| {
            ui.painter().rect_filled(screen, 0.0, Color32::from_rgba_unmultiplied(20, 24, 32, 160));
            let galley =
                ui.painter().layout_no_wrap(hint.to_owned(), FontId::proportional(18.0), ink());
            let pos = screen.center() - galley.size() * 0.5;
            ui.painter().galley(pos, galley, ink());
        });
}

/// Ключи диалогов App в [`crate::dialogs`].
const DLG_OPEN: &str = "app.open";

fn vectre_dialog(start: &Path) -> rfd::FileDialog {
    let mut dialog =
        rfd::FileDialog::new().set_title("VectRE").add_filter("VectRE project", &["vectre"]);
    if start.exists() {
        dialog = dialog.set_directory(start);
    }
    dialog
}

fn sample_dialog(start: &Path) -> rfd::FileDialog {
    let mut dialog = rfd::FileDialog::new()
        .set_title("VectRE")
        .add_filter("Images", &["exe", "dll", "sys", "dmp", "bin"])
        .add_filter("VectRE project", &["vectre"])
        .add_filter("All", &["*"]);
    if start.exists() {
        dialog = dialog.set_directory(start);
    }
    dialog
}

/// Drag handle for egui_tiles docking. Grab the title strip to tear off / retile.
fn pane_drag_header(ui: &mut Ui, title: &str) -> UiResponse {
    let height = 28.0;
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), height), Sense::click_and_drag());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, chrome_bg());
    painter.hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, hair()));
    // Grip: two short vertical ticks (readable, not a checkbox-like glyph).
    let gx = rect.left() + 12.0;
    let cy = rect.center().y;
    let grip = Stroke::new(1.5, muted());
    painter.line_segment([egui::pos2(gx, cy - 5.0), egui::pos2(gx, cy + 5.0)], grip);
    painter.line_segment([egui::pos2(gx + 4.0, cy - 5.0), egui::pos2(gx + 4.0, cy + 5.0)], grip);
    painter.text(
        egui::pos2(rect.left() + 24.0, rect.center().y),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(12.0),
        ink(),
    );
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
    }
    if response.dragged() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
    }
    if response.drag_started() { UiResponse::DragStarted } else { UiResponse::None }
}

/// Панель CFG на `egui-graph`: тулбар с чекбоксами (миникарта / пульс
/// / T·F / направление / рёбра / статистика) + сам граф. Раскладка
/// Sugiyama + ортогональный роутинг рёбер, LOD, миникарта. Клик по
/// строке блока — переход листинга (внешний `listing_goto` через
/// `click_graph`). `state`/`config` — свои у образа (см. `ImageTables`).
#[allow(clippy::too_many_arguments)] // panel wiring: state + config + cache split across ImageTables
fn cfg_graph_pane(
    ui: &mut Ui,
    view: &ViewState,
    loc: Locale,
    click: &mut Option<u64>,
    analysis_open: bool,
    state: Option<&mut egui_graph::GraphState>,
    config: Option<&mut egui_graph::GraphConfig>,
    cache: Option<&mut Option<(GraphKey, egui_graph::Graph<u64>)>>,
) {
    match view.current_snapshot() {
        None if !analysis_open => {
            ui.label(RichText::new(loc.t(Key::SampleLockedHint)).color(muted()));
        }
        None | Some(LoadState::Loading) => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(muted()));
        }
        // Light-снимок автоанализа — без CFG для показа; ждём полный.
        Some(LoadState::Ready(snap)) if snap.light => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(muted()));
        }
        Some(LoadState::Failed(err)) => {
            ui.label(RichText::new(err).color(danger()));
        }
        Some(LoadState::Ready(snap)) if snap.cfg.is_empty() => {
            ui.label(RichText::new(loc.t(Key::StateEmpty)).color(muted()));
        }
        Some(LoadState::Ready(snap)) => {
            let (Some(state), Some(config), Some(cache)) = (state, config, cache) else {
                ui.label(RichText::new(loc.t(Key::StateEmpty)).color(muted()));
                return;
            };
            // Ключ кэша ([`GraphKey`]) — entry-блок функции и содержимое
            // снимка. Раньше `Graph::new()` строился каждый кадр,
            // `ensure_layout` делал полный re-layout, `fit_on_change`
            // затирал камеру пользователя. Теперь граф пересобирается при
            // смене функции (и тогда `fit_all()` ровно один раз) или её
            // снимка: light → full (токены в теле узлов), перепечатка с
            // новыми именами (RV-H H3) — камера пользователя остаётся.
            let Some(entry) = snap.cfg.iter().find(|b| Some(b.id) == snap.cfg_entry) else {
                ui.label(RichText::new(loc.t(Key::StateEmpty)).color(muted()));
                return;
            };
            let key = GraphKey::new(entry.start, (snap.light, snap.names_version));
            if cache.as_ref().map(|(k, _)| *k) != Some(key) {
                let bits = view.current_image().map_or(64, |img| img.bits);
                let g = crate::graph::cfg_graph(snap, bits);
                if g.node_count() == 0 {
                    ui.label(RichText::new(loc.t(Key::StateEmpty)).color(muted()));
                    return;
                }
                let same_function = cache.as_ref().is_some_and(|(k, _)| k.func == key.func);
                *cache = Some((key, g));
                if !same_function {
                    state.fit_all();
                }
            }
            let g = &cache.as_ref().expect("cache set above").1;
            let out = crate::graph::toolbar_ui(ui, loc, config);
            crate::graph::apply_toolbar(out, state);
            let theme = crate::graph::graph_theme();
            let events = egui_graph::graph_view(ui, egui::Id::new("cfg"), g, config, &theme, state);
            // Клик по строке блока — переход листинга по её адресу
            // (`data` = VA, кладётся в `line(addr)` при сборке body).
            // `NO_DATA` — строка без адреса (у наших строк его не бывает,
            // но мост так помечает метки/разделители): не переход.
            if let Some((_node, _line, addr)) = events.line_clicked
                && addr != egui_graph::body::NO_DATA
            {
                *click = Some(addr);
            }
            // Клик по узлу без попадания в конкретную строку — переход на
            // начало блока (payload узла = start).
            if let Some(id) = events.clicked
                && let Some(node) = g.node(id)
            {
                *click = Some(node.payload);
            }
        }
    }
}

/// Строка состояния внутри блока («поиск функций…», имя файла, ошибка,
/// «пусто»): одна строка с отступом от рамки, длинное — обрезается, не
/// переносится.
fn pane_state_line(ui: &mut Ui, text: impl Into<String>, color: Color32) {
    Frame::NONE.inner_margin(Margin::symmetric(6, 4)).show(ui, |ui| {
        ui.add(Label::new(RichText::new(text).size(12.0).color(color)).truncate());
    });
}

/// Что показать в блоке Функций, пока список ищется: worker шлёт детали
/// вида `D:\…\lua-x64-O2.exe` — от пути остаётся имя файла; прочие детали
/// («12 functions», «autoanalyze 0 / 3») — как есть.
fn loading_line(detail: &str) -> &str {
    let path = Path::new(detail);
    let looks_like_path = path.is_absolute()
        || detail.contains('\\')
        || (detail.contains('/') && path.extension().is_some());
    if looks_like_path && let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        return name;
    }
    detail
}

/// Образ, о котором сообщение воркера, — для сообщений, создающих или
/// меняющих состояние образа. `None` для общих: открытие, добавление /
/// удаление в проекте, закрытие у воркера.
/// Образ, от имени вкладки которого идёт задание пула (и чей ответ надо
/// сверять с эпохой вкладки). Записи в проект и его открытие — не задания
/// вкладки: их ответы (ошибки сохранения) нужны и после её закрытия.
fn job_image(job: &Job) -> Option<u64> {
    match job {
        Job::ProbeSample { image_id, .. }
        | Job::LoadFunctions { image_id, .. }
        | Job::Snapshot { image_id, .. }
        | Job::Search { image_id, .. }
        | Job::LoadCatalog { image_id, .. }
        | Job::LoadStrings { image_id }
        | Job::StringXrefs { image_id, .. }
        | Job::DataNames { image_id }
        | Job::ListingChunk { image_id, .. }
        | Job::Xrefs { image_id, .. }
        | Job::ApplySeeds { image_id, .. }
        | Job::RefreshFunctions { image_id }
        | Job::VerifySampleChecksum { image_id, .. }
        | Job::Agent { image_id, .. } => Some(*image_id),
        Job::Open { .. }
        | Job::AddImage { .. }
        | Job::RemoveImage { .. }
        | Job::MoveImage { .. }
        | Job::CloseImage { .. }
        | Job::PersistFunctionIndex { .. }
        | Job::ReloadProjectOverlay { .. }
        | Job::PeekProjectImages { .. }
        | Job::ProjectFile { .. }
        | Job::RenameFunction { .. }
        | Job::SetComment { .. }
        | Job::MakeFunction { .. } => None,
    }
}

fn msg_image(msg: &Msg) -> Option<u64> {
    match msg {
        Msg::Progress { task, .. } => task.image_id(),
        Msg::SampleProbed { image_id, .. }
        | Msg::FunctionsPartial { image_id, .. }
        | Msg::Functions { image_id, .. }
        | Msg::Snapshot { image_id, .. }
        | Msg::Superseded { image_id, .. }
        | Msg::Search { image_id, .. }
        | Msg::SearchFailed { image_id, .. }
        | Msg::Failed { image_id, .. }
        | Msg::FunctionIndexSaved { image_id, .. }
        | Msg::Catalog { image_id, .. }
        | Msg::CatalogFailed { image_id, .. }
        | Msg::Strings { image_id, .. }
        | Msg::StringsFailed { image_id, .. }
        | Msg::StringXrefs { image_id, .. }
        | Msg::DataNames { image_id, .. }
        | Msg::CommentSet { image_id, .. }
        | Msg::UserFunctionAdded { image_id, .. }
        | Msg::ListingChunk { image_id, .. }
        | Msg::Renamed { image_id, .. }
        | Msg::ListingChunkFailed { image_id, .. }
        | Msg::ChecksumVerified { image_id, .. }
        | Msg::SeedsUnreadable { image_id, .. }
        | Msg::Perf { image_id, .. }
        | Msg::SeedsApplied { image_id, .. }
        | Msg::FunctionsDelta { image_id, .. }
        | Msg::Xrefs { image_id, .. } => Some(*image_id),
        Msg::Opened { image_id, .. } => Some(*image_id),
        Msg::OpenedProject { .. }
        | Msg::OpenedScratch { .. }
        | Msg::OpenFailed { .. }
        | Msg::AddedImage { .. }
        | Msg::RemovedImage { .. }
        | Msg::MovedImage { .. }
        | Msg::ImageClosed { .. }
        | Msg::ProjectOverlayReloaded { .. }
        | Msg::ProjectOverlayFailed { .. }
        | Msg::ProjectImages { .. }
        | Msg::ProjectFileDone { .. }
        | Msg::WorkerPanicked { .. } => None,
    }
}

/// Полоса навигатора: занятость текущей вкладки, иначе — общая (открытие
/// проекта, проба образца). Фоновые вкладки на полосу не попадают.
fn strip_analysis_of<'a>(
    global: &'a AnalysisState,
    per_image: &'a HashMap<u64, AnalysisState>,
    current: Option<u64>,
) -> &'a AnalysisState {
    match current.and_then(|id| per_image.get(&id)) {
        Some(state) if state.is_busy() => state,
        _ => global,
    }
}

/// Текст полосы автоанализа: «autoanalyze done / total» — только реальные числа.
fn autoanalyze_detail(done: usize, total: usize) -> String {
    format!("autoanalyze {done} / {total}")
}

/// Пиковое число параллельных `Job::Snapshot { light: true }` в
/// автоанализе. F6 аудита autoanalyze (2026-09-22): раньше жёсткий
/// `MAX_INFLIGHT = 4` простаивал 12 ядер на 16-ядерной машине.
/// Берём фактическое число ядер и ограничиваем `[4, 8]`: не задираем
/// пиковую нагрузку на CPU (пользователь: 15-32% при анализе —
/// норма), но удваиваем throughput на современных машинах.
///
/// В тестовой сборке — константа `4`, чтобы регрессии на очередь
/// автоанализа проверялись детерминированно, независимо от машины
/// CI.
///
/// 2026-09-25 (модель памяти, `docs/architecture/2026-09-25-memory-model.md`):
/// окно — не число ядер, а глубина конвейера. Нагрузку CPU ограничивает
/// пул воркера (`available_parallelism().clamp(2, 8)` потоков), а окно
/// должно лишь держать каждый поток занятым, пока ответ идёт через кадр UI
/// и обратно: с окном «= потокам» пул простаивал до следующего кадра после
/// каждого задания (на кадре 16–80 мс — 100–400 функций/с при миллисекундах
/// работы на функцию). Light-задание теперь дёшево и по памяти (только CFG,
/// ответ — статус), так что `PIPELINE_DEPTH` заданий на поток в очереди
/// ничего не стоят; интерактивные задания идут из очереди High раньше.
#[cfg(not(test))]
pub(crate) fn autoanalyze_max_inflight() -> usize {
    const PIPELINE_DEPTH: usize = 4;
    let threads =
        std::thread::available_parallelism().map_or(4, std::num::NonZero::get).clamp(2, 8);
    threads * PIPELINE_DEPTH
}

/// Тестовый форс: детерминированный `4` — тесты на конкретные числа
/// в очереди/полёте (`kick_autoanalyze_serves_the_current_tab_first…`,
/// `paused_autoanalyze_sends_nothing_until_resumed`) не должны прыгать
/// от числа ядер CI-раннера.
#[cfg(test)]
pub(crate) fn autoanalyze_max_inflight() -> usize {
    4
}

pub(crate) fn names_va(view: &ViewState, image_id: u64) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    if let Some(LoadState::Ready(rows)) = view.functions_of(image_id) {
        for row in rows {
            out.insert(row.addr, row.name.clone());
        }
    }
    out
}

impl App {
    /// Разделяемый `Arc` для карты VA → имя функции образа — общий
    /// адресат `Job::Snapshot::names`, `Job::Xrefs::names`,
    /// `Job::ListingChunk::names`, `Job::Search::names`. Ленивая сборка
    /// (первое обращение), пересборка при смене версии имён образа
    /// (RV-H H3). Стоимость на job'е — `Arc::clone` (24 байта);
    /// раньше `names_va` строила fresh 28k-entry `BTreeMap` **на каждое
    /// задание** — на прогоне автоанализа это давало 28k × 28k String-
    /// клонов (F1 аудита autoanalyze, 2026-09-22).
    pub(crate) fn names_arc(&mut self, image_id: u64) -> Arc<BTreeMap<u64, String>> {
        let version = self.view.names_version(image_id);
        if let Some((v, arc)) = self.names_arc_cache.get(&image_id)
            && *v == version
        {
            return Arc::clone(arc);
        }
        let arc = Arc::new(names_va(&self.view, image_id));
        self.names_arc_cache.insert(image_id, (version, Arc::clone(&arc)));
        arc
    }

    /// RV-H H3 (17): имена образа сменились (переименование, «Сделать
    /// функцией» и её откат, reload проекта). Снимки, графы, поиск и карта
    /// имён ключуются версией имён сами; здесь — то, что версии не знает:
    /// чанки листинга (заголовки и операнды вызовов любой функции) и
    /// ответы перекрёстков.
    fn names_changed(&mut self, image_id: u64) {
        if let Some(doc) = self.docs.get_mut(&image_id) {
            doc.clear_chunks();
        }
        self.doc_requested.retain(|(img, _)| *img != image_id);
        self.xrefs.remove(&image_id);
        self.xrefs_requested.retain(|(img, _)| *img != image_id);
    }
}

/// Seed'ы проекта (`image_id → ключи`, как их отдаёт `Project::user_functions`)
/// множествами — сравнение reload'а и множество живого слота (MG-1).
fn seeds_by_image(user_functions: BTreeMap<u64, Vec<u64>>) -> BTreeMap<u64, BTreeSet<u64>> {
    user_functions
        .into_iter()
        .filter(|(_, rvas)| !rvas.is_empty())
        .map(|(id, rvas)| (id, rvas.into_iter().collect()))
        .collect()
}

fn sidecar_pdb_path(image: &Path) -> Option<PathBuf> {
    let pdb = image.with_extension("pdb");
    pdb.is_file().then_some(pdb)
}

#[cfg(test)]
#[path = "app_autoanalyze_memory.rs"]
mod autoanalyze_memory;

#[cfg(test)]
#[path = "app_live_seeds_test.rs"]
mod live_seeds_test;

#[cfg(test)]
#[path = "app_frame_cost.rs"]
mod frame_cost;

#[cfg(test)]
#[path = "app_panes_test.rs"]
mod panes_test;

#[path = "app_agent.rs"]
mod agent;

mod aa_start;

#[cfg(all(test, windows))]
#[path = "app_cpu_cost.rs"]
mod cpu_cost;

#[cfg(test)]
mod tests {
    mod uifix;

    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn new_does_not_open_on_the_ui_thread() {
        let mut app = App::new(|| {});
        app.queue_open(PathBuf::from("no-such-vect-ui-app-open.exe"));
        assert!(app.error.is_none());
        assert!(app.view.images().is_empty());
    }

    #[test]
    fn default_nav_is_workspace_expanded() {
        let app = App::new(|| {});
        assert_eq!(app.nav.selected, NavItem::Workspace);
        assert!(!app.nav.collapsed);
        assert!(!app.console_open);
        assert!(!app.confirm.open);
        assert!(!app.c_open);
        assert!(
            crate::nav::NavVisibility::all().contains(&app.settings.application.nav_visibility)
        );
        assert!(Locale::all().contains(&app.locale()));
        assert!(!app.settings_open);
    }

    #[test]
    fn switching_language_updates_lookups_without_restart() {
        let mut app = App::new(|| {});
        app.settings.application.language = Locale::En;
        assert_eq!(app.locale().t(Key::SymbolsHeader), "Functions");
        assert_eq!(app.locale().t(Key::LibraryProject), "PROJECT");
        app.settings.application.language = Locale::Ru;
        assert_eq!(app.locale().t(Key::SymbolsHeader), "Функции");
        assert_eq!(app.locale().t(Key::LibraryProject), "ПРОЕКТ");
    }

    #[test]
    fn classify_drop_vectre_always_opens() {
        assert_eq!(classify_drop(Path::new("foo.vectre"), true), DropAction::Open);
        assert_eq!(classify_drop(Path::new("foo.vectre"), false), DropAction::Open);
    }

    #[test]
    fn loading_line_keeps_only_the_file_name_of_a_path() {
        // Владелец: состояние загрузки печатало полный путь в две строки.
        assert_eq!(loading_line(r"D:\GitHub\corpus\build\lua-x64-O2.exe"), "lua-x64-O2.exe");
        assert_eq!(loading_line("/home/u/bin/lua.exe"), "lua.exe");
        assert_eq!(loading_line("corpus/build/lua.exe"), "lua.exe");
        assert_eq!(loading_line("12 functions"), "12 functions");
        assert_eq!(loading_line("autoanalyze 0 / 3"), "autoanalyze 0 / 3");
        assert_eq!(loading_line(""), "");
    }

    #[test]
    fn classify_drop_image_adds_only_with_project() {
        assert_eq!(classify_drop(Path::new("a.exe"), true), DropAction::AddToProject);
        assert_eq!(classify_drop(Path::new("a.exe"), false), DropAction::Open);
    }

    #[test]
    fn a_superseded_snapshot_is_requested_again_when_the_user_returns() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        let a = main_row();
        let b = crate::view::FunctionRow::folded(0x1400_2000, 0x1400_0000, Some("second"), None);
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![a.clone(), b.clone()], None);

        assert!(app.view.select_function(a.rva));
        app.request_missing();
        assert!(matches!(
            app.view.snapshot_of(crate::SCRATCH_IMAGE_ID, a.rva),
            Some(LoadState::Loading)
        ));

        assert!(app.view.select_function(b.rva));
        app.request_missing();
        // The worker reports A's job as superseded by B's newer generation.
        app.handle_msg(Msg::Superseded { image_id: crate::SCRATCH_IMAGE_ID, rva: a.rva });

        assert!(app.view.select_function(a.rva));
        assert_eq!(
            app.view.needs_snapshot().map(|(_, _, rva)| rva),
            Some(a.rva),
            "A must be asked for again, not stuck in Loading"
        );
    }

    #[test]
    fn autoanalyze_progress_counts_finished_snapshots_out_of_the_total() {
        // Раньше доля была `1 − left/(left+1)` — не зависела от total и врала.
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        let base = 0x1400_0000;
        let rows: Vec<crate::view::FunctionRow> = [0x1000u64, 0x2000, 0x3000]
            .iter()
            .map(|rva| crate::view::FunctionRow::folded(base + rva, base, None, None))
            .collect();
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, rows, None);

        app.enqueue_autoanalyze(crate::SCRATCH_IMAGE_ID);
        let cur = app.strip_analysis().current.as_ref().expect("autoanalyze is running");
        assert_eq!(cur.detail, "autoanalyze 0 / 3");
        assert_eq!(cur.frac, 0.0);

        app.handle_msg(Msg::Snapshot {
            image_id: crate::SCRATCH_IMAGE_ID,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        let cur = app.strip_analysis().current.as_ref().expect("still running");
        assert_eq!(cur.detail, "autoanalyze 1 / 3");
        assert!((cur.frac - 1.0 / 3.0).abs() < 1e-6, "{}", cur.frac);

        app.handle_msg(Msg::Failed {
            image_id: crate::SCRATCH_IMAGE_ID,
            rva: Some(0x2000),
            err: "x".into(),
        });
        let cur = app.strip_analysis().current.as_ref().expect("still running");
        assert_eq!(cur.detail, "autoanalyze 2 / 3", "a failure is finished work too");

        app.handle_msg(Msg::Snapshot {
            image_id: crate::SCRATCH_IMAGE_ID,
            rva: 0x3000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert!(app.strip_analysis().current.is_none(), "all three done → strip finished");
        assert!(!app.wants_animation());
    }

    fn six_rows() -> Vec<crate::view::FunctionRow> {
        let base = 0x1400_0000;
        (1..=6u64)
            .map(|i| crate::view::FunctionRow::folded(base + i * 0x1000, base, None, None))
            .collect()
    }

    /// LOG-1: отчёты, опубликованные для образа `image` (слушатель процесса
    /// общий — тесты различают свои по имени образа).
    struct PerfCapture {
        seen: Arc<std::sync::Mutex<Vec<vect_perf::PerfReport>>>,
        id: vect_perf::ListenerId,
    }

    impl PerfCapture {
        fn of(image: &'static str) -> Self {
            let seen: Arc<std::sync::Mutex<Vec<vect_perf::PerfReport>>> = Arc::default();
            let id = vect_perf::add_listener({
                let seen = Arc::clone(&seen);
                move |r: &vect_perf::PerfReport| {
                    if r.image == image {
                        seen.lock().unwrap().push(r.clone());
                    }
                }
            });
            Self { seen, id }
        }

        fn of_phase(&self, phase: vect_perf::Phase) -> Vec<vect_perf::PerfReport> {
            self.seen.lock().unwrap().iter().filter(|r| r.phase == phase).cloned().collect()
        }
    }

    impl Drop for PerfCapture {
        fn drop(&mut self) {
            vect_perf::remove_listener(self.id);
        }
    }

    fn walk_of(r: &vect_perf::PerfReport) -> vect_perf::WalkStats {
        match &r.detail {
            vect_perf::Detail::Walk(w) => w.clone(),
            other => panic!("not a walk: {other:?}"),
        }
    }

    fn light_reply(app: &mut App, image_id: u64, rva: u64) {
        app.handle_msg(Msg::Snapshot { image_id, rva, snap: light_snapshot(), open_gen: 0 });
    }

    /// Прогон автоанализа пишет один отчёт, когда кончается: пауза — отдельно
    /// от активного времени, отказ снимка — `failed`, а ответы, вернувшиеся
    /// во время паузы, досчитываются после продолжения (раньше прогон,
    /// поставленный на паузу с работой в полёте, кончался на «N−k / N»).
    #[test]
    fn an_autoanalyze_run_reports_once_with_the_pause_apart_and_replies_held_over_it() {
        const NAME: &str = "log1-run.exe";
        let perf = PerfCapture::of(NAME);
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let id = crate::SCRATCH_IMAGE_ID;
        app.analysis_unlocked.insert(id);
        app.view.add_scratch(scratch_tab(NAME));
        app.view.set_functions(id, six_rows(), None);
        app.enqueue_autoanalyze(id);
        assert_eq!(inflight_of(&app, id), 4);

        app.set_autoanalyze_paused(id, true);
        light_reply(&mut app, id, 0x1000);
        app.handle_msg(Msg::Failed { image_id: id, rva: Some(0x2000), err: "boom".into() });
        assert_eq!(app.autoanalyze[&id].done, 0, "the strip is frozen while paused (D2-B5)");
        thread::sleep(Duration::from_millis(40));
        app.set_autoanalyze_paused(id, false);
        assert_eq!(app.autoanalyze[&id].done, 2, "replies held over the pause count on resume");
        assert!(perf.of_phase(vect_perf::Phase::Autoanalyze).is_empty(), "not finished yet");

        for rva in [0x3000, 0x4000, 0x5000, 0x6000] {
            light_reply(&mut app, id, rva);
        }
        assert!(!app.aa_active(id));
        assert_eq!(app.autoanalyze[&id].done, 6, "the run ends at N / N");
        let runs = perf.of_phase(vect_perf::Phase::Autoanalyze);
        assert_eq!(runs.len(), 1, "one report per run: {runs:?}");
        let r = &runs[0];
        assert_eq!(r.outcome, vect_perf::Outcome::Completed);
        let w = walk_of(r);
        assert_eq!((w.done, w.failed, w.cancelled, w.total), (5, 1, 0, 6));
        assert!(w.paused >= Duration::from_millis(40), "{w:?}");
        assert_eq!(r.active(), r.wall - w.paused);
        assert!(r.machine_line().contains(" outcome=completed "));
        // Позднее обновление полосы (settle) второго отчёта не пишет.
        app.autoanalyze_settle(id);
        assert_eq!(perf.of_phase(vect_perf::Phase::Autoanalyze).len(), 1);
    }

    /// Вкладка, закрытая посреди прогона, — отчёт `tab_closed` со сделанным
    /// и оставшимся, затем итог вкладки; новый прогон поверх идущего —
    /// `restarted`.
    #[test]
    fn a_tab_closed_mid_run_reports_the_run_and_the_session() {
        const NAME: &str = "log1-close.exe";
        let perf = PerfCapture::of(NAME);
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let id = crate::SCRATCH_IMAGE_ID;
        app.analysis_unlocked.insert(id);
        app.view.add_scratch(scratch_tab(NAME));
        app.view.set_functions(id, six_rows(), None);
        // Итог вкладки начинается с `LoadFunctions`; открытие и поиск App
        // узнаёт из `Msg::Perf` воркера.
        app.perf_sessions.insert(
            id,
            PerfSession {
                image: NAME.into(),
                sha: None,
                started: Instant::now(),
                stats: vect_perf::SessionStats::default(),
                peak: None,
            },
        );
        let worker_report = |phase, detail| vect_perf::PerfReport {
            phase,
            image: NAME.into(),
            sha: None,
            outcome: vect_perf::Outcome::Completed,
            wall: Duration::from_millis(30),
            cpu: None,
            peak_private: Some(64 << 20),
            detail,
        };
        app.handle_msg(Msg::Perf {
            image_id: id,
            report: Box::new(worker_report(
                vect_perf::Phase::Open,
                vect_perf::Detail::Open(vect_perf::OpenStats { file_size: None, parsed: None }),
            )),
        });
        app.handle_msg(Msg::Perf {
            image_id: id,
            report: Box::new(worker_report(
                vect_perf::Phase::Discovery,
                vect_perf::Detail::Discovery(vect_perf::DiscoveryStats {
                    functions: 6,
                    cached: false,
                    sources: None,
                }),
            )),
        });

        app.enqueue_autoanalyze(id);
        light_reply(&mut app, id, 0x1000);
        app.enqueue_autoanalyze(id);
        let runs = perf.of_phase(vect_perf::Phase::Autoanalyze);
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].outcome, vect_perf::Outcome::Restarted);
        assert_eq!(walk_of(&runs[0]).done, 1);

        // Второй прогон: функции, чьи снимки ещё в полёте у первого, в его
        // очередь не попали; ответ такого снимка второму не засчитывается.
        let total = app.autoanalyze[&id].total;
        assert!(total >= 2, "{total}");
        light_reply(&mut app, id, 0x1000);
        light_reply(&mut app, id, 0x2000);
        app.forget_image(id);
        let runs = perf.of_phase(vect_perf::Phase::Autoanalyze);
        assert_eq!(runs.len(), 2, "{runs:?}");
        assert_eq!(runs[1].outcome, vect_perf::Outcome::TabClosed);
        let w = walk_of(&runs[1]);
        assert_eq!((w.done, w.failed, w.cancelled, w.total), (1, 0, total - 1, total), "{w:?}");
        assert!(runs[1].human_line(vect_perf::Lang::En).contains("tab closed after"));

        let sessions = perf.of_phase(vect_perf::Phase::Session);
        assert_eq!(sessions.len(), 1, "{sessions:?}");
        let s = &sessions[0];
        assert_eq!(s.outcome, vect_perf::Outcome::TabClosed);
        let vect_perf::Detail::Session(st) = &s.detail else { panic!("{s:?}") };
        assert_eq!(st.open, Some(Duration::from_millis(30)));
        assert_eq!(st.discovery, Some(Duration::from_millis(30)));
        assert_eq!(st.functions, Some(6));
        assert_eq!((st.autoanalyze_runs, st.autoanalyzed), (2, 2));
        assert!(s.peak_private >= Some(64 << 20));
        assert!(!app.perf_sessions.contains_key(&id), "the session is forgotten with the tab");
        app.forget_image(id);
        assert_eq!(perf.of_phase(vect_perf::Phase::Session).len(), 1, "one summary per tab");
    }

    fn inflight_of(app: &App, image_id: u64) -> usize {
        app.autoanalyze_inflight.iter().filter(|(img, _)| *img == image_id).count()
    }

    fn queued_of(app: &App, image_id: u64) -> usize {
        app.autoanalyze.get(&image_id).map_or(0, |s| s.queue.len())
    }

    #[test]
    fn autoanalyze_of_the_first_image_survives_a_second_open() {
        // Владелец 2026-09-18: второй модуль, брошенный без проекта, заменял
        // первый, и его анализ пропадал.
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let a = crate::SCRATCH_IMAGE_ID;
        app.analysis_unlocked.insert(a);
        app.view.add_scratch(scratch_tab("a.exe"));
        app.view.set_functions(a, six_rows(), None);
        app.enqueue_autoanalyze(a);
        assert_eq!(inflight_of(&app, a), 4);
        assert_eq!(queued_of(&app, a), 2);

        let b = scratch_tab_id("b.exe", crate::SCRATCH_ID_BASE | 2);
        app.handle_msg(Msg::OpenedScratch { image: b.clone() });
        assert_eq!(app.view.images().len(), 2, "two tabs");
        assert_eq!(app.view.current_tab(), Some(b.image_id), "the new sample is selected");
        assert_eq!(inflight_of(&app, a), 4, "A's in-flight jobs are not forgotten");
        assert_eq!(queued_of(&app, a), 2, "A's queue is not cleared");
        assert!(app.image_analysis[&a].is_busy(), "A's progress state is still running");

        // A's snapshots keep landing, are counted and refill the window.
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert!(matches!(app.view.snapshot_of(a, 0x1000), Some(LoadState::Ready(_))));
        assert_eq!(app.autoanalyze[&a].done, 1);
        assert_eq!(app.image_analysis[&a].current.as_ref().unwrap().detail, "autoanalyze 1 / 6");
        assert_eq!(inflight_of(&app, a), 4);
        assert_eq!(queued_of(&app, a), 1);
        assert_eq!(app.aa_progress(a), Some((1, 6)), "the tab dot tip of the background tab");
        assert_eq!(app.aa_progress(b.image_id), None);

        // The same file dropped again: its tab is selected, nothing restarts.
        app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
        assert_eq!(app.view.images().len(), 2, "no duplicate tab");
        assert_eq!(app.view.current_tab(), Some(a));
        assert_eq!(inflight_of(&app, a), 4);
        assert_eq!(queued_of(&app, a), 1);
        assert_eq!(app.autoanalyze[&a].done, 1);
    }

    /// The flake of `two_real_samples_analyze_side_by_side_without_a_project`
    /// under load: the last queued function of B got an interactive full
    /// snapshot while A's jobs filled the in-flight window. The kick that
    /// later retired it from B's queue ran on A's reply, so B's run ended
    /// without its settle — B's strip stayed «autoanalyze 0 / 1» forever, no
    /// autosave, no completion cue.
    #[test]
    fn a_run_retired_by_a_full_snapshot_under_a_full_window_still_finishes() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let a = crate::SCRATCH_IMAGE_ID;
        let b = crate::SCRATCH_ID_BASE | 2;
        app.analysis_unlocked.extend([a, b]);
        app.view.add_scratch(scratch_tab("a.exe"));
        app.view.add_scratch(scratch_tab_id("b.exe", b));
        app.view.set_functions(a, six_rows(), None);
        app.view.set_functions(b, six_rows()[..1].to_vec(), None);
        app.enqueue_autoanalyze(a);
        app.enqueue_autoanalyze(b);
        assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (0, 1), "no slot free for B");
        assert!(app.image_analysis.get(&b).is_some_and(AnalysisState::is_busy));

        // The user's click on B's only function: its full snapshot arrives
        // while A still holds the whole window.
        app.view.set_snapshot_loading(b, 0x1000);
        let full = crate::view::FunctionSnapshot { light: false, ..light_snapshot() };
        app.handle_msg(Msg::Snapshot { image_id: b, rva: 0x1000, snap: full, open_gen: 0 });
        // A slot frees: that kick retires B's queued function (already full).
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert!(!app.aa_active(b), "B has nothing left");
        assert!(
            !app.image_analysis.get(&b).is_some_and(AnalysisState::is_busy),
            "B's run is over, its strip must be too: {:?}",
            app.image_analysis.get(&b).and_then(|s| s.current.as_ref()).map(|c| &c.detail)
        );
        assert_eq!(app.autoanalyze[&b].done, app.autoanalyze[&b].total, "1 / 1, not 0 / 1");
    }

    #[test]
    fn kick_autoanalyze_serves_the_current_tab_first_and_pauses_per_image() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let a = crate::SCRATCH_IMAGE_ID;
        let b = crate::SCRATCH_ID_BASE | 2;
        app.analysis_unlocked.extend([a, b]);
        app.view.add_scratch(scratch_tab("a.exe"));
        app.view.add_scratch(scratch_tab_id("b.exe", b));
        app.view.set_functions(a, six_rows(), None);
        app.view.set_functions(b, six_rows()[..3].to_vec(), None);
        assert_eq!(app.view.current_tab(), Some(b));

        app.enqueue_autoanalyze(a);
        assert_eq!((inflight_of(&app, a), queued_of(&app, a)), (4, 2), "A fills the window");
        app.enqueue_autoanalyze(b);
        assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (0, 3), "no slot free for B");

        // A slot frees: the current tab (B) is served before A's remaining queue.
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (1, 2));
        assert_eq!((inflight_of(&app, a), queued_of(&app, a)), (3, 2));

        // Pause is per image: B paused, A keeps flowing even while B is current.
        app.set_autoanalyze_paused(b, true);
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x2000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (1, 2), "B sends nothing");
        assert_eq!((inflight_of(&app, a), queued_of(&app, a)), (3, 1), "A took the slot");
        assert!(app.autoanalyze[&b].paused && !app.autoanalyze[&a].paused);

        // Resume B: it refills the window first again.
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x3000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert_eq!((inflight_of(&app, a), queued_of(&app, a)), (3, 0));
        app.set_autoanalyze_paused(b, false);
        assert_eq!(app.autoanalyze_inflight.len(), 4, "the window is full again");
        assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (1, 2), "…but B had no free slot");
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x4000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (2, 1));

        // Switching to A does not change which jobs are already out.
        assert!(app.view.select_tab(a));
        for rva in [0x5000u64, 0x6000] {
            app.handle_msg(Msg::Snapshot { image_id: a, rva, snap: light_snapshot(), open_gen: 0 });
        }
        assert_eq!(inflight_of(&app, a), 0);
        assert!(!app.image_analysis[&a].is_busy(), "A is done → its strip finished");
        assert!(app.image_analysis[&b].is_busy(), "B still runs");
        assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (3, 0));
    }

    #[test]
    fn autoanalysis_completion_plays_the_cue_once_per_image() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let a = crate::SCRATCH_IMAGE_ID;
        let b = crate::SCRATCH_ID_BASE | 2;
        let c = crate::SCRATCH_ID_BASE | 3;
        app.analysis_unlocked.extend([a, b, c]);
        app.view.add_scratch(scratch_tab("a.exe"));
        app.view.add_scratch(scratch_tab_id("b.exe", b));
        app.view.add_scratch(scratch_tab_id("c.exe", c));
        app.view.set_functions(a, six_rows()[..2].to_vec(), None);
        app.view.set_functions(b, six_rows(), None);
        app.view.set_functions(c, Vec::new(), None);
        let played = |app: &App| app.sound.played.clone();

        // A: two light snapshots drain the run → exactly one cue, in the UI language.
        app.enqueue_autoanalyze(a);
        assert!(played(&app).is_empty(), "enqueue alone is not a completion");
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert!(played(&app).is_empty(), "1 / 2 is not a completion");
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x2000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert_eq!(played(&app), vec![(Cue::AutoanalysisComplete, Locale::Ru)]);

        // An interactive snapshot of A after the run settles the strip again
        // (Progress begins a Snapshot task) — the cue of that run is spent.
        app.handle_msg(Msg::Progress {
            task: crate::analysis::AnalysisTask::Snapshot { image_id: a },
            phase: crate::analysis::AnalysisPhase::Cfg,
            frac: Some(0.5),
            detail: "cfg 0x140001000".into(),
        });
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert!(!app.image_analysis[&a].is_busy(), "the interactive strip settled");
        assert_eq!(played(&app).len(), 1, "a settle after the run does not replay the cue");

        // B: pause with work still queued is not a completion; the resumed
        // run drains → B's own cue, in the language of that moment.
        app.settings.application.language = Locale::En;
        app.enqueue_autoanalyze(b);
        assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (4, 2));
        app.set_autoanalyze_paused(b, true);
        for rva in [0x1000u64, 0x2000, 0x3000, 0x4000] {
            app.handle_msg(Msg::Snapshot { image_id: b, rva, snap: light_snapshot(), open_gen: 0 });
        }
        assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (0, 2), "paused: nothing sent");
        assert!(app.image_analysis[&b].is_busy(), "B's strip stays up while paused");
        assert_eq!(played(&app).len(), 1, "a pause is not a completion");
        app.set_autoanalyze_paused(b, false);
        app.handle_msg(Msg::Snapshot {
            image_id: b,
            rva: 0x5000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert_eq!(played(&app).len(), 1, "5 / 6 is not a completion");
        app.handle_msg(Msg::Snapshot {
            image_id: b,
            rva: 0x6000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert_eq!(
            played(&app),
            vec![(Cue::AutoanalysisComplete, Locale::Ru), (Cue::AutoanalysisComplete, Locale::En)]
        );

        // C: nothing to analyze → no run → no cue, even when an interactive
        // snapshot later settles its strip.
        app.enqueue_autoanalyze(c);
        app.handle_msg(Msg::Progress {
            task: crate::analysis::AnalysisTask::Snapshot { image_id: c },
            phase: crate::analysis::AnalysisPhase::Cfg,
            frac: None,
            detail: "cfg 0x140001000".into(),
        });
        app.handle_msg(Msg::Snapshot {
            image_id: c,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert!(!app.image_analysis[&c].is_busy());
        assert_eq!(played(&app).len(), 2, "an empty queue is not a completion");

        // A second run of A is a new completion.
        app.enqueue_autoanalyze(a);
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x2000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert_eq!(played(&app).len(), 3, "each run of an image cues once");
    }

    #[test]
    fn the_strip_shows_the_current_tabs_analysis_and_a_dot_marks_the_busy_background_tab() {
        let mut app = shell_app();
        let a = crate::SCRATCH_IMAGE_ID;
        let b = crate::SCRATCH_ID_BASE | 2;
        app.analysis_unlocked.insert(b);
        app.view.set_functions(a, six_rows(), None);
        app.view.add_scratch(scratch_tab_id("b.exe", b));
        app.view.set_functions(b, vec![main_row()], None);
        app.enqueue_autoanalyze(a);
        // Frames below poll the real worker, which fails the unknown image's
        // jobs at once; pausing A keeps its queue (and the dot) in place.
        app.set_autoanalyze_paused(a, true);
        assert_eq!(app.view.current_tab(), Some(b));
        assert!(!app.strip_analysis().is_busy(), "B is idle: the strip shows B's navigator");
        assert!(app.wants_animation(), "…but the app still animates A's progress");

        // `egui_tabs::TabControl` рисует точку-статус через `circle_filled`,
        // а не текстовым `•` — так что раньше тест ловил именно наш глиф;
        // после A13 достоверная проверка — состояние `SampleTabs::is_busy`,
        // которое `sync` (внутри `App::ui`) выставляет ровно для фоновых
        // автоанализирующих вкладок. Один кадр — прогоним, чтобы sync
        // случился (`shapes_of` заодно вытянет texture-deltas).
        let ctx = shell_ctx();
        let _ = shapes_of(ctx.run_ui(screen_input(), |ui| {
            let _ = app.ui(ui);
        }));
        assert!(app.sample_tabs.is_busy(a), "A's tab carries the busy dot while B is current");
        assert!(!app.sample_tabs.is_busy(b), "B is current — its progress is on the strip, no dot");

        assert!(app.view.select_tab(a));
        assert!(app.strip_analysis().is_busy(), "A is current: its autoanalyze is on the strip");
        let detail = app.strip_analysis().current.as_ref().unwrap().detail.clone();
        assert!(
            detail.starts_with("autoanalyze ") && detail.ends_with(" / 6"),
            "the strip shows A's own counter: {detail}"
        );
        let _ = shapes_of(ctx.run_ui(screen_input(), |ui| {
            let _ = app.ui(ui);
        }));
        assert!(!app.sample_tabs.is_busy(a), "A is current now — progress on strip, no dot");
    }

    #[test]
    fn closing_a_tab_forgets_its_autoanalyze_and_opening_a_project_keeps_scratch_runs() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let a = crate::SCRATCH_IMAGE_ID;
        app.analysis_unlocked.insert(a);
        app.view.add_scratch(scratch_tab("a.exe"));
        app.view.set_functions(a, six_rows(), None);
        app.enqueue_autoanalyze(a);
        assert_eq!(inflight_of(&app, a), 4);

        app.handle_msg(Msg::OpenedProject {
            path: PathBuf::from("foo.vectre"),
            images: Vec::new(),
            overlay: BTreeMap::new(),
            comments: BTreeMap::new(),
            user_functions: BTreeMap::new(),
        });
        assert_eq!(app.view.project_path(), Some(Path::new("foo.vectre")));
        assert_eq!(app.view.images().len(), 1, "the scratch tab survives the project open");
        assert!(app.analysis_unlocked.contains(&a));
        assert_eq!((inflight_of(&app, a), queued_of(&app, a)), (4, 2));

        app.close_sample_tab(a);
        assert!(app.view.images().is_empty());
        assert!(!app.autoanalyze.contains_key(&a));
        assert_eq!(app.autoanalyze_inflight.len(), 0);
        assert!(!app.image_analysis.contains_key(&a));
        assert_eq!(app.view.entry_of(a), None, "closed tab has no entry via view");

        // The closed tab's last jobs still answer: none of them may create
        // state for it — no rows, no snapshot slot, no strip entry.
        let version = app.view.snapshots_version();
        app.handle_msg(Msg::Snapshot {
            image_id: a,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert!(!app.wants_animation(), "a late reply for a closed tab starts nothing");
        app.handle_msg(Msg::Progress {
            task: crate::analysis::AnalysisTask::Snapshot { image_id: a },
            phase: crate::analysis::AnalysisPhase::Cfg,
            frac: Some(0.5),
            detail: "cfg 0x140001000".into(),
        });
        assert!(!app.wants_animation(), "…and neither does a late progress report");
        app.handle_msg(Msg::Functions {
            image_id: a,
            bits: 64,
            base: 0x1400_0000,
            entry: None,
            rows: six_rows(),
        });
        app.handle_msg(Msg::Failed { image_id: a, rva: None, err: "late".into() });
        app.handle_msg(Msg::Failed { image_id: a, rva: Some(0x2000), err: "late".into() });
        assert!(app.view.functions_of(a).is_none(), "a late function list creates no rows");
        assert!(app.view.snapshot_of(a, 0x1000).is_none(), "a late snapshot is dropped");
        assert!(app.view.snapshot_of(a, 0x2000).is_none(), "a late failure is dropped");
        assert_eq!(app.view.snapshots_version(), version, "the map version is untouched");
        assert!(!app.image_analysis.contains_key(&a));
        assert_eq!(app.view.entry_of(a), None, "late Msg::Functions does not leak entry");
        assert!(!app.wants_animation());
    }

    fn project_tab(id: u64, name: &str) -> crate::view::ImageTab {
        crate::view::ImageTab {
            image_id: id,
            name: name.into(),
            path: PathBuf::from(name),
            kind: ImageKind::Pe,
            bits: 64,
            base: 0x1400_0000,
            entry: None,
            sha256: [0u8; 32],
        }
    }

    fn opened_project(path: &Path, overlay: BTreeMap<(u64, u64), String>) -> Msg {
        let mut comments = BTreeMap::new();
        if !overlay.is_empty() {
            comments.insert((1u64, 0x1010u64), "old project comment".to_string());
        }
        Msg::OpenedProject {
            path: path.to_path_buf(),
            images: Vec::new(),
            overlay,
            comments,
            user_functions: BTreeMap::new(),
        }
    }

    /// UI-V-1 (аудит 2026-09-23): id образов проекта — маленькие целые с
    /// 1, у двух проектов совпадают. После смены проекта образ 1 нового
    /// проекта не должен показать ничего от образа 1 старого — ни строк, ни
    /// снимков, ни строк-литералов, ни имён / комментариев, ни документа
    /// листинга, ни таблиц; ответ воркера старой вкладки отбрасывается.
    #[test]
    fn switching_projects_forgets_everything_of_the_old_image_with_the_same_id() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let dir = std::env::temp_dir();
        let p1 = dir.join(format!("vect-ui-uiv1-p1-{}.vectre", std::process::id()));
        let p2 = dir.join(format!("vect-ui-uiv1-p2-{}.vectre", std::process::id()));
        let mut overlay = BTreeMap::new();
        overlay.insert((1u64, 0x1000u64), "old_project_name".to_string());
        app.handle_msg(opened_project(&p1, overlay));
        app.view.push_image_ex(project_tab(1, "old.exe"), true);
        app.analysis_unlocked.insert(1);
        let old_epoch = app.epoch_of(1);
        app.handle_msg(Msg::Opened {
            image_id: 1,
            bits: 64,
            base: 0x1400_0000,
            entry: None,
            dump_meta: None,
            facts: String::new(),
            source: None,
            image: None,
            key: None,
        });
        app.handle_msg(Msg::Functions {
            image_id: 1,
            bits: 64,
            base: 0x1400_0000,
            entry: None,
            rows: six_rows(),
        });
        app.handle_msg(Msg::Snapshot {
            image_id: 1,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 1,
        });
        app.handle_msg(Msg::Strings { image_id: 1, rows: Vec::new() });
        app.sample_sections.insert(1, vec![section(".text", 0x1400_1000, 0x1400_8000)]);
        app.ensure_doc(1);
        app.tables.entry(1).or_default();
        let _ = app.names_arc(1);
        assert!(matches!(app.view.functions_of(1), Some(LoadState::Ready(_))));
        assert_eq!(app.view.overlay_name(1, 0x1000), Some("old_project_name"));
        assert_eq!(app.view.comment(1, 0x1400_1010), Some("old project comment"));
        assert!(app.docs.contains_key(&1));

        app.handle_msg(opened_project(&p2, BTreeMap::new()));
        app.view.push_image_ex(project_tab(1, "new.exe"), true);

        assert!(app.view.functions_of(1).is_none(), "no rows of the old image 1");
        assert!(app.view.snapshot_of(1, 0x1000).is_none(), "no snapshot of the old image 1");
        assert!(app.view.nav_status_of(1, 0x1000).is_none(), "no navigator colour either");
        assert!(app.view.strings_of(1).is_none(), "no strings of the old image 1");
        assert!(!app.view.is_slot_open(1), "the old worker slot is not ours");
        assert_eq!(app.view.overlay_name(1, 0x1000), None, "no names of the old project");
        assert_eq!(app.view.comment(1, 0x1400_1010), None, "no comments of the old project");
        assert_eq!(app.view.pending_comments_len(), 0);
        assert!(app.view.needs_functions_load(1), "the new image 1 is loaded afresh");
        assert!(!app.docs.contains_key(&1), "no listing document of the old image");
        assert!(!app.tables.contains_key(&1));
        assert!(!app.sample_sections.contains_key(&1));
        assert!(!app.names_arc_cache.contains_key(&1));
        assert!(!app.analysis_unlocked.contains(&1), "the new image 1 is locked until offered");

        // A reply of the old tab still in flight is not the new tab's.
        let new_epoch = app.epoch_of(1);
        assert_ne!(new_epoch, old_epoch);
        let late = Msg::Functions { image_id: 1, bits: 64, base: 0, entry: None, rows: six_rows() };
        assert!(app.is_stale_reply(old_epoch, &late));
        assert!(!app.is_stale_reply(new_epoch, &late));
    }

    /// UI-C-1: watcher `.vectre` жив после открытия проекта — раньше
    /// `forget_project_state` обнулял его сразу после запуска.
    #[test]
    fn the_project_watcher_survives_opening_a_project() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let path = std::env::temp_dir().join(format!("vect-ui-uic1-{}.vectre", std::process::id()));
        app.handle_msg(opened_project(&path, BTreeMap::new()));
        assert!(app.project_watcher.is_some(), "MCP writes must keep reloading the UI");
        app.forget_project_state();
        assert!(app.project_watcher.is_some(), "forgetting images does not drop the watcher");
    }

    /// Закрытая вкладка образа проекта не теряет его аннотации: overlay
    /// остаётся, комментарии ждут повторного открытия.
    #[test]
    fn closing_a_project_tab_keeps_its_names_and_comments_for_the_next_open() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let path = std::env::temp_dir().join(format!("vect-ui-keep-{}.vectre", std::process::id()));
        let mut overlay = BTreeMap::new();
        overlay.insert((1u64, 0x1000u64), "kept".to_string());
        app.handle_msg(opened_project(&path, overlay));
        app.view.push_image_ex(project_tab(1, "a.exe"), true);
        app.view.set_image_meta(1, 64, 0x1400_0000);
        assert_eq!(app.view.comment(1, 0x1400_1010), Some("old project comment"));
        app.close_sample_tab(1);
        assert_eq!(app.view.overlay_name(1, 0x1000), Some("kept"));
        assert_eq!(app.view.pending_comments_len(), 1, "the comment waits for the tab again");
        app.view.push_image_ex(project_tab(1, "a.exe"), true);
        app.view.set_image_meta(1, 64, 0x1400_0000);
        assert_eq!(app.view.comment(1, 0x1400_1010), Some("old project comment"));
    }

    /// Проект с одним открытым образом 1 и готовым списком функций.
    fn app_with_project_image() -> App {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.settings.application.autosave_functions_after_discover = false;
        let path = std::env::temp_dir().join(format!("vect-ui-b6-{}.vectre", std::process::id()));
        app.handle_msg(opened_project(&path, BTreeMap::new()));
        app.view.push_image_ex(project_tab(1, "a.exe"), true);
        app.analysis_unlocked.insert(1);
        // P7.4: индекс сохраняется со штампом фактов из `Msg::Opened`.
        app.handle_msg(Msg::Opened {
            image_id: 1,
            bits: 64,
            base: 0x1400_0000,
            entry: None,
            dump_meta: None,
            facts: "discovery-facts/1:test".into(),
            source: vect_project::IndexSource::capture(&std::env::current_exe().expect("exe"), &[])
                .ok(),
            image: None,
            key: None,
        });
        app.handle_msg(Msg::Functions {
            image_id: 1,
            bits: 64,
            base: 0x1400_0000,
            entry: None,
            rows: six_rows(),
        });
        app
    }

    /// P7.4: список функций без штампа фактов rdex (слот этой сессии не
    /// присылал `Msg::Opened`) не сохраняется — его нечем было бы сверить.
    #[test]
    fn a_function_index_without_rdex_facts_is_not_persisted() {
        let mut app = app_with_project_image();
        app.index_facts.remove(&1);
        assert!(!app.persist_function_index(1));
    }

    /// RV-D 16: без отпечатка момента анализа индекс не сохраняется —
    /// отпечаток «сейчас» мог бы описывать уже пересобранный файл.
    #[test]
    fn a_function_index_without_the_analysis_stamp_is_not_persisted() {
        let mut app = app_with_project_image();
        app.index_sources.remove(&1);
        assert!(!app.persist_function_index(1));
    }

    /// UI-C-10: «грязная» вкладка чистится только по `Ok` писателя; ошибка
    /// оставляет её грязной и тостится — даже когда вкладку уже закрыли.
    #[test]
    fn has_unsaved_is_exactly_what_save_would_write() {
        // Проект, свежий список функций — индекс не записан: зелёная.
        let mut app = app_with_project_image();
        assert!(app.has_unsaved(1), "a fresh function list of a project image");
        // Запрос ушёл, писатель не ответил — всё ещё не на диске.
        app.save_now();
        assert!(app.has_unsaved(1));
        // Писатель подтвердил — нечего сохранять.
        app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Ok(()) });
        assert!(!app.has_unsaved(1));
        // Ошибка записи — снова несохранённое.
        app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Err("disk full".into()) });
        assert!(app.has_unsaved(1));
        // Неподтверждённые переименования — не «несохранённое»: «Сохранить»
        // их не пишет (они уже у писателя).
        app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Ok(()) });
        app.apply_rename(1, 0x1000, "renamed".into());
        assert!(!app.has_unsaved(1), "an unacked rename is not something Save writes");
        // Пользовательские функции не прочитаны — индекс не сохраняется:
        // не зелёная, а явное «Сохранить» говорит почему.
        app.dirty_tabs.insert(1);
        app.handle_msg(Msg::SeedsUnreadable { image_id: 1, err: "locked".into() });
        assert!(!app.has_unsaved(1));
        app.toasts = ToastState::default();
        app.save_now();
        let why = app.locale().t(Key::SaveBlockedSeeds);
        assert!(app.toasts.texts().iter().any(|t| t.contains(why)), "{:?}", app.toasts.texts());
        // Вкладка без проекта (scratch) — сохранять некуда.
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.view.add_scratch(scratch_tab("foo.exe"));
        app.dirty_tabs.insert(crate::SCRATCH_IMAGE_ID);
        assert!(!app.has_unsaved(crate::SCRATCH_IMAGE_ID));
    }

    /// STR-UI: «Пауза» идущего автоанализа — через подтверждение: «Да»
    /// ставит паузу, «Отмена» (диалог просто закрыт) — нет; «Продолжить» —
    /// сразу; кончившийся за время диалога автоанализ «Да» не трогает.
    #[test]
    fn pausing_a_running_autoanalyze_asks_first() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        let base = 0x1400_0000;
        let rows: Vec<crate::view::FunctionRow> = (1..=6u64)
            .map(|i| crate::view::FunctionRow::folded(base + i * 0x1000, base, None, None))
            .collect();
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, rows, None);
        let id = crate::SCRATCH_IMAGE_ID;
        app.enqueue_autoanalyze(id);
        assert!(app.aa_running(id), "the chip is yellow while it runs");

        app.on_pause_chip(id);
        assert_eq!(app.confirm.kind, Some(ConfirmKind::PauseAutoanalyze { image_id: id }));
        assert!(app.aa_running(id), "a click alone does not pause");
        // «Отмена» / Esc: диалог закрыт, выбора нет.
        app.confirm.close();
        assert!(app.aa_running(id));

        app.on_pause_chip(id);
        app.confirm.close();
        app.confirm_pause(id);
        assert!(!app.aa_running(id) && app.autoanalyze[&id].paused, "«Да» pauses");

        // На паузе чип продолжает сразу, без вопроса.
        app.on_pause_chip(id);
        assert!(app.confirm.kind.is_none());
        assert!(app.aa_running(id));

        // Работа кончилась, пока диалог был открыт, — ставить нечего.
        app.autoanalyze.get_mut(&id).unwrap().queue.clear();
        app.autoanalyze_inflight.clear();
        app.confirm_pause(id);
        assert!(!app.autoanalyze[&id].paused);
    }

    /// STR-UI: окно строк — своё у вкладки; чип без вкладки — ничего;
    /// закрытие вкладки его отпускает; счёт ссылок старой версии функций
    /// не ложится.
    #[test]
    fn the_strings_window_belongs_to_its_tab() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        assert!(!app.open_strings_window());
        let mut app = app_with_project_image();
        assert!(app.open_strings_window());
        assert!(app.strings_window_open(1));
        app.view.push_image_ex(project_tab(2, "b.exe"), true);
        assert!(app.view.select_tab(2));
        assert!(!app.strings_window_open(2), "tab 2 has its own (closed) window");
        assert!(app.strings_window_open(1));
        // Строки и счёт ссылок: чужая версия функций — мимо.
        let row = |addr| crate::view::StrRow {
            addr,
            segment: ".rdata".into(),
            len: 4,
            kind: vect_db::StringKind::Ascii,
            text: "abcd".into(),
        };
        app.handle_msg(Msg::Strings { image_id: 1, rows: vec![row(0x10), row(0x20)] });
        let fver = app.view.functions_version(1);
        app.handle_msg(Msg::StringXrefs {
            image_id: 1,
            functions_version: fver.wrapping_add(1),
            counts: Some(vec![1, 2]),
        });
        assert!(app.view.string_xrefs_of(1).is_none(), "a stale count is dropped");
        app.handle_msg(Msg::StringXrefs {
            image_id: 1,
            functions_version: fver,
            counts: Some(vec![1, 2]),
        });
        assert_eq!(app.view.string_xrefs_of(1).map(|(_, c)| c.to_vec()), Some(vec![1, 2]));
        app.close_sample_tab(1);
        assert!(!app.strings_window_open(1));
        assert!(app.view.strings_of(1).is_none());
    }

    #[test]
    fn the_dirty_mark_follows_the_writers_answer_not_the_click() {
        let mut app = app_with_project_image();
        assert!(app.dirty_tabs.contains(&1), "a fresh function list is unsaved");
        assert!(app.persist_function_index(1));
        assert!(app.dirty_tabs.contains(&1), "still dirty until the writer answers");
        app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Err("disk full".into()) });
        assert!(app.dirty_tabs.contains(&1), "a failed save keeps the tab dirty");
        assert!(app.toasts.texts().iter().any(|t| t.contains("disk full")));
        app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Ok(()) });
        assert!(!app.dirty_tabs.contains(&1));

        // The tab is gone, the failure of its last save is still shown.
        app.close_sample_tab(1);
        let before = app.toasts.len();
        app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Err("locked".into()) });
        assert_eq!(app.toasts.len(), before + 1, "a closed tab's failed save is not silent");
    }

    /// UI-C-10: «Сохранить» — тост успеха по ответу, отказ до готовности.
    #[test]
    fn save_now_reports_done_only_after_the_writer_acks() {
        let mut app = app_with_project_image();
        let done = app.locale().t(Key::SaveDone);
        app.save_now();
        assert!(!app.toasts.texts().contains(&done), "no «saved» before the writer answers");
        app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Ok(()) });
        assert!(app.toasts.texts().contains(&done));

        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let path = std::env::temp_dir().join(format!("vect-ui-b6n-{}.vectre", std::process::id()));
        app.handle_msg(opened_project(&path, BTreeMap::new()));
        app.view.push_image_ex(project_tab(1, "a.exe"), true);
        app.view.set_functions_loading(1);
        app.save_now();
        assert!(app.toasts.texts().contains(&app.locale().t(Key::SaveNotReady)));
        assert!(app.save_now_pending.is_empty());
    }

    /// UI-C-12: seed'ы не прочитались — индекс без них не сохраняется.
    #[test]
    fn unreadable_user_seeds_block_the_index_save() {
        let mut app = app_with_project_image();
        app.handle_msg(Msg::SeedsUnreadable { image_id: 1, err: "locked".into() });
        assert!(!app.toasts.is_empty());
        assert!(!app.persist_function_index(1), "an index without the user's seeds is not saved");
    }

    /// Ответить на все чанки образа `id` в полёте строками `lines(key)`.
    fn answer_chunks(app: &mut App, id: u64, lines: &dyn Fn(u64) -> Vec<egui_listing::Line>) {
        let keys: Vec<u64> =
            app.doc_requested.iter().filter(|(img, _)| *img == id).map(|&(_, k)| k).collect();
        let generation = app.docs[&id].generation();
        for key in keys {
            app.on_listing_chunk(id, key, generation, lines(key), Vec::new());
        }
    }

    /// RV-H H4 (7): нулевой регион — строка `db 1000h dup(0)` на чанк. Экран
    /// листинга с запасом — больше 64 таких чанков; прежде пришедшие
    /// вытесняли видимые, и заданий было 1 687 за 100 кадров без конца.
    /// Теперь запросы кончаются.
    #[test]
    fn a_zero_filled_region_stops_asking_for_chunks() {
        let mut app = app_with_project_image();
        let id = 1;
        app.view.mark_slot_open(id);
        app.sample_sections.insert(
            id,
            vec![crate::sample_probe::SectionInfo {
                name: ".bss".into(),
                start: 0x1400_1000,
                end: 0x1400_1000 + (64 << 20),
                executable: false,
            }],
        );
        app.ensure_doc(id);
        let zero = |key: u64| {
            let mut l = egui_listing::Line::default();
            egui_listing::LineBuilder::new(&mut l)
                .kind(egui_listing::LineKind::Data)
                .address(key)
                .mnemonic("db");
            vec![l]
        };
        let mut per_frame = Vec::new();
        for _ in 0..600 {
            let before = app.chunk_jobs;
            app.request_visible_chunks(id, 1000..1060);
            answer_chunks(&mut app, id, &zero);
            per_frame.push(app.chunk_jobs - before);
        }
        assert_eq!(per_frame[500..].iter().sum::<u64>(), 0, "{per_frame:?}");
        assert!((1..2_000).contains(&app.chunk_jobs), "{} jobs", app.chunk_jobs);
    }

    /// RV-H H4 (16): упавший чанк не просится каждый кадр (было 2 задания
    /// на кадр, 200 за 100 кадров): ждёт паузы, нарастающей с каждым
    /// отказом, а новое поколение документа или новый слот — повтор сразу.
    /// Заглушка говорит, что чанк не построен.
    #[test]
    fn a_failed_chunk_waits_for_its_backoff_or_a_change() {
        let mut app = app_with_project_image();
        let id = 1;
        app.view.mark_slot_open(id);
        app.sample_sections.insert(id, vec![section(".text", 0x1400_1000, 0x1400_2000)]);
        app.ensure_doc(id);
        let key = 0x1400_1000;
        let fail = |app: &mut App| {
            let keys: Vec<u64> =
                app.doc_requested.iter().filter(|(img, _)| *img == id).map(|&(_, k)| k).collect();
            for k in keys {
                app.handle_msg(Msg::ListingChunkFailed {
                    image_id: id,
                    key: k,
                    err: "boom".into(),
                });
            }
        };
        for _ in 0..100 {
            app.request_visible_chunks(id, 0..60);
            fail(&mut app);
        }
        assert_eq!(app.chunk_jobs, 1, "asked once, then waits");
        assert!(app.chunk_retry_wake.is_some(), "the frame asks for a repaint at the retry");
        let stub = app.docs[&id].line(0).expect("stub");
        assert!(format!("{stub:?}").contains("boom"), "the stub says why: {stub:?}");
        // The pause passes: one more try, and the next pause is longer.
        app.chunk_failures.get_mut(&(id, key)).unwrap().retry_at = Instant::now();
        app.request_visible_chunks(id, 0..60);
        fail(&mut app);
        assert_eq!(app.chunk_jobs, 2);
        assert_eq!(app.chunk_failures[&(id, key)].attempts, 2);
        // A new generation (names changed) asks at once.
        app.docs.get_mut(&id).unwrap().clear_chunks();
        app.request_visible_chunks(id, 0..60);
        assert_eq!(app.chunk_jobs, 3);
        fail(&mut app);
        assert_eq!(app.chunk_failures[&(id, key)].attempts, 1, "a new generation starts over");
        // An explicit refresh asks at once too.
        app.refresh_chunk(id, key);
        assert_eq!(app.chunk_jobs, 4);
        let pause: Vec<u64> = (1..=8).map(|a| chunk_retry_after(a).as_secs()).collect();
        assert_eq!(pause, [1, 2, 4, 8, 16, 30, 30, 30]);
    }

    /// UI-V-3: чанк, запрошенный до сброса документа, приходит после — и
    /// не вставляется.
    #[test]
    fn a_listing_chunk_requested_before_a_reset_is_dropped() {
        let mut app = app_with_project_image();
        app.sample_sections.insert(1, vec![section(".text", 0x1400_1000, 0x1400_3000)]);
        app.ensure_doc(1);
        let old = app.docs[&1].generation();
        app.docs.get_mut(&1).unwrap().clear_chunks();
        app.doc_requested.insert((1, 0x1400_1000));
        let line = |text: &str| {
            let mut l = egui_listing::Line::default();
            egui_listing::LineBuilder::new(&mut l)
                .kind(egui_listing::LineKind::Comment)
                .comment(text);
            l.address = Some(0x1400_1000);
            l
        };
        app.on_listing_chunk(1, 0x1400_1000, old, vec![line("old name")], Vec::new());
        assert!(!app.docs[&1].has_chunk(0x1400_1000), "the stale chunk is not inserted");
        assert!(app.doc_requested.contains(&(1, 0x1400_1000)), "the fresh request still waits");
        let fresh = app.docs[&1].generation();
        app.on_listing_chunk(1, 0x1400_1000, fresh, vec![line("new name")], Vec::new());
        assert!(app.docs[&1].has_chunk(0x1400_1000));
    }

    /// UI-V-2 / UI-C-9: reload после записи MCP меняет имена в строках и
    /// показывает комментарии открытых вкладок сразу; неподтверждённая
    /// правка пользователя не перетирается снимком, прочитанным до неё;
    /// тост — только когда что-то изменилось.
    #[test]
    fn a_project_reload_applies_names_and_comments_and_keeps_unacked_edits() {
        let mut app = app_with_project_image();
        let path = app.view.project_path().unwrap().to_path_buf();
        let base = 0x1400_0000u64;
        let reload = |overlay: &[((u64, u64), &str)], comments: &[((u64, u64), &str)]| {
            Msg::ProjectOverlayReloaded {
                path: path.clone(),
                overlay: overlay.iter().map(|(k, v)| (*k, v.to_string())).collect(),
                comments: comments.iter().map(|(k, v)| (*k, v.to_string())).collect(),
                user_functions: BTreeMap::new(),
            }
        };
        let name_of = |app: &App, rva: u64| {
            let Some(LoadState::Ready(rows)) = app.view.functions_of(1) else { panic!() };
            rows.iter().find(|r| r.rva == rva).unwrap().name.clone()
        };
        let toasts = app.toasts.len();
        app.handle_msg(reload(&[((1, 0x1000), "mcp_name")], &[((1, 0x2000), "mcp note")]));
        assert_eq!(name_of(&app, 0x1000), "mcp_name", "the row shows the new name");
        assert_eq!(app.view.comment(1, base + 0x2000), Some("mcp note"), "at once, by VA");
        assert_eq!(app.toasts.len(), toasts + 1);

        // Nothing changed on disk → no toast, and nothing is redone: the
        // rows, their names and the searches keep their versions (RV-H H3).
        let versions = (app.view.functions_version(1), app.view.names_version(1));
        app.handle_msg(reload(&[((1, 0x1000), "mcp_name")], &[((1, 0x2000), "mcp note")]));
        assert_eq!(app.toasts.len(), toasts + 1, "an unchanged reload is silent");
        assert_eq!((app.view.functions_version(1), app.view.names_version(1)), versions);

        // The user renames; a reload read before that write lands first.
        app.apply_rename(1, 0x3000, "mine".into());
        app.handle_msg(reload(&[((1, 0x1000), "mcp_name")], &[]));
        assert_eq!(name_of(&app, 0x3000), "mine", "an unacked edit is not overwritten");
        assert_eq!(app.view.comment(1, base + 0x2000), None, "a removed comment disappears");
        let ticket = app.unacked_renames[0].ticket;
        app.handle_msg(Msg::Renamed { image_id: 1, rva: 0x3000, result: Ok(()), ticket });
        assert!(app.unacked_renames.is_empty());
        // Overlay gone on disk: the row goes back to its address name.
        app.handle_msg(reload(&[], &[]));
        assert_eq!(name_of(&app, 0x1000), "sub_14001000");
    }

    /// RV-H H3 (17): a rename reaches everything that shows names — the
    /// caller's C (its snapshot is reprinted, the old one stays meanwhile),
    /// the CFG graph built from the reprint (same function: camera kept),
    /// the names map sent with every job, a late xrefs answer computed with
    /// the old names (not cached).
    #[test]
    fn a_rename_reaches_the_callers_c_graph_names_map_and_xrefs() {
        let mut app = app_with_project_image();
        let base = 0x1400_0000u64;
        let (caller, callee) = (0x1000u64, 0x2000u64);
        let snap = |c: &str, names_version| crate::view::FunctionSnapshot {
            c: c.into(),
            cfg: vec![crate::view::CfgBlock {
                id: 0,
                start: base + caller,
                end: base + caller + 5,
                succs: Vec::new(),
            }],
            cfg_entry: Some(0),
            names_version,
            ..Default::default()
        };
        assert!(app.view.select_function(caller));
        app.view.set_snapshot(1, caller, snap("sub_14002000();", app.view.names_version(1)));
        assert_eq!(app.view.needs_snapshot(), None);
        assert_eq!(app.names_arc(1)[&(base + callee)], "sub_14002000");
        let (ctx, loc) = (egui::Context::default(), app.locale());
        let mut state = egui_graph::GraphState::default();
        let mut config = crate::graph::cfg_config();
        let mut cache = None;
        let mut paint =
            |view: &ViewState, cache: &mut Option<(GraphKey, egui_graph::Graph<u64>)>| {
                let mut click = None;
                run_ui(&ctx, egui::RawInput::default(), |ui| {
                    cfg_graph_pane(
                        ui,
                        view,
                        loc,
                        &mut click,
                        true,
                        Some(&mut state),
                        Some(&mut config),
                        Some(cache),
                    );
                });
                cache.as_ref().map(|(k, _)| *k).expect("a graph")
            };
        let before = paint(&app.view, &mut cache);

        // A late xrefs answer for the old names is asked for now.
        app.request_xrefs(1, base + caller);
        let asked_with = app.view.names_version(1);

        app.apply_rename(1, callee, "parse".into());
        assert_eq!(app.names_arc(1)[&(base + callee)], "parse", "no manual invalidation needed");
        assert_eq!(app.view.needs_snapshot(), Some((1, base + caller, caller)), "C reprints");
        assert!(app.view.has_displayable_snapshot(1, caller));
        app.view.mark_full_upgrade_pending(1, caller);
        let open_gen = app.image_open_gen.get(&1).copied().unwrap_or(0);
        app.handle_msg(Msg::Snapshot {
            image_id: 1,
            rva: caller,
            snap: snap("parse();", app.view.names_version(1)),
            open_gen,
        });
        assert_eq!(app.view.needs_snapshot(), None);
        let after = paint(&app.view, &mut cache);
        assert_eq!(after.func, before.func, "the same function: the camera is kept");
        assert_ne!(after, before, "the graph is rebuilt from the reprint");

        app.handle_msg(Msg::Xrefs {
            image_id: 1,
            addr: base + caller,
            to: Vec::new(),
            from: Vec::new(),
            names_version: asked_with,
        });
        assert!(
            app.xrefs.get(&1).is_none_or(|m| !m.contains_key(&(base + caller))),
            "an answer with the old names is not cached"
        );
        app.handle_msg(Msg::Xrefs {
            image_id: 1,
            addr: base + caller,
            to: Vec::new(),
            from: Vec::new(),
            names_version: app.view.names_version(1),
        });
        assert!(app.xrefs[&1].contains_key(&(base + caller)));
    }

    /// RV-H H3 (36): a failed Ctrl+R answers the request — the next reload
    /// the watcher makes (nothing changed) must not toast «reloaded». Nor
    /// may a Ctrl+R of a project that is no longer open.
    #[test]
    fn a_failed_or_orphaned_manual_reload_leaves_no_spurious_toast() {
        let mut app = app_with_project_image();
        let path = app.view.project_path().unwrap().to_path_buf();
        let done = app.locale().t(Key::ReloadDone);
        let unchanged = |path: &Path| Msg::ProjectOverlayReloaded {
            path: path.to_path_buf(),
            overlay: BTreeMap::new(),
            comments: BTreeMap::new(),
            user_functions: BTreeMap::new(),
        };
        app.reload_project_overlay();
        app.handle_msg(Msg::ProjectOverlayFailed { path: path.clone(), err: "locked".into() });
        assert!(app.toasts.texts().iter().any(|t| t.contains("locked")));
        app.handle_msg(unchanged(&path));
        assert!(!app.toasts.texts().contains(&done), "a watcher reload after a failed Ctrl+R");

        // Ctrl+R answered with changes / without: the toast still follows it.
        app.reload_project_overlay();
        app.handle_msg(unchanged(&path));
        assert!(app.toasts.texts().contains(&done), "a manual reload is confirmed");

        // Ctrl+R, then another project opens before the answer.
        let before = app.toasts.texts().iter().filter(|t| **t == done).count();
        app.reload_project_overlay();
        let other = std::env::temp_dir().join("vect-ui-h3-reload-other.vectre");
        app.handle_msg(opened_project(&other, BTreeMap::new()));
        app.handle_msg(unchanged(&other));
        let after = app.toasts.texts().iter().filter(|t| **t == done).count();
        assert_eq!(after, before, "the old project's Ctrl+R does not confirm the new one's reload");
    }

    /// RV-H H3 (20): closing a tab does not drop the guard of its unacked
    /// rename — the project's overlay outlives the tab, and a reload read
    /// before the write would have erased the name. An ack removes exactly
    /// its own edit (by ticket); a project change drops them all.
    #[test]
    fn a_closed_tabs_unacked_rename_survives_a_stale_reload() {
        let mut app = app_with_project_image();
        let path = app.view.project_path().unwrap().to_path_buf();
        let reload = |overlay: &[((u64, u64), &str)]| Msg::ProjectOverlayReloaded {
            path: path.clone(),
            overlay: overlay.iter().map(|(k, v)| (*k, v.to_string())).collect(),
            comments: BTreeMap::new(),
            user_functions: BTreeMap::new(),
        };
        app.apply_rename(1, 0x3000, "first".into());
        app.apply_rename(1, 0x3000, "second".into());
        let tickets: Vec<u64> = app.unacked_renames.iter().map(|u| u.ticket).collect();
        assert_eq!(tickets.len(), 2);
        assert_ne!(tickets[0], tickets[1]);
        app.close_sample_tab(1);
        assert_eq!(app.unacked_renames.len(), 2, "closing the tab keeps the guards");

        // A reload read before either write: the name the user gave stays.
        app.handle_msg(reload(&[]));
        assert_eq!(app.view.overlay_name(1, 0x3000), Some("second"));

        // The first ack removes the first edit only — the second is still
        // on its way, and a reload that saw only the first keeps «second».
        app.handle_msg(Msg::Renamed {
            image_id: 1,
            rva: 0x3000,
            result: Ok(()),
            ticket: tickets[0],
        });
        assert_eq!(app.unacked_renames.len(), 1);
        assert_eq!(app.unacked_renames[0].text, "second");
        app.handle_msg(reload(&[((1, 0x3000), "first")]));
        assert_eq!(app.view.overlay_name(1, 0x3000), Some("second"));

        // An ack with a ticket nobody holds (another project's write) is
        // not taken for ours.
        app.handle_msg(Msg::Renamed { image_id: 1, rva: 0x3000, result: Ok(()), ticket: 0 });
        assert_eq!(app.unacked_renames.len(), 1);

        // Another project: the old project's edits are not guarded there.
        let other = std::env::temp_dir().join("vect-ui-h3-other.vectre");
        app.handle_msg(opened_project(&other, BTreeMap::new()));
        assert!(app.unacked_renames.is_empty() && app.unacked_comments.is_empty());
    }

    /// F27: a reload (the watcher, after an earlier write) that lands while
    /// an unname is still unacked keeps the name removed — the guard of an
    /// empty name is «no overlay», not an overlay `""` (the agent's
    /// `rename name=""` showed an empty Functions row until the next reload).
    #[test]
    fn a_reload_during_an_unacked_unname_shows_the_name_without_overlay() {
        let mut app = app_with_project_image();
        let path = app.view.project_path().unwrap().to_path_buf();
        let addr = 0x1400_3000;
        let plain = app.view.row_at_addr(1, addr).unwrap().name.clone();
        app.apply_rename(1, 0x3000, "mine".into());
        let named = app.unacked_renames[0].ticket;
        app.handle_msg(Msg::Renamed { image_id: 1, rva: 0x3000, result: Ok(()), ticket: named });
        app.apply_rename(1, 0x3000, String::new());
        assert_eq!(app.view.row_at_addr(1, addr).unwrap().name, plain);
        // Read before the unname reached the disk: the old name is there.
        app.handle_msg(Msg::ProjectOverlayReloaded {
            path,
            overlay: BTreeMap::from([((1, 0x3000), "mine".to_owned())]),
            comments: BTreeMap::new(),
            user_functions: BTreeMap::new(),
        });
        assert_eq!(app.view.row_at_addr(1, addr).unwrap().name, plain, "never an empty name");
        assert_eq!(app.view.overlay_name(1, 0x3000), None);
        assert!(!app.view.overlay_of_image(1).contains_key(&0x3000), "nor to the worker");
    }

    /// RV-H H3 (8): a scratch tab next to an open project keeps its names
    /// and comments in the session — nothing goes to the project's writer
    /// (the `.vectre` would get rows under a made-up id), and a reload of
    /// the project neither wipes them nor takes scratch rows from disk.
    #[test]
    fn scratch_annotations_stay_in_the_session_and_survive_a_project_reload() {
        let mut app = app_with_project_image();
        let path = app.view.project_path().unwrap().to_path_buf();
        let s = crate::SCRATCH_IMAGE_ID;
        let base = 0x1400_0000u64;
        app.view.add_scratch(scratch_tab_id("solo.exe", s));
        app.view.set_image_meta(s, 64, base);
        app.view.set_functions(
            s,
            vec![crate::view::FunctionRow::folded(base + 0x1000, base, None, None)],
            None,
        );
        app.apply_rename(s, 0x1000, "solo_main".into());
        assert!(app.unacked_renames.is_empty(), "no project write for a scratch tab");
        assert_eq!(app.view.status(), Some(crate::view::ViewStatus::RenameSessionOnly));
        let edit = egui_listing::CommentEdit {
            line: 0,
            address: Some(base + 0x1004),
            text: "solo note".into(),
        };
        app.on_listing_frame(
            s,
            crate::listing_pane::PaneOutput {
                events: egui_listing::ListingEvents {
                    comment_edited: Some(edit),
                    ..Default::default()
                },
                visible: 0..0,
                make_function_here_addr: None,
            },
        );
        assert!(app.unacked_comments.is_empty(), "no project write for a scratch comment");
        assert_eq!(app.view.comment(s, base + 0x1004), Some("solo note"));

        // A project reload (MCP wrote something) — with stray scratch rows.
        app.handle_msg(Msg::ProjectOverlayReloaded {
            path,
            overlay: [((1, 0x1000), "mcp".to_owned()), ((s, 0x1000), "orphan".to_owned())].into(),
            comments: [((s, 0x1004), "orphan".to_owned())].into(),
            user_functions: BTreeMap::new(),
        });
        assert_eq!(app.view.overlay_name(s, 0x1000), Some("solo_main"));
        let row = app.view.row_at_addr(s, base + 0x1000).map(|r| r.name.clone());
        assert_eq!(row.as_deref(), Some("solo_main"));
        assert_eq!(app.view.comment(s, base + 0x1004), Some("solo note"));
        assert_eq!(app.view.overlay_name(1, 0x1000), Some("mcp"), "the project's name applies");

        // The project's own image still goes to the writer.
        app.apply_rename(1, 0x2000, "proj".into());
        assert_eq!(app.unacked_renames.len(), 1);
    }

    /// UI-C-13: `X` до конца discovery не шлёт задание (оно заняло бы
    /// поток пула на минуты), а объясняет в статусе.
    #[test]
    fn xrefs_wait_for_the_final_function_list() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let id = crate::SCRATCH_IMAGE_ID;
        app.view.add_scratch(scratch_tab("a.exe"));
        app.view.set_functions_partial(id, six_rows());
        app.request_xrefs(id, 0x1400_1000);
        assert!(app.xrefs_requested.is_empty(), "no job while discovery runs");
        assert_eq!(app.view.status(), Some(crate::view::ViewStatus::XrefsWaitDiscovery));
        app.view.set_functions(id, six_rows(), None);
        app.request_xrefs(id, 0x1400_1000);
        assert!(app.xrefs_requested.contains(&(id, 0x1400_1000)));
    }

    /// UI-X-1 / UI-C-16: хаб и выбор образа не открывают `.vectre` на
    /// UI-потоке — список просит писатель, выбор ждёт ответа.
    #[test]
    fn hub_samples_come_from_the_writer_and_a_pending_choice_opens_on_arrival() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let path = std::env::temp_dir().join(format!("vect-ui-hub-{}.vectre", std::process::id()));
        app.handle_msg(opened_project(&path, BTreeMap::new()));
        app.project_modal.forget_peeks();
        app.open_project_sample(7);
        assert_eq!(app.pending_open_sample, Some(7), "the choice waits for the list");
        assert!(matches!(app.project_modal.peek(&path), Some(project_hub::SamplesPeek::Loading)));
        assert!(app.view.images().is_empty());
        app.handle_msg(Msg::ProjectImages {
            path: path.clone(),
            result: Ok(vec![project_tab(7, "s.exe")]),
        });
        assert_eq!(app.view.current_tab(), Some(7), "the sample opens when the list arrives");
        assert!(app.pending_open_sample.is_none());
    }

    /// Хаб исполняет план по шагу. Образ, убранный из *другого* проекта,
    /// не трогает вкладку текущего с тем же (малым) id; ошибка шага
    /// остаётся в хабе (он не закрывается), не тостом.
    #[test]
    fn hub_steps_touch_only_their_project_and_a_failed_step_keeps_the_hub_open() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let pid = std::process::id();
        let cur = std::env::temp_dir().join(format!("vect-ui-hub-cur-{pid}.vectre"));
        let other = std::env::temp_dir().join(format!("vect-ui-hub-other-{pid}.vectre"));
        app.handle_msg(opened_project(&cur, BTreeMap::new()));
        app.view.push_image_ex(project_tab(1, "mine.exe"), true);
        let has_tab = |app: &App| app.view.images().iter().any(|i| i.image_id == 1);

        app.project_open = true;
        let remove_other = project_hub::Action::Remove { project: other.clone(), image_id: 1 };
        app.project_modal.exec_for_test(vec![remove_other]);
        app.drive_hub();
        assert!(app.project_modal.is_busy());
        let tag = app.project_modal.inflight_tag().expect("a step in flight");
        app.handle_tagged(tag, Msg::RemovedImage { image_id: 1 });
        assert!(has_tab(&app), "image #1 of another project is not the open tab #1");
        app.drive_hub();
        assert!(!app.project_open, "all steps done — the hub closes");

        app.project_open = true;
        let add = project_hub::Action::Add { project: other.clone(), path: "C:/x/b.exe".into() };
        app.project_modal.exec_for_test(vec![add]);
        app.drive_hub();
        let tag = app.project_modal.inflight_tag().expect("the add in flight");
        // Someone else's failure (a scratch open, tab epoch 0) arriving
        // meanwhile is not this step's: it toasts, the step still waits.
        app.handle_tagged(0, Msg::OpenFailed { err: "other.exe: not a PE".into() });
        assert!(app.project_modal.is_busy(), "the untagged failure is not the hub's");
        assert_eq!(app.toasts.len(), 1);
        app.handle_tagged(tag, Msg::OpenFailed { err: "not a PE".into() });
        app.drive_hub();
        assert!(!app.project_modal.is_busy(), "the failed step ends the run");
        assert!(has_tab(&app), "the open tab is untouched");
        assert!(app.project_open, "an error keeps the hub open");
        assert_eq!(app.toasts.len(), 1, "the step's error is shown by the hub, not as a toast");
    }

    /// RV-H 11: семпл, которого план не знал (добавлен после «Принять»),
    /// а писатель прочитал перед удалением проекта, становится свободным.
    #[test]
    fn a_hub_delete_frees_the_samples_the_writer_read() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let gone =
            std::env::temp_dir().join(format!("vect-ui-hub-del-{}.vectre", std::process::id()));
        app.project_open = true;
        let op = ProjectFileOp::Delete { path: gone.clone(), unreadable_ok: false };
        app.project_modal.exec_for_test(vec![project_hub::Action::File(op.clone())]);
        app.drive_hub();
        let tag = app.project_modal.inflight_tag().expect("the delete in flight");
        let late = project_tab(5, "late.exe");
        let late_path = late.path.clone();
        app.handle_tagged(tag, Msg::ProjectFileDone { op, result: Ok(()), released: vec![late] });
        assert_eq!(app.project_modal.free_paths(), [late_path]);
    }

    /// RV-D 14: перенос — один шаг хаба; вкладка закрывается, только если
    /// образ ушёл из проекта рабочей области.
    #[test]
    fn a_hub_move_closes_the_tab_only_when_the_sample_leaves_the_open_project() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let pid = std::process::id();
        let cur = std::env::temp_dir().join(format!("vect-ui-hub-mv-cur-{pid}.vectre"));
        let other = std::env::temp_dir().join(format!("vect-ui-hub-mv-other-{pid}.vectre"));
        app.handle_msg(opened_project(&cur, BTreeMap::new()));
        app.view.push_image_ex(project_tab(1, "mine.exe"), true);
        let has_tab = |app: &App| app.view.images().iter().any(|i| i.image_id == 1);

        app.project_open = true;
        let into_cur =
            project_hub::Action::Move { from: other.clone(), image_id: 1, to: cur.clone() };
        app.project_modal.exec_for_test(vec![into_cur]);
        app.drive_hub();
        let tag = app.project_modal.inflight_tag().expect("the move in flight");
        let moved =
            Msg::MovedImage { from: other.clone(), image_id: 1, to: cur.clone(), new_id: 7 };
        app.handle_tagged(tag, moved);
        assert!(has_tab(&app), "#1 of another project is not the open tab #1");
        app.drive_hub();

        app.project_open = true;
        let out_of_cur =
            project_hub::Action::Move { from: cur.clone(), image_id: 1, to: other.clone() };
        app.project_modal.exec_for_test(vec![out_of_cur]);
        app.drive_hub();
        let tag = app.project_modal.inflight_tag().expect("the move in flight");
        let moved =
            Msg::MovedImage { from: cur.clone(), image_id: 1, to: other.clone(), new_id: 3 };
        app.handle_tagged(tag, moved);
        assert!(!has_tab(&app), "the sample left the open project");
        app.drive_hub();
        assert!(!app.project_open, "all steps done — the hub closes");
    }

    #[test]
    fn re_dropping_an_open_file_does_not_hash_it_again() {
        // The worker just hashed the file to make its id: that digest proves
        // the tab, so the UI thread must not read and SHA-256 it once more
        // (here the path does not even exist — a re-read would warn).
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let digest = [0xabu8; 32];
        let a = crate::view::scratch_image_id(&digest);
        let mut tab = scratch_tab_id("no-such-a.exe", a);
        tab.sha256 = digest;
        app.analysis_unlocked.insert(a);
        app.view.add_scratch(tab.clone());
        app.view.add_scratch(scratch_tab_id("b.exe", crate::SCRATCH_ID_BASE | 2));

        app.handle_msg(Msg::OpenedScratch { image: tab });
        assert_eq!(app.view.current_tab(), Some(a), "its tab is selected");
        assert_eq!(app.view.images().len(), 2);
        assert!(app.checksum_warning.is_none(), "the fresh digest proves the file: no re-read");
        assert!(app.toasts.is_empty(), "…so no «could not read» warning either");
    }

    /// Two real samples, opened one after the other without a project, both
    /// end with every function analyzed — the headless twin of the manual
    /// «open lua, then drop calls» check.
    #[test]
    fn two_real_samples_analyze_side_by_side_without_a_project() {
        let build = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
        let first = build.join("calls-x64-Od.exe");
        let second = build.join("cond-x64-Od.exe");
        if !vect_image::test_input::present(&first) || !vect_image::test_input::present(&second) {
            return;
        }
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let deadline = Instant::now() + Duration::from_secs(120);
        let pump = |app: &mut App, until: &dyn Fn(&App) -> bool| {
            while !until(app) {
                assert!(Instant::now() < deadline, "timed out waiting for the worker");
                app.poll_worker();
                app.request_missing();
                thread::sleep(Duration::from_millis(5));
            }
        };
        let open = |app: &mut App, path: &Path| -> u64 {
            let before: Vec<u64> = app.view.images().iter().map(|i| i.image_id).collect();
            app.queue_open(path.to_path_buf());
            pump(app, &|app| app.sample_offer.is_some());
            let id = app.view.current_tab().expect("the new tab is current");
            assert!(!before.contains(&id));
            assert!(crate::view::is_scratch(id));
            app.dismiss_sample_offer(true);
            pump(app, &|app| app.view.functions_final(id) && app.autoanalyze.contains_key(&id));
            id
        };
        let a = open(&mut app, &first);
        let b = open(&mut app, &second);
        assert_ne!(a, b);
        assert_eq!(app.view.images().len(), 2, "both samples stay open");
        // The run of an image is over when nothing of it is queued or in
        // flight; at that moment its strip must be off, its counter full and
        // every function analyzed. A run retired by a kick on the *other*
        // image's reply used to miss its settle and stay «N-1 / N» (see
        // `a_run_retired_by_a_full_snapshot_under_a_full_window_still_finishes`).
        pump(&mut app, &|app| !app.aa_active(a) && !app.aa_active(b));
        for id in [a, b] {
            let LoadState::Ready(rows) = app.view.functions_of(id).cloned().unwrap() else {
                panic!("functions of {id:#x}");
            };
            assert!(!rows.is_empty());
            assert_eq!(app.analyzed_count(id), rows.len(), "Functions [N/N] for {id:#x}");
            assert!(
                !app.image_analysis.get(&id).is_some_and(AnalysisState::is_busy),
                "strip of {id:#x} still busy: {:?}",
                app.image_analysis.get(&id).and_then(|s| s.current.as_ref()).map(|c| &c.detail)
            );
            let aa = &app.autoanalyze[&id];
            assert_eq!(aa.done, aa.total, "autoanalyze counter of {id:#x}");
        }
        assert!(app.view.select_tab(a));
        assert!(app.view.current_rva().is_some(), "each tab keeps its own position");
        assert!(app.view.select_tab(b));
        assert!(app.view.current_rva().is_some());

        // Closing a tab releases the worker's slot for it; the other stays.
        assert!(app.worker.is_open(a) && app.worker.is_open(b));
        app.close_sample_tab(a);
        pump(&mut app, &|app| !app.worker.is_open(a));
        assert!(app.worker.is_open(b), "the open tab keeps its database");
        assert_eq!(app.view.images().len(), 1);
    }

    /// Тексты всех `Shape::Text` кадра.
    fn painted_texts(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    /// Один кадр каркаса; фигуры — для проверок.
    fn frame(app: &mut App, ctx: &egui::Context) -> Vec<egui::epaint::ClippedShape> {
        shapes_of(ctx.run_ui(screen_input(), |ui| {
            let _ = app.ui(ui);
        }))
    }

    fn functions_table(app: &App) -> &egui_vtable::TableState {
        &app.tables.get(&crate::SCRATCH_IMAGE_ID).expect("per-image table state").functions
    }

    /// Адрес, который приложение запросило у листинга и который ещё не
    /// забрал кадр: так проверяется переход, не дожидаясь отрисовки виджета.
    fn pending_goto(app: &App) -> Option<u64> {
        app.tables.get(&crate::SCRATCH_IMAGE_ID)?.pending_goto
    }

    /// `TableEvents` теперь `#[non_exhaustive]` — литерал с полем и
    /// `..Default::default()` из внешнего крейта запрещён. Хелперы собирают
    /// одно событие поверх пустого дефолта.
    fn ev_click(n: usize) -> TableEvents {
        let mut e = TableEvents::default();
        e.clicked = Some(n);
        e
    }
    fn ev_activate(n: usize) -> TableEvents {
        let mut e = TableEvents::default();
        e.activated = Some(n);
        e
    }
    fn ev_double(n: usize) -> TableEvents {
        let mut e = TableEvents::default();
        e.double_clicked = Some(n);
        e
    }

    #[test]
    fn the_functions_table_takes_its_filter_and_sort_from_the_per_image_state() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        let base = 0x1400_0000;
        app.view.set_functions(
            crate::SCRATCH_IMAGE_ID,
            vec![
                crate::view::FunctionRow::folded(base + 0x2000, base, Some("b"), None),
                crate::view::FunctionRow::folded(base + 0x1000, base, Some("a"), None),
            ],
            None,
        );
        app.function_filter = "  A ".into();
        let ctx = shell_ctx();
        let texts = painted_texts(&frame(&mut app, &ctx));
        let table = functions_table(&app);
        assert_eq!(table.filter(), "a", "the widget gets the normalized filter");
        assert_eq!(table.sort(), Some((crate::vtable::FN_COL_START, true)), "by Start by default");
        assert!(texts.iter().any(|t| t == "a"), "'A' matches the row named 'a': {texts:?}");
        assert!(!texts.iter().any(|t| t == "b"), "…and hides 'b': {texts:?}");
        // Разрядность — вкладки (64), не догадка по адресам ниже 4 GiB.
        assert!(texts.iter().any(|t| t == "0000000014001000"), "16-digit VA: {texts:?}");
    }

    #[test]
    fn changing_the_sort_does_not_bump_the_functions_version() {
        let mut app = shell_app();
        let ctx = shell_ctx();
        let _ = frame(&mut app, &ctx);
        let version = app.view.functions_version(crate::SCRATCH_IMAGE_ID);
        let sort = Some((crate::vtable::FN_COL_NAME, false));
        app.tables.get_mut(&crate::SCRATCH_IMAGE_ID).unwrap().functions.set_sort(sort);
        let _ = frame(&mut app, &ctx);
        assert_eq!(app.view.functions_version(crate::SCRATCH_IMAGE_ID), version);
        assert_eq!(functions_table(&app).sort(), sort, "the sort lives in the table state");
    }

    #[test]
    fn the_table_selection_follows_select_function_and_a_row_click_selects_the_function() {
        let mut app = shell_app();
        let a = main_row();
        let b = crate::view::FunctionRow::folded(0x1400_2000, 0x1400_0000, Some("second"), None);
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![a.clone(), b.clone()], None);
        let ctx = shell_ctx();
        let _ = frame(&mut app, &ctx);
        assert_eq!(app.view.current_rva(), Some(a.rva));
        assert_eq!(functions_table(&app).selected().collect::<Vec<_>>(), vec![0]);

        // Selection from outside the table (listing, navigator, search).
        assert!(app.view.select_function(b.rva));
        let _ = frame(&mut app, &ctx);
        assert_eq!(functions_table(&app).selected().collect::<Vec<_>>(), vec![1]);
        assert_eq!(app.tables[&crate::SCRATCH_IMAGE_ID].synced_rva, Some(b.rva));

        // A click through the events path: the function is selected and the
        // listing goes to it; the sync mark moves with it (no scroll jump).
        let id = crate::SCRATCH_IMAGE_ID;
        app.handle_function_events(id, &ev_click(0));
        assert_eq!(app.view.current_rva(), Some(a.rva));
        assert_eq!(pending_goto(&app), Some(a.addr));
        assert_eq!(app.tables[&id].synced_rva, Some(a.rva));
        assert!(app.rename.is_none());

        // Enter does the same as a click.
        app.handle_function_events(id, &ev_activate(1));
        assert_eq!(app.view.current_rva(), Some(b.rva));
        assert_eq!(pending_goto(&app), Some(b.addr));

        // A double click opens the rename dialog on that function.
        app.handle_function_events(id, &ev_double(0));
        let r = app.rename.as_ref().expect("rename dialog");
        assert_eq!((r.rva, r.text.as_str()), (a.rva, "main"));
    }

    #[test]
    fn the_functions_table_stays_put_while_snapshots_arrive() {
        // Autoanalyze lands one snapshot at a time; the table must neither
        // re-sort nor drift: the selected first function stays painted at
        // the top frame after frame, without any input.
        let mut app = shell_app();
        let id = crate::SCRATCH_IMAGE_ID;
        let base = 0x1400_0000;
        let rows: Vec<crate::view::FunctionRow> = (0..200u64)
            .map(|i| {
                crate::view::FunctionRow::folded(
                    base + 0x1000 + i * 0x40,
                    base,
                    Some(&format!("f_{i:03}")),
                    None,
                )
            })
            .collect();
        app.view.set_functions(id, rows, None);
        assert_eq!(app.view.current_rva(), Some(0x1000));
        let version = app.view.functions_version(id);
        let ctx = shell_ctx();
        for step in 0..6u64 {
            let texts = painted_texts(&frame(&mut app, &ctx));
            assert!(
                texts.iter().any(|t| t == "f_000"),
                "frame {step}: first row visible: {texts:?}"
            );
            assert!(!texts.iter().any(|t| t == "f_199"), "frame {step}: last row not visible");
            for i in step * 10..step * 10 + 10 {
                app.view.set_snapshot(id, 0x1000 + i * 0x40, light_snapshot());
            }
        }
        assert_eq!(app.view.functions_version(id), version, "no snapshot bumped the key");
    }

    #[test]
    fn a_segment_row_click_through_the_table_events_moves_the_listing() {
        let mut app = shell_app();
        let id = crate::SCRATCH_IMAGE_ID;
        app.sample_sections.insert(
            id,
            vec![
                section(".text", 0x1400_1000, 0x1400_2000),
                section(".rdata", 0x1400_5000, 0x1400_6000),
            ],
        );
        let ctx = shell_ctx();
        let _ = frame(&mut app, &ctx);
        let segments = |app: &App| app.tables[&id].segments.selected().collect::<Vec<_>>();
        assert_eq!(segments(&app), vec![0], "the current function is in .text");

        // Click on `.rdata` (no functions): the listing goes to its start,
        // the selected row follows the listing position on the next frame.
        app.handle_segment_events(id, &ev_click(1));
        assert_eq!(pending_goto(&app), Some(0x1400_5000));
        assert_eq!(app.view.highlighted_listing_addrs(), &[0x1400_5000]);
        assert!(!app.hex_open);
        let _ = frame(&mut app, &ctx);
        assert_eq!(segments(&app), vec![1]);

        // Enter on `.text`: back to its first function.
        app.handle_segment_events(id, &ev_activate(0));
        assert_eq!(pending_goto(&app), Some(0x1400_1000));
        let _ = frame(&mut app, &ctx);
        assert_eq!(segments(&app), vec![0]);
    }

    #[test]
    fn clicking_the_current_function_brings_the_segments_selection_back_to_its_segment() {
        // После клика по сегменту данных функция осталась текущей; клик (или
        // Enter) по ней в Функциях ставит позицию листинга на её старт — как
        // `jump_to_section` — и Сегменты снова показывают `.text`.
        let mut app = shell_app();
        let id = crate::SCRATCH_IMAGE_ID;
        app.sample_sections.insert(
            id,
            vec![
                section(".text", 0x1400_1000, 0x1400_2000),
                section(".rdata", 0x1400_5000, 0x1400_6000),
            ],
        );
        let ctx = shell_ctx();
        let segments = |app: &App| app.tables[&id].segments.selected().collect::<Vec<_>>();
        let _ = frame(&mut app, &ctx);
        app.handle_segment_events(id, &ev_click(1));
        let _ = frame(&mut app, &ctx);
        assert_eq!(segments(&app), vec![1]);
        assert_eq!(app.view.current_rva(), Some(main_row().rva), "still the current function");

        app.handle_function_events(id, &ev_click(0));
        assert_eq!(app.view.highlighted_listing_addrs(), &[main_row().addr]);
        assert_eq!(pending_goto(&app), Some(main_row().addr));
        let _ = frame(&mut app, &ctx);
        assert_eq!(segments(&app), vec![0], "the listing position is back in .text");

        app.handle_segment_events(id, &ev_click(1));
        app.handle_function_events(id, &ev_activate(0));
        let _ = frame(&mut app, &ctx);
        assert_eq!(segments(&app), vec![0], "Enter does the same");
    }

    #[test]
    fn clearing_the_filter_scrolls_the_table_back_to_the_selected_function() {
        // Выбранная функция отфильтрована — `scroll_to_row` уходит впустую;
        // после снятия фильтра таблица должна снова подъехать к ней, а не
        // остаться на нулевой прокрутке, куда её прижал короткий список.
        let mut app = shell_app();
        let id = crate::SCRATCH_IMAGE_ID;
        let base = 0x1400_0000;
        let rows: Vec<crate::view::FunctionRow> = (0..200u64)
            .map(|i| {
                crate::view::FunctionRow::folded(
                    base + 0x1000 + i * 0x40,
                    base,
                    Some(&format!("f_{i:03}")),
                    None,
                )
            })
            .collect();
        app.view.set_functions(id, rows, None);
        assert!(app.view.select_function(0x1000 + 150 * 0x40));
        let ctx = shell_ctx();
        let visible = |texts: &[String], name: &str| texts.iter().any(|t| t == name);

        let texts = painted_texts(&frame(&mut app, &ctx));
        assert!(visible(&texts, "f_150") && !visible(&texts, "f_000"), "centred on f_150");

        app.function_filter = "f_00".into();
        let texts = painted_texts(&frame(&mut app, &ctx));
        assert!(visible(&texts, "f_000") && !visible(&texts, "f_150"), "f_150 filtered out");

        app.function_filter.clear();
        let texts = painted_texts(&frame(&mut app, &ctx));
        assert!(
            visible(&texts, "f_150") && !visible(&texts, "f_000"),
            "back at the selected function after the filter is cleared: {texts:?}"
        );
    }

    #[test]
    fn the_functions_name_column_never_collapses_in_the_default_left_column() {
        // Владелец: в панели 260 px три правые колонки съедали всю ширину, и
        // «Имя» схлопывалась в ноль — имён не видно. Теперь колонка по
        // умолчанию 400 px, а «Имя» не уже 140 px: имя первой строки рисуется
        // целиком (без «…») левее колонки «Старт».
        let mut app = shell_app();
        let ctx = shell_ctx();
        let shapes = frame(&mut app, &ctx);
        let start_x = header_x(&shapes, app.locale().t(Key::ColStart));
        let names: Vec<egui::Rect> = shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "main" => {
                    Some(s.shape.visual_bounding_rect())
                }
                _ => None,
            })
            .collect();
        assert!(
            names.iter().any(|r| r.width() > 0.0 && r.right() < start_x),
            "the name 'main' is painted whole in the Name column, left of Start at {start_x}: {names:?}"
        );
    }

    /// Приложение с одной функцией `main` в scratch-образе: каркас анализа
    /// рисуется целиком — колонка, зазор, контент.
    fn shell_app() -> App {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![main_row()], None);
        app
    }

    fn shell_ctx() -> egui::Context {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
        ctx
    }

    const SCREEN: egui::Rect =
        egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1200.0, 800.0));

    fn screen_input() -> egui::RawInput {
        egui::RawInput { screen_rect: Some(SCREEN), ..Default::default() }
    }

    /// Фигуры кадра — и сразу отпустить `FullOutput`: красный assert при
    /// живом `out` уронил бы debug_assert в Drop `TexturesDelta` и убил бы
    /// весь тестовый бинарник, а не один тест.
    fn shapes_of(mut out: egui::FullOutput) -> Vec<egui::epaint::ClippedShape> {
        let shapes = std::mem::take(&mut out.shapes);
        out.drop_without_applying_deltas();
        shapes
    }

    /// Рамки блоков — Сегменты, Функции, контент, в этом порядке: высокие
    /// прямоугольники с обводкой правее рейла (чипы и поле поиска — по
    /// 20 px, рейл — у самого левого края окна).
    fn painted_boxes(
        shapes: &[egui::epaint::ClippedShape],
    ) -> (egui::Rect, egui::Rect, egui::Rect) {
        let mut boxes: Vec<egui::Rect> = shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Rect(r)
                    if r.stroke.width > 0.0 && r.rect.height() >= 100.0 && r.rect.left() >= 1.0 =>
                {
                    Some(r.rect)
                }
                _ => None,
            })
            .collect();
        boxes.sort_by(|a, b| a.left().total_cmp(&b.left()).then(a.top().total_cmp(&b.top())));
        assert_eq!(boxes.len(), 3, "Segments, Functions and the content box: {boxes:?}");
        assert!((boxes[0].left() - boxes[1].left()).abs() <= 0.5, "{boxes:?}");
        assert!(boxes[0].top() < boxes[1].top(), "{boxes:?}");
        (boxes[0], boxes[1], boxes[2])
    }

    #[test]
    fn the_left_column_and_the_content_are_separated_by_the_gap_with_the_grip_inside() {
        // Владелец: вертикальный сплиттер — такой же, как горизонтальный
        // между блоками: от рамок колонки до рамки контента ровно `LEFT_GAP`,
        // в зазоре ничего, кроме грипа «⋮» по центру высоты. Всё — по
        // нарисованным фигурам, не по геометрии панели.
        let mut app = shell_app();
        let ctx = shell_ctx();
        let shapes = shapes_of(ctx.run_ui(screen_input(), |ui| {
            let _ = app.ui(ui);
        }));
        let (segments, functions, content) = painted_boxes(&shapes);
        let gap = f32::from(LEFT_GAP);
        let column_right = segments.right().max(functions.right());
        let gap_rect = egui::Rect::from_min_max(
            egui::pos2(column_right, segments.top()),
            egui::pos2(content.left(), functions.bottom()),
        );
        // Внутренность зазора — без его собственных рёбер, на которых
        // лежат рамки блоков и заливки панелей.
        let interior = gap_rect.shrink2(egui::vec2(0.5, 0.0));
        let intruders: Vec<egui::Rect> = shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.rect.intersects(interior) => Some(r.rect),
                _ => None,
            })
            .collect();
        let mut dots: Vec<egui::Pos2> = shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Circle(c)
                    if gap_rect.contains_rect(s.shape.visual_bounding_rect()) =>
                {
                    Some(c.center)
                }
                _ => None,
            })
            .collect();

        assert!(
            (content.left() - column_right - gap).abs() <= 0.5,
            "{segments:?} {functions:?} | {content:?}"
        );
        assert!(intruders.is_empty(), "rects inside the gap {gap_rect:?}: {intruders:?}");
        assert_eq!(dots.len(), 3, "three grip dots inside the gap {gap_rect:?}: {dots:?}");
        dots.sort_by(|a, b| a.y.total_cmp(&b.y));
        let x = gap_rect.center().x;
        assert!(dots.iter().all(|c| (c.x - x).abs() <= 0.5), "vertical, centred: {dots:?}");
        assert!((dots[1].y - gap_rect.center().y).abs() <= 0.5, "mid-height: {dots:?}");
        assert_eq!(dots[1].y - dots[0].y, crate::shell::GRIP_STEP);
        assert_eq!(dots[2].y - dots[1].y, crate::shell::GRIP_STEP);
    }

    #[test]
    fn the_content_box_is_framed_level_with_the_left_boxes() {
        // Макет: контент — такой же блок в рамке 1 px, верх вровень с верхом
        // «Сегментов», низ — с низом «Функций», от колонки — зазор с грипом,
        // 6 px до правого края окна; линии на рёбрах рамки не двоятся.
        let mut app = shell_app();
        let ctx = shell_ctx();
        let shapes = shapes_of(ctx.run_ui(screen_input(), |ui| {
            let _ = app.ui(ui);
        }));
        let (segments, functions, content) = painted_boxes(&shapes);
        let tall_vlines: Vec<f32> = shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::LineSegment { points, .. }
                    if points[0].x == points[1].x && (points[0].y - points[1].y).abs() > 100.0 =>
                {
                    Some(points[0].x)
                }
                _ => None,
            })
            .collect();

        assert!(
            (content.top() - segments.top()).abs() <= 0.5,
            "level tops: {segments:?} {content:?}"
        );
        assert!(
            (content.bottom() - functions.bottom()).abs() <= 0.5,
            "level bottoms: {functions:?} {content:?}"
        );
        let column_right = segments.right().max(functions.right());
        assert!((content.left() - column_right - f32::from(LEFT_GAP)).abs() <= 0.5, "{content:?}");
        assert!(
            (content.right() - (SCREEN.right() - f32::from(LEFT_PAD))).abs() <= 0.5,
            "{content:?}"
        );
        for x in tall_vlines {
            assert!(
                (x - content.left()).abs() > 1.5 && (x - content.right()).abs() > 1.5,
                "a line at x={x} doubles the content frame {content:?}"
            );
        }
    }

    fn section(name: &str, start: u64, end: u64) -> crate::sample_probe::SectionInfo {
        crate::sample_probe::SectionInfo {
            name: name.into(),
            start,
            end,
            executable: name.starts_with(".text"),
        }
    }

    /// Текст заголовка колонки `label` в кадре: левый край его галереи.
    fn header_x(shapes: &[egui::epaint::ClippedShape], label: &str) -> f32 {
        shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == label => Some(t.pos.x),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{label:?} painted"))
    }

    #[test]
    fn the_functions_header_is_name_and_start_without_a_length_column() {
        // A11 (владелец: «от Длины особо толку нет»): в блоке Функций —
        // заголовки Имя и Старт, ни «Длина» / «Length», ни «—» неизвестной
        // длины; сортировка по умолчанию по-прежнему по Старту.
        let mut app = shell_app();
        let ctx = shell_ctx();
        let loc = app.locale();
        let texts = painted_texts(&shapes_of(ctx.run_ui(screen_input(), |ui| {
            ui.set_max_width(540.0);
            app.functions(ui);
        })));
        assert!(texts.iter().any(|t| t == loc.t(Key::ColName)), "Name header: {texts:?}");
        assert!(texts.iter().any(|t| t == loc.t(Key::ColStart)), "Start header: {texts:?}");
        assert!(!texts.iter().any(|t| t == "Длина" || t == "Length"), "no Length: {texts:?}");
        assert!(!texts.iter().any(|t| t == "—"), "no unknown-length dash: {texts:?}");
        assert!(texts.iter().any(|t| t == "main"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "0000000014001000"), "{texts:?}");
        assert_eq!(functions_table(&app).sort(), Some((crate::vtable::FN_COL_START, true)));
    }

    #[test]
    fn the_name_column_stretches_and_the_numbers_sit_at_the_right_edge() {
        // Спецификация: Имя тянется на остаток, Старт — по содержимому у
        // правого края, текст выровнен вправо моноширинным —
        // в обеих таблицах и с первого кадра (ширины считает painter, а не
        // sizing pass).
        // Вкладка 64-битная: 16 hex-цифр в обеих таблицах.
        let mut app = shell_app();
        app.sample_sections
            .insert(crate::SCRATCH_IMAGE_ID, vec![section(".text", 0x1400_1000, 0x1400_3000)]);
        let ctx = shell_ctx();
        let loc = app.locale();
        let (name, start) = (loc.t(Key::ColName), loc.t(Key::ColStart));
        for pane in [0, 1] {
            let shapes = shapes_of(ctx.run_ui(screen_input(), |ui| {
                ui.set_max_width(540.0);
                if pane == 0 { app.sections_pane(ui) } else { app.functions(ui) }
            }));
            let (name_x, start_x) = (header_x(&shapes, name), header_x(&shapes, start));
            let va: Vec<(egui::Rect, egui::FontId)> = shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == "0000000014001000" => Some((
                        s.shape.visual_bounding_rect(),
                        t.galley.job.sections[0].format.font_id.clone(),
                    )),
                    _ => None,
                })
                .collect();
            assert!(name_x < 20.0, "pane {pane}: Name header at the left edge: {name_x}");
            assert!(
                start_x > 300.0 && start_x < 540.0,
                "pane {pane}: Start header in the right part of a 540 px box: {start_x}"
            );
            assert_eq!(va.len(), 1, "pane {pane}: one VA cell: {va:?}");
            let (cell, font) = &va[0];
            assert_eq!(font.family, egui::FontFamily::Monospace, "pane {pane}");
            assert!(cell.right() > 400.0, "pane {pane}: VA right-aligned near the edge: {cell:?}");
        }
    }

    #[test]
    fn the_scrollbar_reserves_its_strip_instead_of_covering_the_last_column() {
        // Владелец: полоса прокрутки рисовалась поверх последней колонки.
        // Полоса — не плавающая: таблица отдаёт ей место справа.
        let mut app = shell_app();
        let base = 0x1400_0000;
        let rows: Vec<crate::view::FunctionRow> = (1..=200u64)
            .map(|i| crate::view::FunctionRow::folded(base + i * 0x40, base, None, None))
            .collect();
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, rows, None);
        let ctx = shell_ctx();
        // Окно пониже — блок Функций ~300 px; три кадра с ходом времени, чтобы
        // полоса появилась (её нужность известна с прошлого кадра) и
        // анимация её ширины закончилась.
        let input = |t: f64| egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 660.0),
            )),
            time: Some(t),
            ..Default::default()
        };
        for t in 0..2 {
            run_ui(&ctx, input(f64::from(t)), |ui| {
                let _ = app.ui(ui);
            });
        }
        let shapes = shapes_of(ctx.run_ui(input(2.0), |ui| {
            let _ = app.ui(ui);
        }));
        let (_, functions, _) = painted_boxes(&shapes);
        let body_top = functions.top() + crate::shell::PANEL_HEADER_H + 80.0;
        let body: Vec<(egui::Rect, egui::Rect)> = shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t)
                    if t.pos.y >= body_top
                        && t.pos.y < functions.bottom()
                        && t.pos.x > functions.left() =>
                {
                    Some((s.shape.visual_bounding_rect(), s.clip_rect))
                }
                _ => None,
            })
            .collect();
        assert!((250.0..=350.0).contains(&functions.height()), "a ~300 px box: {functions:?}");
        assert!(body.len() >= 10, "body rows painted: {}", body.len());
        let inner_right = functions.right() - 1.0;
        // Полоса `egui-vtable` — своя колонка 10 px справа (`SCROLLBAR_W`,
        // у крейта приватная).
        let bar = 10.0;
        for (text, clip) in &body {
            assert!(text.right() <= inner_right - bar + 0.5, "text {text:?} under the bar");
            assert!(
                clip.right() <= inner_right - bar + 0.5,
                "cell clip {clip:?} reaches under the bar (inner right {inner_right}, bar {bar})"
            );
        }
    }

    #[test]
    fn va_width_comes_from_the_probe_or_the_farthest_segment_not_64_by_default() {
        // Владелец: «Старт» печатал 16 цифр, пока образ грузился (bits ещё
        // 0), и 8 после — ширина скакала. Разрядность — из пробы вкладки, а
        // пока её нет — по самому дальнему концу сегмента.
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.view.add_scratch(scratch_tab("foo.exe"));
        app.view.set_image_meta(crate::SCRATCH_IMAGE_ID, 0, 0);
        app.sample_sections
            .insert(crate::SCRATCH_IMAGE_ID, vec![section(".text", 0x40_1000, 0x41_0000)]);
        assert_eq!(app.va_bits(), 32, "segments end below 4 GiB → 8 digits");
        app.sample_sections
            .insert(crate::SCRATCH_IMAGE_ID, vec![section(".text", 0x1_4000_1000, 0x1_4003_0000)]);
        assert_eq!(app.va_bits(), 64, "a segment end past u32::MAX → 16 digits");

        // Проба знает разрядность раньше списка функций: вкладка берёт её.
        app.sample_sections.remove(&crate::SCRATCH_IMAGE_ID);
        app.handle_msg(Msg::SampleProbed {
            image_id: crate::SCRATCH_IMAGE_ID,
            probe: Ok(crate::sample_probe::SampleProbe {
                path: PathBuf::from("foo.exe"),
                name: "foo.exe".into(),
                kind: ImageKind::Pe,
                bits: 32,
                base: 0x40_0000,
                entry: None,
                entry_rva: None,
                size_of_image: 0,
                file_size: 0,
                timestamp: None,
                subsystem: None,
                sections: vec![section(".text", 0x40_1000, 0x41_0000)],
                pdb: None,
                version: Default::default(),
                module_count: None,
                captured_bytes: None,
            }),
        });
        assert_eq!(app.view.current_image().map(|i| i.bits), Some(32));
        assert_eq!(app.va_bits(), 32);
        // Загрузка функций подтверждает: ширина та же, без скачка.
        app.view.set_image_meta(crate::SCRATCH_IMAGE_ID, 32, 0x40_0000);
        assert_eq!(app.va_bits(), 32);
    }

    /// RV-H H4 (31): пока разрядность не известна, `va_bits` (≈12 вызовов
    /// за кадр) не обходит секции дампа и строки функций на каждый вызов:
    /// конец секций — один проход на список, строка — последняя.
    #[test]
    fn va_bits_before_the_probe_scans_the_sections_once_per_list() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.view.add_scratch(scratch_tab("dump.dmp"));
        app.view.set_image_meta(crate::SCRATCH_IMAGE_ID, 0, 0);
        let regions: Vec<_> = (0..20_000u64)
            .map(|i| {
                section("r", 0x1000_0000 + i * 0x2_0000, 0x1000_0000 + i * 0x2_0000 + 0x1_0000)
            })
            .collect();
        app.sample_sections.insert(crate::SCRATCH_IMAGE_ID, regions);
        for _ in 0..12 {
            assert_eq!(app.va_bits(), 32);
        }
        assert_eq!(app.far_section_scans.get(), 1);
        app.sample_sections.insert(
            crate::SCRATCH_IMAGE_ID,
            vec![
                section("r", 0x1000_0000, 0x1001_0000),
                section("hi", 0x1_0000_0000, 0x1_0001_0000),
            ],
        );
        assert_eq!(app.va_bits(), 64, "a new list is scanned again");
        assert_eq!(app.far_section_scans.get(), 2);
    }

    #[test]
    fn a_section_click_goes_to_its_first_function_or_to_its_start_and_never_opens_hex() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        let base = 0x1400_0000;
        let rows: Vec<crate::view::FunctionRow> = [0x1000u64, 0x2000, 0x2800]
            .iter()
            .map(|rva| crate::view::FunctionRow::folded(base + rva, base, None, None))
            .collect();
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, rows, None);
        assert_eq!(app.view.current_rva(), Some(0x1000));

        // Секция начинается между функциями: идём к первой функции внутри неё.
        app.jump_to_section(base + 0x1800, base + 0x3000);
        assert_eq!(app.view.current_rva(), Some(0x2000));
        assert_eq!(pending_goto(&app), Some(base + 0x2000));
        assert!(!app.hex_open, "a section jump never opens Hex");

        // Секция без функций (`.rdata`, `.pdata`): листинг всё равно
        // переходит к её началу — данные там есть; выбор функции не
        // меняется, статуса нет, Hex закрыт.
        app.jump_to_section(base + 0x5000, base + 0x6000);
        assert_eq!(app.view.current_rva(), Some(0x2000));
        assert_eq!(app.view.highlighted_listing_addrs(), &[base + 0x5000]);
        assert_eq!(pending_goto(&app), Some(base + 0x5000));
        assert_eq!(app.view.status(), None);
        assert!(!app.hex_open);
    }

    #[test]
    fn rename_flow_begins_on_the_current_function_and_commits_the_new_name() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![main_row()], None);
        let rva = main_row().rva;
        app.sample_sections.insert(
            crate::SCRATCH_IMAGE_ID,
            vec![crate::sample_probe::SectionInfo {
                name: ".text".into(),
                start: 0x1400_1000,
                end: 0x1400_2000,
                executable: true,
            }],
        );
        app.ensure_doc(crate::SCRATCH_IMAGE_ID);
        app.on_listing_chunk(crate::SCRATCH_IMAGE_ID, 0x1400_1000, 0, vec![], vec![]);
        assert!(app.docs[&crate::SCRATCH_IMAGE_ID].has_chunk(0x1400_1000));

        assert!(app.rename.is_none());
        app.begin_rename();
        let r = app.rename.as_ref().expect("rename dialog for the current function");
        assert_eq!((r.image_id, r.rva), (crate::SCRATCH_IMAGE_ID, rva));
        assert_eq!(r.text, "main", "prefilled with the current name");

        app.rename.as_mut().unwrap().text = "  parse_header ".into();
        app.commit_rename();
        assert!(app.rename.is_none());
        assert_eq!(app.view.current_row().unwrap().name, "parse_header", "trimmed and applied");
        assert!(
            !app.docs[&crate::SCRATCH_IMAGE_ID].has_chunk(0x1400_1000),
            "listing chunks carried the old name and are recomputed"
        );
        assert_eq!(app.view.status(), Some(crate::view::ViewStatus::RenameSessionOnly));

        app.begin_rename();
        app.rename.as_mut().unwrap().text = "   ".into();
        app.commit_rename();
        assert_eq!(app.view.current_row().unwrap().name, "parse_header", "empty name is a no-op");
    }

    /// RV-H H4 (19): полоса автоанализа на паузе не просит перерисовку
    /// (прежде — 10 Гц всё время паузы); идущий автоанализ — к смене
    /// секунды в подписи, не 10 Гц; продолжение — снова.
    #[test]
    fn a_paused_autoanalyze_strip_does_not_repaint() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let id = crate::SCRATCH_IMAGE_ID;
        app.analysis_unlocked.insert(id);
        app.view.add_scratch(scratch_tab("pause.exe"));
        app.view.set_functions(id, six_rows(), None);
        app.enqueue_autoanalyze(id);
        let ctx = egui::Context::default();
        let delay = |app: &mut App| {
            let out = ctx.run_ui(egui::RawInput::default(), |ui| app.paint_ida_strip(ui));
            let d = out.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
            let texts = painted_texts(&out.shapes);
            out.drop_without_applying_deltas();
            (d, texts)
        };
        // egui просит пару кадров на старте — смотрим установившийся.
        let mut running = Duration::ZERO;
        for _ in 0..3 {
            running = delay(&mut app).0;
        }
        assert!(running > Duration::ZERO && running <= Duration::from_secs(1), "{running:?}");
        app.set_autoanalyze_paused(id, true);
        let _ = delay(&mut app);
        let (paused, texts) = delay(&mut app);
        assert_eq!(paused, Duration::MAX, "no repaint while paused");
        assert!(texts.iter().any(|t| t.contains("пауз") || t.contains("paused")), "{texts:?}");
        app.set_autoanalyze_paused(id, false);
        let _ = delay(&mut app);
        let (resumed, _) = delay(&mut app);
        assert!(resumed <= Duration::from_secs(1), "{resumed:?}");
    }

    #[test]
    fn paused_autoanalyze_sends_nothing_until_resumed() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        let base = 0x1400_0000;
        let rows: Vec<crate::view::FunctionRow> = (1..=6u64)
            .map(|i| crate::view::FunctionRow::folded(base + i * 0x1000, base, None, None))
            .collect();
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, rows, None);

        let id = crate::SCRATCH_IMAGE_ID;
        app.enqueue_autoanalyze(id);
        assert_eq!(app.autoanalyze_inflight.len(), 4, "MAX_INFLIGHT jobs go out at once");
        assert_eq!(queued_of(&app, id), 2);

        app.set_autoanalyze_paused(id, true);
        app.handle_msg(Msg::Snapshot {
            image_id: id,
            rva: 0x1000,
            snap: light_snapshot(),
            open_gen: 0,
        });
        assert_eq!(app.autoanalyze_inflight.len(), 3, "the reply is counted…");
        assert_eq!(queued_of(&app, id), 2, "…but nothing new is sent while paused");
        assert!(
            app.strip_analysis().current.is_some(),
            "the strip stays: work is not finished, only paused"
        );

        app.set_autoanalyze_paused(id, false);
        assert_eq!(app.autoanalyze_inflight.len(), 4, "resume refills the in-flight window");
        assert_eq!(queued_of(&app, id), 1);
    }

    #[test]
    fn a_superseded_light_upgrade_is_requested_again() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        let a = main_row();
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![a.clone()], None);
        app.view.set_snapshot(crate::SCRATCH_IMAGE_ID, a.rva, light_snapshot());

        assert!(app.view.select_function(a.rva));
        app.request_missing(); // marks full_upgrade_pending, sends gen 1
        assert_eq!(app.view.needs_snapshot(), None, "pending upgrade is not re-asked");

        app.handle_msg(Msg::Superseded { image_id: crate::SCRATCH_IMAGE_ID, rva: a.rva });
        assert_eq!(
            app.view.needs_snapshot().map(|(_, _, rva)| rva),
            Some(a.rva),
            "after Superseded the light slot must ask for its upgrade again"
        );
    }

    /// Сколько раз кадр рисует `text`. Заголовок окна считается рядом с
    /// одноимённым чипом полосы инструментов, поэтому сравнивают с кадром,
    /// где окно закрыто, а не с нулём.
    fn text_count(shapes: &[egui::epaint::ClippedShape], text: &str) -> usize {
        painted_texts(shapes).iter().filter(|t| t.as_str() == text).count()
    }

    /// Кадр одной полосы инструментов: её прямоугольник, коробки чипов
    /// (обведённые `CHIP_H`-прямоугольники) и чернила подписей: у текста —
    /// квад первого глифа (заглавная, по ней мерим высоту заглавных), у
    /// иконки Material (частная зона Unicode) — чернила всего глифа.
    fn tool_strip_geometry(
        app: &mut App,
        ctx: &egui::Context,
    ) -> (egui::Rect, Vec<egui::Rect>, Vec<(String, egui::Rect)>) {
        let mut strip = egui::Rect::NOTHING;
        let out = ctx.run_ui(screen_input(), |ui| {
            strip = ui.scope(|ui| app.paint_tools_strip(ui)).response.rect;
        });
        let mut chips = Vec::new();
        let mut inks = Vec::new();
        for s in &out.shapes {
            match &s.shape {
                egui::Shape::Rect(r)
                    if r.stroke.width > 0.0
                        && (r.rect.height() - crate::shell::CHIP_H).abs() < 0.01 =>
                {
                    chips.push(r.rect);
                }
                egui::Shape::Text(t) => {
                    let text = t.galley.text().to_owned();
                    let icon = text.chars().any(|c| ('\u{E000}'..='\u{F8FF}').contains(&c));
                    let ink = if icon {
                        t.galley.mesh_bounds.translate(t.pos.to_vec2())
                    } else {
                        let row = &t.galley.rows[0];
                        let g = &row.glyphs[0];
                        let top = t.pos.y + row.pos.y + (g.pos.y + g.uv_rect.offset.y).round();
                        let left = t.pos.x + row.pos.x + g.pos.x + g.uv_rect.offset.x;
                        egui::Rect::from_min_size(egui::pos2(left, top), g.uv_rect.size)
                    };
                    inks.push((text, ink));
                }
                _ => {}
            }
        }
        out.drop_without_applying_deltas();
        (strip, chips, inks)
    }

    #[test]
    fn tool_strip_chips_sit_centred_in_the_strip_and_their_labels_in_the_chips() {
        // Владелец (скриншот 2026-09-24): подписи чипов не по центру кнопок,
        // кнопки — не по центру полосы; справа — иконки. Мерим: равные поля
        // сверху и снизу у каждой коробки; у текста — заглавная буква по
        // центру коробки (±0.5 px), у иконки — её чернила по центру.
        let mut app = shell_app();
        let ctx = shell_ctx();
        let _ = tool_strip_geometry(&mut app, &ctx);
        let (strip, chips, inks) = tool_strip_geometry(&mut app, &ctx);
        // 2 стрелки + 9 текстовых + пауза, «Запустить автоанализ» (UIFIX-1:
        // у `shell_app` он ещё не запускался), сохранить, перечитать, поиск.
        assert_eq!(chips.len(), 16, "chips: {chips:?}");
        for chip in &chips {
            let (top, bottom) = (chip.top() - strip.top(), strip.bottom() - chip.bottom());
            assert!((top - bottom).abs() <= 0.5, "chip {chip:?} in {strip:?}: {top} vs {bottom}");
            assert!(top >= 2.0, "the chip has air above it: {top}");
        }
        let labels = [
            "Граф",
            "C",
            "Hex",
            "Перекрёстки",
            "Импорты",
            "Экспорты",
            "Локальные типы",
            "Строки",
            "Отладка",
            "Запустить автоанализ",
        ];
        let mut seen = 0;
        for (text, ink) in &inks {
            let Some(chip) = chips.iter().find(|c| c.contains(ink.center())) else {
                continue;
            };
            seen += 1;
            let dy = ink.center().y - chip.center().y;
            assert!(dy.abs() <= 0.5, "{text:?}: ink {ink:?} off the chip centre {chip:?} by {dy}");
            let icon = !labels.contains(&text.as_str());
            if icon {
                let dx = ink.center().x - chip.center().x;
                assert!(dx.abs() <= 0.5, "{text:?}: icon off horizontally by {dx}");
            }
        }
        for l in labels {
            assert!(inks.iter().any(|(t, _)| t == l), "{l:?} painted: {inks:?}");
        }
        assert_eq!(seen, 16, "one label per chip: {inks:?}");
        // Одна базовая линия у всех подписей-текстов.
        let baselines: Vec<f32> = inks
            .iter()
            .filter(|(t, _)| labels.contains(&t.as_str()))
            .map(|(_, ink)| ink.bottom())
            .collect();
        let (lo, hi) =
            baselines.iter().fold((f32::MAX, f32::MIN), |(a, b), &y| (a.min(y), b.max(y)));
        assert!(hi - lo <= 1.0, "labels share one baseline: {baselines:?}");
    }

    #[test]
    fn the_strip_search_button_opens_the_search_window_like_ctrl_f() {
        let mut app = shell_app();
        let ctx = shell_ctx();
        let (_, chips, inks) = tool_strip_geometry(&mut app, &ctx);
        let icon = ICON_SEARCH.codepoint;
        let ink = inks.iter().find(|(t, _)| t == icon).map(|(_, r)| *r).expect("magnifier painted");
        let chip = *chips.iter().find(|c| c.contains(ink.center())).expect("in a chip");
        assert!(!app.search_open);
        let click = |pressed: bool| egui::Event::PointerButton {
            pos: chip.center(),
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        for events in
            [vec![egui::Event::PointerMoved(chip.center())], vec![click(true)], vec![click(false)]]
        {
            let input = egui::RawInput { events, ..screen_input() };
            ctx.run_ui(input, |ui| app.paint_tools_strip(ui)).drop_without_applying_deltas();
        }
        assert!(app.search_open, "the magnifier opens the search window");
        assert_eq!(Locale::Ru.t(Key::SearchButtonTip), "Поиск (Ctrl+F)");
        assert_eq!(Locale::En.t(Key::SearchButtonTip), "Search (Ctrl+F)");
    }

    /// Все окна `App` с иконкой заголовка: `(заголовок, глиф)`. Граф и C
    /// носят в заголовке текущую функцию (`shell_app` выбирает `main`).
    fn tool_window_titles(app: &App) -> Vec<(String, &'static str)> {
        let loc = app.locale();
        let row = app.view.current_row().expect("shell_app selects main");
        let of_function = |pane: &str| format!("{}:{:#x} - {}", row.name, row.addr, pane);
        vec![
            (loc.t(Key::ConsoleTitle).to_owned(), ICON_TERMINAL.codepoint),
            (of_function(loc.t(Key::PaneGraph)), ICON_ACCOUNT_TREE.codepoint),
            (of_function(loc.t(Key::PaneC)), ICON_CODE.codepoint),
            (loc.t(Key::PaneHex).to_owned(), ICON_TAG.codepoint),
            (loc.t(Key::XrefsHeader).to_owned(), ICON_ALT_ROUTE.codepoint),
            (loc.t(Key::PaneImports).to_owned(), ICON_DOWNLOAD.codepoint),
            (loc.t(Key::PaneExports).to_owned(), ICON_UPLOAD.codepoint),
            (loc.t(Key::PaneLocalTypes).to_owned(), ICON_DATA_OBJECT.codepoint),
            (loc.t(Key::SearchTitle).to_owned(), ICON_SEARCH.codepoint),
            (loc.t(Key::RenameTitle).to_owned(), ICON_EDIT.codepoint),
            (loc.t(Key::SettingsTitle).to_owned(), ICON_SETTINGS.codepoint),
        ]
    }

    fn set_all_tool_windows(app: &mut App, open: bool) {
        app.settings_open = open;
        app.console_open = open;
        app.graph_open = open;
        app.c_open = open;
        app.hex_open = open;
        app.xrefs_open = open;
        app.imports_open = open;
        app.exports_open = open;
        app.types_open = open;
        app.search_open = open;
        app.rename = open.then(|| RenameState {
            image_id: crate::SCRATCH_IMAGE_ID,
            rva: main_row().rva,
            text: "main".into(),
        });
    }

    #[test]
    fn tool_windows_paint_icon_and_title_only_while_open() {
        // Каждое окно — на `egui_window::WindowPanel`: в заголовке глиф
        // Material и текст `Key::*Title`; с опущенным флагом окно не
        // рисуется вовсе, и флаг после кадра не трогается.
        let mut app = shell_app();
        let ctx = shell_ctx();
        let closed = frame(&mut app, &ctx);
        set_all_tool_windows(&mut app, true);
        // Первый кадр новой `Area` у egui — sizing pass с невидимым
        // painter'ом (`area.rs`: `sizing_pass = state.is_none()`); фигуры
        // берут со второго.
        let _ = frame(&mut app, &ctx);
        let open = frame(&mut app, &ctx);
        let titles = tool_window_titles(&app);
        for (title, icon) in &titles {
            assert_eq!(
                text_count(&open, title),
                text_count(&closed, title) + 1,
                "title {title:?} is painted once more while the window is open"
            );
            assert_eq!(
                text_count(&open, icon),
                text_count(&closed, icon) + 1,
                "the icon of {title:?} is painted in its title bar"
            );
        }
        assert!(app.console_open && app.graph_open && app.c_open && app.hex_open);
        assert!(app.xrefs_open && app.imports_open && app.exports_open && app.types_open);
        assert!(app.search_open && app.rename.is_some() && app.settings_open);

        set_all_tool_windows(&mut app, false);
        let closed_again = frame(&mut app, &ctx);
        for (title, icon) in &titles {
            assert_eq!(text_count(&closed_again, title), text_count(&closed, title), "{title:?}");
            assert_eq!(text_count(&closed_again, icon), text_count(&closed, icon), "{title:?}");
        }
    }

    /// Кадр с клавишей `key` (без модификаторов).
    fn key_frame(
        app: &mut App,
        ctx: &egui::Context,
        key: egui::Key,
    ) -> Vec<egui::epaint::ClippedShape> {
        let input = egui::RawInput {
            screen_rect: Some(SCREEN),
            // Нажатие и отпускание в одном кадре: иначе egui считает
            // следующее нажатие той же клавиши автоповтором (клавиша «зажата»).
            events: vec![
                egui::Event::Key {
                    key,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::default(),
                },
                egui::Event::Key {
                    key,
                    physical_key: None,
                    pressed: false,
                    repeat: false,
                    modifiers: egui::Modifiers::default(),
                },
            ],
            ..Default::default()
        };
        shapes_of(ctx.run_ui(input, |ui| {
            let _ = app.ui(ui);
        }))
    }

    /// EXT-1: F3 переключает окно графа, но не под указателем над окном
    /// профайлера — там F3 — поиск зоны egui-prof.
    #[test]
    fn f3_toggles_the_graph_except_over_the_profiler_window() {
        let mut app = shell_app();
        let ctx = shell_ctx();
        let _ = frame(&mut app, &ctx);
        assert!(!app.graph_open);
        let _ = key_frame(&mut app, &ctx, egui::Key::F3);
        assert!(app.graph_open, "F3 opens the graph");
        ctx.data_mut(|d| d.insert_temp(egui::Id::new("vect_profiler.hovered"), true));
        assert!(crate::profiling::pointer_over_window(&ctx));
        let _ = key_frame(&mut app, &ctx, egui::Key::F3);
        assert!(app.graph_open, "F3 over the profiler is the profiler's");
        ctx.data_mut(|d| d.insert_temp(egui::Id::new("vect_profiler.hovered"), false));
        let _ = key_frame(&mut app, &ctx, egui::Key::F3);
        assert!(!app.graph_open, "away from it F3 is the graph's again");
    }

    #[test]
    fn settings_window_paints_its_tabs_and_closes_via_the_flag() {
        // «Настройки» — окно на `egui_window` (иконка ICON_SETTINGS, заголовок
        // `Key::SettingsTitle`), не модалка: вкладки Программа / Проекты / MCP
        // внутри, опущенный флаг убирает окно, Esc его не трогает.
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let ctx = shell_ctx();
        let closed = frame(&mut app, &ctx);
        app.settings_open = true;
        let _ = frame(&mut app, &ctx);
        let open = frame(&mut app, &ctx);
        let loc = app.locale();
        let title = loc.t(Key::SettingsTitle);
        assert_eq!(text_count(&open, title), text_count(&closed, title) + 1);
        let icon = ICON_SETTINGS.codepoint;
        assert_eq!(text_count(&open, icon), text_count(&closed, icon) + 1, "icon in the title bar");
        for key in [Key::SettingsTabProgram, Key::SettingsTabProjects, Key::SettingsMcp] {
            let tab = loc.t(key);
            assert_eq!(text_count(&open, tab), text_count(&closed, tab) + 1, "tab {tab:?}");
        }
        let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
        assert!(app.settings_open, "a window, not a modal: Esc leaves it open");
        assert_eq!(app.nav.selected, NavItem::Workspace);

        app.settings_open = false;
        let again = frame(&mut app, &ctx);
        assert_eq!(text_count(&again, title), text_count(&closed, title));
        assert_eq!(text_count(&again, icon), text_count(&closed, icon));
    }

    #[test]
    fn project_hub_paints_its_footer_and_escape_cancels_it() {
        // «Проект» — `egui_modal::Modal`: заголовок `Key::ProjectTitle`, в
        // футере Отмена / Принять, панели «Проекты» и «Свободные семплы»;
        // Esc — это Отмена. Отложенные правки Esc без вопроса не бросает.
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.project_open = true;
        let ctx = shell_ctx();
        let _ = frame(&mut app, &ctx);
        let open = painted_texts(&frame(&mut app, &ctx));
        let loc = app.locale();
        for key in [Key::ProjectTitle, Key::HubAccept, Key::HubCancel] {
            let t = loc.t(key);
            assert!(open.iter().any(|p| p == t), "{t:?} painted: {open:?}");
        }
        for key in [Key::HubProjects, Key::HubFreeSamples] {
            let t = loc.t(key);
            assert!(open.iter().any(|p| p.starts_with(t)), "{t:?} pane painted: {open:?}");
        }
        assert!(app.project_open);
        assert_eq!(app.nav.selected, NavItem::Workspace);

        let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
        assert!(!app.project_open, "Esc closes the hub");

        app.project_open = true;
        app.project_modal.stage_free_for_test(PathBuf::from("C:/samples/a.exe"));
        assert_eq!(app.project_modal.pending(), 1);
        let _ = frame(&mut app, &ctx);
        let _ = frame(&mut app, &ctx);
        let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
        assert!(app.project_open, "pending edits: Esc asks before discarding them");
        assert_eq!(app.project_modal.pending(), 1, "…and keeps them meanwhile");
    }

    #[test]
    fn enter_accepts_the_project_hub_unless_a_field_is_being_edited() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.project_open = true;
        let ctx = shell_ctx();
        // Первый кадр — sizing pass, якорь по центру ставит карточку по
        // размеру прошлого кадра — с третьего она стоит на месте (списки
        // панелей — ровно `LIST_H`, см. `project_hub::list_frame`), и
        // позиции фигур годятся для клика.
        let _ = frame(&mut app, &ctx);
        let _ = frame(&mut app, &ctx);
        let settled = frame(&mut app, &ctx);
        let hint = app.locale().t(Key::HubFilterHint);
        let field_of = |shapes: &[egui::epaint::ClippedShape]| {
            shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == hint => {
                        Some(t.pos + t.galley.size() / 2.0)
                    }
                    _ => None,
                })
                .expect("the filter field is painted")
        };
        let field = field_of(&settled);
        assert_eq!(field_of(&frame(&mut app, &ctx)), field, "the card does not drift");

        // Клик в поле фильтра даёт ему фокус; Enter теперь принадлежит
        // полю, а не «Принять».
        let modifiers = egui::Modifiers::default();
        let button = egui::PointerButton::Primary;
        let pointer = |events: Vec<egui::Event>, t: f64| egui::RawInput {
            screen_rect: Some(SCREEN),
            events,
            time: Some(t),
            ..Default::default()
        };
        run_ui(&ctx, pointer(vec![egui::Event::PointerMoved(field)], 2.0), |ui| {
            let _ = app.ui(ui);
        });
        let press = egui::Event::PointerButton { pos: field, button, pressed: true, modifiers };
        run_ui(&ctx, pointer(vec![press], 2.1), |ui| {
            let _ = app.ui(ui);
        });
        let release = egui::Event::PointerButton { pos: field, button, pressed: false, modifiers };
        run_ui(&ctx, pointer(vec![release], 2.2), |ui| {
            let _ = app.ui(ui);
        });
        assert!(ctx.text_edit_focused(), "the click focused the filter field");
        let _ = key_frame(&mut app, &ctx, egui::Key::Enter);
        assert!(app.project_open, "Enter while editing does not accept the hub");

        // Без фокуса в поле Enter — «Принять».
        ctx.memory_mut(|m| m.stop_text_input());
        let _ = frame(&mut app, &ctx);
        assert!(!ctx.egui_wants_keyboard_input());
        let _ = key_frame(&mut app, &ctx, egui::Key::Enter);
        assert!(!app.project_open, "Enter accepts the hub");
    }

    fn offer_for_test() -> SampleOffer {
        SampleOffer {
            image_id: crate::SCRATCH_IMAGE_ID,
            probe: SampleProbe {
                path: PathBuf::from("foo.exe"),
                name: "foo.exe".into(),
                kind: ImageKind::Pe,
                bits: 64,
                base: 0x1_4000_0000,
                entry: Some(0x1_4000_1000),
                entry_rva: Some(0x1000),
                size_of_image: 0x5000,
                file_size: 4096,
                timestamp: None,
                subsystem: None,
                sections: vec![],
                pdb: None,
                version: Default::default(),
                module_count: None,
                captured_bytes: None,
            },
            function_count: None,
        }
    }

    #[test]
    fn sample_offer_paints_the_facts_and_enter_starts_autoanalyze() {
        // «Образ открыт» — `egui_modal::Modal` с иконкой Info: имя образа и
        // факты в теле, в футере «Не сейчас» / «Анализировать»; Enter —
        // «Анализировать».
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.view.add_scratch(scratch_tab("foo.exe"));
        app.sample_offer = Some(offer_for_test());
        let ctx = shell_ctx();
        let _ = frame(&mut app, &ctx);
        let open = painted_texts(&frame(&mut app, &ctx));
        let loc = app.locale();
        for t in [
            loc.t(Key::SampleOfferTitle),
            loc.t(Key::SampleOfferAuto),
            loc.t(Key::SampleOfferLater),
            loc.t(Key::SampleOfferLabelEntry),
            "0x140001000",
        ] {
            assert!(open.iter().any(|p| p == t), "{t:?} painted: {open:?}");
        }
        assert!(app.sample_offer.is_some());

        let id = crate::SCRATCH_IMAGE_ID;
        let _ = key_frame(&mut app, &ctx, egui::Key::Enter);
        assert!(app.sample_offer.is_none(), "Enter dismisses the offer");
        assert!(app.analysis_unlocked.contains(&id));
        assert!(app.pending_autoanalyze.contains(&id), "…with autoanalyze queued");
    }

    #[test]
    fn escape_defers_the_sample_offer_without_autoanalyze() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.view.add_scratch(scratch_tab("foo.exe"));
        app.sample_offer = Some(offer_for_test());
        let ctx = shell_ctx();
        let _ = frame(&mut app, &ctx);
        let _ = frame(&mut app, &ctx);
        let id = crate::SCRATCH_IMAGE_ID;
        let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
        assert!(app.sample_offer.is_none(), "Esc is «Не сейчас»");
        assert!(app.analysis_unlocked.contains(&id), "the sample is unlocked either way");
        assert!(!app.pending_autoanalyze.contains(&id), "…but nothing is queued");
    }

    #[test]
    fn catalog_tool_windows_paint_without_a_window() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.imports_open = true;
        app.exports_open = true;
        app.types_open = true;
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![main_row()], None);
        app.view.set_catalog(
            crate::SCRATCH_IMAGE_ID,
            vec![crate::view::ImportRow {
                iat_addr: 0x1400_3000,
                ordinal: None,
                name: "GetProcAddress".into(),
                library: "KERNEL32.dll".into(),
                delay: false,
                importer: None,
            }],
            vec![crate::view::ExportRow {
                name: "DriverEntry".into(),
                aliases: Vec::new(),
                addr: 0x1400_1000,
                ordinal: 1,
                is_entry: true,
            }],
            Ok(vec![crate::view::TypeRow {
                id: 1,
                name: "point".into(),
                size: 8,
                kind: crate::view::LocalTypeKind::Struct,
                definition: "00000000 struct point  // sizeof=0x8\n{\n00000000   int32_t x;\n};\n"
                    .into(),
            }]),
        );
        let ctx = shell_ctx();
        // Первый кадр новой `Area` — sizing pass с невидимым painter'ом.
        let _ = frame(&mut app, &ctx);
        let texts = painted_texts(&frame(&mut app, &ctx));
        assert!(app.imports_open && app.exports_open && app.types_open);
        // Три каталога: Импорты (дерево DLL→импорт на `virtual_tree`;
        // индент рисует сам виджет, cell возвращает чистое имя),
        // Экспорты и Типы — таблицы на `virtual_table`.
        for t in [
            "KERNEL32.dll  (1)",
            "GetProcAddress",
            "DriverEntry",
            "[main entry]",
            "point",
            "00000008",
            "00000000 struct point  // sizeof=0x8",
        ] {
            assert!(texts.iter().any(|s| s == t), "{t:?} painted: {texts:?}");
        }
        let tables = &app.tables[&crate::SCRATCH_IMAGE_ID];
        assert_eq!(tables.imports.sort(), Some((crate::catalog_rows::IMP_COL_IAT, true)));
        assert_eq!(tables.imports.filter(), "", "the Imports widget never filters");
        assert_eq!(tables.selected_type, Some(1), "the first type is selected, per image");
        assert_eq!(tables.types.selected().collect::<Vec<_>>(), vec![0]);
    }

    /// Глиф заголовка окна C в кадре — окно нарисовано.
    fn c_window_painted(app: &mut App, ctx: &egui::Context) -> bool {
        // Второй кадр: первый у новой `Area` — невидимый sizing pass.
        let _ = frame(app, ctx);
        text_count(&frame(app, ctx), ICON_CODE.codepoint) > 0
    }

    #[test]
    fn default_app_does_not_paint_c_without_a_tab() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        assert!(!app.c_open);
        assert!(app.view.current_tab().is_none());
        let ctx = shell_ctx();
        assert!(!c_window_painted(&mut app, &ctx), "C must not paint on an empty workspace");
        assert!(!app.c_open);
        assert!(app.view.current_tab().is_none());
    }

    #[test]
    fn c_open_does_not_paint_c_without_a_tab() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.c_open = true;
        assert!(app.view.current_tab().is_none());
        let ctx = shell_ctx();
        assert!(
            !c_window_painted(&mut app, &ctx),
            "C stays hidden while only the project hub is visible"
        );
        // …и рисуется, как только появляется вкладка.
        app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
        app.view.add_scratch(scratch_tab("foo.exe"));
        assert!(c_window_painted(&mut app, &ctx), "C paints once a tab is current");
    }

    #[test]
    fn workspace_paints_on_nxt_dark_without_a_window() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let _ = app.ui(ui);
        })
        .drop_without_applying_deltas();
        assert_eq!(app.nav.selected, NavItem::Workspace);
        assert_eq!(ctx.global_style().visuals.panel_fill, vect_theme::NXT_DARK.ground.to_color32());
    }

    #[test]
    fn request_exit_on_splash_is_immediate() {
        let mut app = App::new(|| {});
        assert_eq!(app.request_exit(), ExitDecision::Immediate);
        assert!(!app.confirm.open);
    }

    #[test]
    fn request_exit_on_main_opens_confirm() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        assert_eq!(app.request_exit(), ExitDecision::PendingConfirmation);
        assert!(app.confirm.open);
        assert_eq!(app.confirm.kind, Some(ConfirmKind::ExitApp));
        assert!(!app.take_confirmed_exit());
    }

    #[test]
    fn backtick_toggles_console_without_a_window() {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        let input = egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::Backtick,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::default(),
            }],
            ..Default::default()
        };
        ctx.run_ui(input, |ui| {
            let _ = app.ui(ui);
        })
        .drop_without_applying_deltas();
        assert!(app.console_open);
    }

    /// MG-6 (спек §9): вызов агента будит кадр, только пока канал «MCP»
    /// консоли на экране. Закрытая консоль и канал «Журнал» — ни одного
    /// пробуждения на запись (стоимость журнала при закрытой консоли — запись
    /// в кольцо под замком, без кадра).
    #[test]
    fn mcp_records_wake_the_frame_only_while_the_channel_is_shown() {
        use vect_mcp::journal::{CallSink, Outcome};

        use crate::mcp_host::journal::{JournalSink, tests::record};

        let wakes = Arc::new(AtomicUsize::new(0));
        let count = wakes.clone();
        let mut app = App::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
        });
        app.phase = Phase::Main;
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        let sink = JournalSink(Arc::clone(&app.agent.journal));
        let frame = |app: &mut App| {
            ctx.run_ui(egui::RawInput::default(), |ui| {
                let _ = app.ui(ui);
            })
            .drop_without_applying_deltas();
        };
        // Пробуждения от одной записи (не от кадра: кадр сам может звать wake).
        let wakes_of_a_record = |name: &str| {
            let before = wakes.load(Ordering::Relaxed);
            sink.record(record(name, Outcome::Ok, 1));
            wakes.load(Ordering::Relaxed) - before
        };

        assert!(!app.console_open);
        frame(&mut app);
        assert_eq!(wakes_of_a_record("images"), 0, "the console is closed");

        // Журнал не пуст — канал виден и без хоста.
        app.console_open = true;
        app.console_state.mcp_channel = true;
        frame(&mut app);
        assert!(app.console_state.mcp_channel, "the MCP channel is shown");
        assert_eq!(wakes_of_a_record("functions"), 1, "the shown channel wakes per record");

        app.console_state.mcp_channel = false;
        frame(&mut app);
        assert_eq!(wakes_of_a_record("entry"), 0, "the Log channel is shown, not MCP");

        app.console_state.mcp_channel = true;
        frame(&mut app);
        app.console_open = false;
        frame(&mut app);
        assert_eq!(wakes_of_a_record("cfg"), 0, "closed again");
        assert_eq!(app.agent.journal.snapshot().1.len(), 4, "every record is kept");
    }

    #[test]
    fn queue_open_error_arrives_via_worker() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let count = wakes.clone();
        let mut app = App::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
        });
        app.queue_open(PathBuf::from("no-such-vect-ui-app-open.exe"));
        // Предел — страховка от зависания, не мера скорости (под нагрузкой
        // 2 с не хватало). `wake` пул зовёт *после* отправки ответа, так что
        // ждём и его, а не проверяем счётчик сразу после тоста.
        let deadline = Instant::now() + Duration::from_secs(120);
        while app.toasts.is_empty() || wakes.load(Ordering::Relaxed) == 0 {
            assert!(Instant::now() < deadline, "no OpenFailed toast / wake from the worker");
            app.poll_worker();
            thread::sleep(Duration::from_millis(5));
        }
        assert!(app.error.is_none(), "no sticky error banner");
    }

    /// F12/F14: образ, чей `ImageBase + SizeOfImage` уходит за потолок адресного
    /// пространства (rdex 12 отказывает, `PeLoadError::HeaderGeometry`), —
    /// тост с текстом загрузчика, не паника воркера и не пустое «не открылся».
    #[test]
    fn an_image_ending_past_the_address_space_is_an_error_toast_naming_it() {
        let Ok(mut pe) = std::fs::read(r"C:\Windows\System32\notepad.exe") else { return };
        let e_lfanew = u32::from_le_bytes(pe[0x3C..0x40].try_into().unwrap()) as usize;
        let oh = e_lfanew + 24;
        pe[oh + 0x18..oh + 0x20].copy_from_slice(&0xFFFF_FFFF_FFFF_0000u64.to_le_bytes());
        // Свой файл процесса: параллельный прогон тех же тестов не пишет и
        // не удаляет его посреди чтения (F27).
        let path =
            std::env::temp_dir().join(format!("vect-ui-geometry-{}.exe", std::process::id()));
        std::fs::write(&path, &pe).unwrap();
        // Открытие файла — проба образца (`Job::Open` → `OpenedScratch` →
        // `ProbeSample`): её отказ и есть тост при открытии.
        let probe = crate::sample_probe::SampleProbe::probe(&path);
        // Тот же файл через загрузчик rdex (путь «Анализировать») — тот же
        // отказ, тем же текстом.
        let db = vect_db::open_path_with(&path, None, &vect_db::job_cancel()).err();
        let _ = std::fs::remove_file(&path);
        let err = probe.expect_err("the probe refuses the geometry");
        let loader = db.expect("the loader refuses it too").to_string();
        // F14: одно правило (`load_refusal`) — одно предложение, целиком.
        assert_eq!(err, loader);
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.view.add_scratch(scratch_tab("vect-ui-geometry.exe"));
        app.handle_msg(Msg::SampleProbed { image_id: crate::SCRATCH_IMAGE_ID, probe: Err(err) });
        let texts = app.toasts.texts().join("\n");
        assert!(texts.contains("not a usable PE image"), "{texts}");
        assert!(texts.contains("runs past the end of the address space"), "{texts}");
        assert!(app.error.is_none(), "no sticky error banner");
    }

    fn scratch_tab(name: &str) -> crate::view::ImageTab {
        scratch_tab_id(name, crate::SCRATCH_IMAGE_ID)
    }

    fn scratch_tab_id(name: &str, image_id: u64) -> crate::view::ImageTab {
        crate::view::ImageTab {
            image_id,
            name: name.into(),
            path: PathBuf::from(name),
            kind: ImageKind::Pe,
            bits: 64,
            base: 0x1400_0000,
            entry: None,
            sha256: [0u8; 32],
        }
    }

    fn main_row() -> crate::view::FunctionRow {
        crate::view::FunctionRow::folded(0x1400_1000, 0x1400_0000, Some("main"), None)
    }

    fn light_snapshot() -> crate::view::FunctionSnapshot {
        crate::view::FunctionSnapshot {
            light: true,
            listing: "light list".into(),
            ..Default::default()
        }
    }

    fn hit(text: &str) -> crate::view::SearchHit {
        crate::view::SearchHit {
            addr: 0x1400_1000,
            rva: 0x1000,
            kind: vect_db::HitKind::Ascii,
            section: ".rdata".into(),
            text: text.into(),
            func_rva: Some(0x1000),
        }
    }

    fn search_seq_of(app: &App, image_id: u64) -> u64 {
        app.search_state.images.get(&image_id).map_or(0, |e| e.seq)
    }

    #[test]
    fn search_results_are_kept_per_image_and_stale_answers_are_dropped() {
        use vect_db::SearchMode;
        let id = crate::SCRATCH_IMAGE_ID;
        let mut app = App::new(|| {});
        app.search_state.query = "hello".into();
        app.search_state.mode = SearchMode::String;

        app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
        app.view.set_functions(id, vec![main_row()], None);
        app.request_search();
        let seq_first = search_seq_of(&app, id);
        assert!(seq_first > 0);
        app.handle_msg(Msg::Search { image_id: id, seq: seq_first, hits: vec![hit("from a.exe")] });
        match app.search_state.state_of(id) {
            Some(LoadState::Ready(hits)) => assert_eq!(hits[0].text, "from a.exe"),
            other => panic!("{other:?}"),
        }
        // Тот же запрос — без нового задания.
        app.request_search();
        assert_eq!(search_seq_of(&app, id), seq_first);

        // A second sample opens as its own tab; the search box now targets it.
        let b = crate::SCRATCH_ID_BASE | 2;
        app.handle_msg(Msg::OpenedScratch { image: scratch_tab_id("b.exe", b) });
        assert_eq!(app.view.current_tab(), Some(b));
        assert!(app.search_state.state_of(b).is_none(), "b has no hits of its own yet");
        app.view.set_functions(b, vec![main_row()], None);
        app.request_search();
        let seq_b = search_seq_of(&app, b);
        assert!(seq_b > seq_first);
        assert!(matches!(app.search_state.state_of(b), Some(LoadState::Loading)));
        // Ответ для b со старым `seq` не принимается.
        app.handle_msg(Msg::Search { image_id: b, seq: seq_first, hits: vec![hit("stale")] });
        assert!(matches!(app.search_state.state_of(b), Some(LoadState::Loading)));
        app.handle_msg(Msg::Search { image_id: b, seq: seq_b, hits: vec![hit("from b.exe")] });

        // Back on a.exe: its hits are still there (kept per image); the open
        // of b invalidated keys, so the same query is asked again.
        assert!(app.view.select_tab(id));
        match app.search_state.state_of(id) {
            Some(LoadState::Ready(hits)) => assert_eq!(hits[0].text, "from a.exe"),
            other => panic!("{other:?}"),
        }
        app.request_search();
        assert!(search_seq_of(&app, id) > seq_b, "re-sent after invalidation");
    }

    #[test]
    fn open_failed_and_opened_project_invalidate_the_search_and_cancel_it() {
        use vect_db::SearchMode;
        let id = crate::SCRATCH_IMAGE_ID;
        let mut app = App::new(|| {});
        app.search_state.query = "x".into();
        app.search_state.mode = SearchMode::Name;
        app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
        app.view.set_functions(id, vec![main_row()], None);
        app.request_search();
        let seq = search_seq_of(&app, id);
        app.handle_msg(Msg::OpenFailed { err: "nope".into() });
        assert!(app.search_state.key_of(id).is_none());
        app.handle_msg(Msg::Search { image_id: id, seq, hits: vec![hit("late")] });
        assert!(
            !matches!(app.search_state.state_of(id), Some(LoadState::Ready(_))),
            "an answer of a cancelled search is dropped"
        );

        app.handle_msg(Msg::OpenedProject {
            path: PathBuf::from("foo.vectre"),
            images: vec![scratch_tab("foo.exe")],
            overlay: BTreeMap::new(),
            comments: BTreeMap::new(),
            user_functions: BTreeMap::new(),
        });
        assert!(app.search_state.key_of(id).is_none());
    }

    #[test]
    fn insn_search_follows_the_selected_function_and_needs_one() {
        use vect_db::SearchMode;
        let id = crate::SCRATCH_IMAGE_ID;
        let mut app = App::new(|| {});
        app.search_state.query = "mov".into();
        app.search_state.mode = SearchMode::Insn;
        app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
        app.view.set_functions(id, vec![main_row()], None);
        app.run_search(true);
        match app.search_state.state_of(id) {
            Some(LoadState::Failed(msg)) if msg == app.locale().t(Key::SearchNoFunction) => {}
            Some(LoadState::Loading) => {
                let key = app.search_state.key_of(id).expect("key");
                assert_eq!(key.addr, app.view.current_row().map(|r| r.addr));
            }
            other => panic!("{other:?}"),
        }
    }

    fn run_ui(ctx: &egui::Context, input: egui::RawInput, add: impl FnMut(&mut Ui)) {
        ctx.run_ui(input, add).drop_without_applying_deltas();
    }

    // --- B9b «Make function here» ------------------------------------------

    /// Собрать App с одной scratch-вкладкой, известной base и одной
    /// исполняемой секцией `.text` в `[0x1400_1000, 0x1400_5000)`.
    /// Функций в таблице ещё нет — `add_user_function_row` в
    /// `make_function_here` должен создать первый Ready-slot.
    fn app_with_exec_section() -> App {
        let id = crate::SCRATCH_IMAGE_ID;
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.view.add_scratch(scratch_tab_id("foo.exe", id));
        app.view.set_image_meta(id, 64, 0x1400_0000);
        app.sample_sections.insert(id, vec![section(".text", 0x1400_1000, 0x1400_5000)]);
        app
    }

    /// Проект с образом 1 (вкладка открыта, база и `.text` те же, что у
    /// [`app_with_exec_section`]) — «Make function» пишется только образу
    /// проекта (RV-H H3).
    fn project_app_with_exec_section() -> App {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        app.view.set_project(PathBuf::from("t.vectre"), vec![project_tab(1, "a.exe")]);
        app.view.set_image_meta(1, 64, 0x1400_0000);
        app.sample_sections.insert(1, vec![section(".text", 0x1400_1000, 0x1400_5000)]);
        app
    }

    #[test]
    fn make_function_here_without_project_shows_a_toast_and_does_not_send_a_job() {
        let mut app = app_with_exec_section();
        assert!(app.view.project_path().is_none());
        app.make_function_here(crate::SCRATCH_IMAGE_ID, 0x1400_2000);
        assert!(!app.toasts.is_empty(), "MakeFunctionNoProject toast");
        assert!(
            app.view.functions_of(crate::SCRATCH_IMAGE_ID).is_none(),
            "no optimistic row without a project"
        );
    }

    /// RV-H H3 (8): a scratch tab next to an open project is not in it —
    /// its seed would land in the `.vectre` under a made-up id.
    #[test]
    fn make_function_here_on_a_scratch_tab_next_to_a_project_is_refused() {
        let mut app = app_with_exec_section();
        app.view.set_project(PathBuf::from("t.vectre"), Vec::new());
        app.make_function_here(crate::SCRATCH_IMAGE_ID, 0x1400_2000);
        let no_project = app.locale().t(Key::MakeFunctionNoProject);
        assert!(app.toasts.texts().contains(&no_project));
        assert!(app.view.functions_of(crate::SCRATCH_IMAGE_ID).is_none(), "no optimistic row");
    }

    #[test]
    fn make_function_here_on_data_address_shows_a_toast_and_no_row() {
        let mut app = project_app_with_exec_section();
        // 0x1400_9000 — вне единственной executable-секции.
        app.make_function_here(1, 0x1400_9000);
        assert!(!app.toasts.is_empty(), "MakeFunctionNotCode toast");
        assert!(app.view.functions_of(1).is_none(), "no row created for a non-code address");
    }

    #[test]
    fn make_function_here_adds_an_optimistic_row_in_a_project() {
        let id = 1;
        let mut app = project_app_with_exec_section();
        app.make_function_here(id, 0x1400_2000);
        // Строка появилась немедленно, без ожидания worker'а.
        let LoadState::Ready(rows) = app.view.functions_of(id).expect("rows") else {
            panic!("expected Ready");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].addr, 0x1400_2000);
        assert_eq!(rows[0].rva, 0x2000);
    }

    /// UI-V-10: «Make function» и её откат пересобирают чанк листинга.
    #[test]
    fn make_function_here_and_its_rollback_refresh_the_listing_chunk() {
        let id = 1;
        let mut app = project_app_with_exec_section();
        app.analysis_unlocked.insert(id);
        app.view.mark_slot_open(id);
        app.ensure_doc(id);
        let key = ListingDoc::chunk_key(0x1400_2000);
        app.make_function_here(id, 0x1400_2000);
        assert!(app.doc_requested.contains(&(id, key)), "the chunk is asked again");
        app.doc_requested.clear();
        let ticket = app.unacked_seeds[0].ticket;
        app.handle_msg(Msg::UserFunctionAdded {
            image_id: id,
            rva: 0x2000,
            result: Err("x".into()),
            ticket,
        });
        assert!(app.doc_requested.contains(&(id, key)), "the rollback refreshes it too");
    }

    #[test]
    fn make_function_here_twice_on_same_address_is_no_op() {
        let id = 1;
        let mut app = project_app_with_exec_section();
        app.make_function_here(id, 0x1400_2000);
        app.make_function_here(id, 0x1400_2000);
        let LoadState::Ready(rows) = app.view.functions_of(id).expect("rows") else {
            panic!("expected Ready");
        };
        assert_eq!(rows.len(), 1, "duplicate P at the same addr does not double the row");
    }

    #[test]
    fn user_function_added_err_rolls_the_optimistic_row_back_and_toasts() {
        let id = 1;
        let mut app = project_app_with_exec_section();
        app.make_function_here(id, 0x1400_2000);
        assert_eq!(
            match app.view.functions_of(id).expect("rows") {
                LoadState::Ready(rows) => rows.len(),
                _ => 0,
            },
            1
        );
        let toast_count_before = app.toasts.len();
        let ticket = app.unacked_seeds[0].ticket;
        app.handle_msg(Msg::UserFunctionAdded {
            image_id: id,
            rva: 0x2000,
            result: Err("disk write failed".into()),
            ticket,
        });
        // Строка снята обратно.
        let n_after = match app.view.functions_of(id).expect("rows") {
            LoadState::Ready(rows) => rows.len(),
            _ => 0,
        };
        assert_eq!(n_after, 0, "optimistic row rolled back on Err");
        assert!(app.toasts.len() > toast_count_before, "toast surfaced");
    }
}
