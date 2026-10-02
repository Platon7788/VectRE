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
mod autoanalyze_memory;

#[cfg(test)]
mod live_seeds_test;

#[cfg(test)]
mod frame_cost;

#[cfg(test)]
mod panes_test;

mod agent;

mod aa_start;

#[cfg(all(test, windows))]
mod cpu_cost;

#[cfg(test)]
mod tests;
