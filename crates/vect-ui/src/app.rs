//! Оболочка: сплэш → колонки (библиотека | Секции+Символы | вкладки образов).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::analysis::AnalysisState;
use crate::confirm::{ConfirmKind, ConfirmState};
use crate::console::ConsoleState;
use crate::i18n::Locale;
use crate::listing_doc::ListingDoc;
use crate::listing_source::XrefCache;
use crate::nav::NavState;
use crate::navmap::NavCache;
use crate::project_hub::ProjectModalState;
use crate::sample_probe::SampleProbe;
use crate::settings::{self, Settings};
use crate::sound::Sound;
use crate::toast::ToastState;
use crate::view::ViewState;
use crate::vtable::ImageTables;
use crate::worker::{Job, Worker};
use drop::DLG_OPEN;

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
#[cfg(doc)]
use crate::sound::Cue;

const SPLASH_HOLD: Duration = Duration::from_millis(400);
/// UI-C-17: запись `VectRE.app` — не чаще, чем раз в эту паузу правок.
const SETTINGS_SAVE_DEBOUNCE: Duration = Duration::from_millis(400);
/// Сколько выход ждёт писателя проекта и пул (UI-C-11).
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);
/// Отступ блоков левой колонки и блока контента от рейла, ряда чипов,
/// статус-бара и правого края окна.
const LEFT_PAD: i8 = 6;
/// Зазор между блоками Сегменты и Функции и между колонкой и контентом — от
/// рамки до рамки; в нём — линия сплиттера с грипом «• • •» / «⋮»
/// (`crate::splitter`).
const LEFT_GAP: i8 = 10;
/// Карточка «Образ открыт» (`egui-modal`); высота — по фактам образа.
const SAMPLE_OFFER_WIDTH: f32 = 500.0;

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
    nav: NavState,
    settings: Settings,
    settings_open: bool,
    /// UI-M1: профайлер переключён из меню / F11 / заголовка в этом кадре;
    /// забирает хост (`take_profiler_toggle`).
    profiler_toggle: bool,
    /// Ctrl+K — палитра команд (`app/palette.rs`).
    palette: palette::Palette,
    settings_tab: settings::SettingsTab,
    /// Лента вкладок Настроек (`egui-tabs`, сегменты).
    settings_tabs: settings::view::SettingsTabs,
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
    /// Окно «Vftable» (таблицы модуля текущей вкладки).
    vftables_open: bool,
    /// Окно «Классы» (классы модуля текущей вкладки).
    classes_open: bool,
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
    /// UI-6: экспорт таблицы в файл — открытый диалог и идущая задача.
    export: export::ExportState,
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
    /// Открытый диалог комментария инструкции (`;` в панели C).
    comment: Option<CommentState>,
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
    emulation: emulate::Emulation,
    pub(crate) xrefs_requested: HashMap<(u64, u64), u64>,
    /// Уникальные ID запросов, не сбрасываются при инвалидации кэша.
    pub(crate) next_xrefs_request: u64,
    /// Открытая панель перекрёстков ждала конца discovery в прошлый вызов
    /// `request_open_xrefs`: статус ставится только при переходе.
    open_xrefs_waiting: bool,
    /// Tabs with unsaved function-index / edits.
    dirty_tabs: HashSet<u64>,
    /// Образы закрытых вкладок, чьи окна «Строки», «Диагностики» и «Кучи» кадр
    /// забудет (`WindowPanel::forget`): у `forget_image` нет `Context`.
    forgotten_windows: Vec<u64>,
    /// UI-7: геометрия окон из `[windows]` уже отдана окнам (первый кадр).
    windows_restored: bool,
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
    /// Live-watcher `.vectre` на каждый открытый проект (MP-1; ключ —
    /// путь проекта): другой процесс (MCP-tool) переписал файл —
    /// debounced-callback шлёт `Job::ReloadProjectOverlay` без ожидания
    /// `Ctrl+R`. Закрытие проекта убирает его запись — dropping разрывает
    /// notify-подписку, и debounce-поток завершается через
    /// `raw_rx.recv() == Disconnected`. Отказ `notify::start` (WSL без
    /// inotify, права fs) — записи нет, ручной Ctrl+R остаётся.
    project_watchers: HashMap<PathBuf, crate::watcher::ProjectWatcher>,
    /// After Accept opens another project, activate this sample (project,
    /// record number) once it is open.
    pending_hub_sample: Option<(PathBuf, u64)>,
    /// MP-2: брошенные файлы ждут ответа «в какой проект» (несколько
    /// проектов, текущая вкладка без проекта).
    drop_choice: Option<drop_target::DropChoice>,
    /// RGN-3: вопросы «база и разрядность» сырых регионов, по очереди.
    region_asks: Vec<region_ask::RegionAsk>,
    sample_offer: Option<SampleOffer>,
    /// Автоанализ на образ: несколько образцов анализируются одновременно,
    /// каждый со своей очередью, счётчиком и паузой.
    autoanalyze: HashMap<u64, AutoanalyzeState>,
    /// Задания автоанализа, отправленные воркеру и ещё не вернувшиеся
    /// (Snapshot / Failed / Superseded), по всем образам. Полоса образа
    /// гаснет, когда пусты и его очередь, и его часть этого множества — не
    /// на первом же ответе после последней отправки.
    autoanalyze_inflight: HashSet<(u64, u64)>,
    /// MEM-1a: прогрев сигнатур образа после автоанализа (`app::warm`).
    warm: HashMap<u64, warm::WarmState>,
    /// MEM-2: прогрев, остановленный давлением памяти (`Shrink`), — с какой
    /// порции продолжить (`app::memory`).
    warm_held: HashMap<u64, u32>,
    /// MEM-2: ступень сторожа памяти, на которую App уже ответил.
    memory_level: vect_perf::governor::Pressure,
    /// Тесты и харнесс: давление вместо сторожа процесса.
    #[cfg(any(test, feature = "test-harness"))]
    pressure_override: Option<vect_perf::governor::Pressure>,
    /// MEM-1b: области кода образа и решения о них (`app::regions`).
    regions: HashMap<u64, regions::Regions>,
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
    /// читается писателем, — открыть, когда он придёт; и файл, который для
    /// него назвал человек.
    pending_open_sample: Option<(u64, Option<recorded::NamedFile>)>,
    /// Чей файл ищет диалог «указать файл» (`app/recorded.rs`): образец
    /// проекта или, `None` внутри, свободный.
    locating: Option<Option<crate::confirm::AskedSample>>,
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
    /// SCR-1: хранилища образцов, чьё создание уже ушло писателю в этой
    /// сессии (`app/sample_store.rs`): создание — один раз на файл.
    /// Значение — файла не было до этой правки (APPDIR: ответ писателя
    /// говорит тостом, где он создан).
    pub(crate) sample_stores: HashMap<PathBuf, bool>,
    /// SCR-2: вкладки без проекта, чьё хранилище перечитывается с заменой
    /// знаний в виде (после отмены по происхождению).
    pub(crate) store_reloads: HashSet<u64>,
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
    /// Ctrl+R / кнопка: тост «перечитано» и без изменений — проекту, который
    /// просили перечитать (MP-1).
    manual_reload: Option<PathBuf>,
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
    /// turns it into `Frame::exit`.
    exit_confirmed: bool,
    pub(crate) view: ViewState,
    pub(crate) worker: Worker,
    /// Bumped on each interactive Snapshot request; stale Msg dropped.
    snapshot_gen: u64,
    error: Option<String>,
    toasts: ToastState,
    listing_recovery: listing_recovery::ListingRecovery,
    /// Звуковые сигналы; устройство открывается при первом из них.
    sound: Sound,
    /// Фон-канвас пака Night Rider (тайлинговый hex `#3A4E68`): загружается
    /// один раз в первом кадре из `egui_theme_night_rider::PACK` и рисуется
    /// в фоне окна каждый кадр. `None` — ещё не пробовали загрузить (первый
    /// кадр ещё не пришёл), `Some(Err)` — ошибка декодирования (в бинарнике
    /// он всегда валиден, поэтому реально попадает только `Some(Ok)`).
    canvas: Option<Result<egui_theme_kit::Canvas, String>>,
    /// Полоса вкладок образцов на `egui_tabs::TabControl` (A13). Sync с
    /// `view.images` — каждый кадр (`image_tabs`); события (`Activate`,
    /// `CloseRequested`, `Reordered`) — обратно в App.
    sample_tabs: crate::sample_tabs::SampleTabs,
    /// MG-3: GUI-хост MCP — жизненный цикл, вкладки агента, контекст,
    /// команды (`app/agent.rs`).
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

impl App {
    pub fn new(wake: impl Fn() + Send + 'static) -> Self {
        let mut settings = settings::store::load_or_init();
        // SCR-1: каталог артефактов — общий для всех хостов (`locations.txt`
        // в каталоге приложения). Модульные тесты зовут `App::new` тоже —
        // настоящий каталог приложения владельца им не трогать.
        if !cfg!(test) {
            settings.adopt_shared_locations();
        }
        let app = Self::with_settings(settings, true, wake);
        app.sync_cache_config();
        app.sync_module_files();
        app
    }

    /// App без окна (тесты, фича `test-harness`): настройки — данные, не
    /// `VectRE.app` рядом с exe, и на диск не пишутся.
    #[cfg(any(test, feature = "test-harness"))]
    pub(crate) fn headless(settings: Settings, wake: impl Fn() + Send + 'static) -> Self {
        let app = Self::with_settings(settings, false, wake);
        app.sync_cache_config();
        app.sync_module_files();
        app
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
        let names = settings.application.name_display;
        Self {
            phase: Phase::Splash,
            splash_at: Instant::now(),
            entered_main: false,
            nav: NavState::default(),
            settings,
            settings_open: false,
            profiler_toggle: false,
            palette: palette::Palette::default(),
            settings_tab: settings::SettingsTab::Program,
            settings_tabs: settings::view::SettingsTabs::default(),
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
            vftables_open: false,
            classes_open: false,
            types_open: false,
            search_open: false,
            hold_functions_load: false,
            pending_autoanalyze: HashSet::new(),
            analysis_unlocked: HashSet::new(),
            sample_sections: HashMap::new(),
            dump_meta: HashMap::new(),
            export: export::ExportState::default(),
            index_facts: HashMap::new(),
            index_sources: HashMap::new(),
            verified_files: HashMap::new(),
            nav_cache: NavCache::default(),
            rename: None,
            comment: None,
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
            emulation: emulate::Emulation::default(),
            xrefs_requested: HashMap::new(),
            next_xrefs_request: 0,
            open_xrefs_waiting: false,
            dirty_tabs: HashSet::new(),
            forgotten_windows: Vec::new(),
            windows_restored: false,
            function_filter: String::new(),
            tables: HashMap::new(),
            import_filter: String::new(),
            export_filter: String::new(),
            type_filter: String::new(),
            string_xrefs_requested: HashSet::new(),
            checksum_warning: None,
            project_watchers: HashMap::new(),
            pending_hub_sample: None,
            drop_choice: None,
            region_asks: Vec::new(),
            sample_offer: None,
            autoanalyze: HashMap::new(),
            autoanalyze_inflight: HashSet::new(),
            warm: HashMap::new(),
            warm_held: HashMap::new(),
            memory_level: vect_perf::governor::Pressure::Normal,
            #[cfg(any(test, feature = "test-harness"))]
            pressure_override: None,
            regions: HashMap::new(),
            perf_sessions: HashMap::new(),
            image_open_gen: HashMap::new(),
            image_epoch: HashMap::new(),
            next_epoch: 0,
            index_incomplete: HashSet::new(),
            save_now_pending: HashSet::new(),
            pending_open_sample: None,
            locating: None,
            unacked_renames: Vec::new(),
            unacked_comments: Vec::new(),
            sample_stores: HashMap::new(),
            store_reloads: HashSet::new(),
            project_seeds: BTreeMap::new(),
            unacked_seeds: Vec::new(),
            seed_rev: 0,
            next_ticket: 0,
            manual_reload: None,
            settings_dirty_at: None,
            names_arc_cache: HashMap::new(),
            search_state: crate::search_window::SearchState::default(),
            analysis: AnalysisState::default(),
            image_analysis: HashMap::new(),
            confirm: ConfirmState::default(),
            exit_confirmed: false,
            view: {
                let mut view = ViewState::new();
                view.set_name_display(names);
                view
            },
            worker: Worker::spawn({
                let wake = Arc::clone(&wake);
                move || wake()
            }),
            snapshot_gen: 0,
            error: None,
            toasts: ToastState::default(),
            listing_recovery: listing_recovery::ListingRecovery::default(),
            sound: Sound::new(),
            // Загрузим в первом же кадре — здесь нет `Context`.
            canvas: None,
            sample_tabs: {
                let mut tabs = crate::sample_tabs::SampleTabs::default();
                tabs.set_theme(crate::theme::tab_theme().clone());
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

    /// CloseRequested (taskbar, Alt+F4, titlebar ✕ via `WM_CLOSE`). Splash
    /// exits immediately; main opens the confirm dialog.
    pub(crate) fn request_exit(&mut self) -> ExitDecision {
        match self.phase {
            Phase::Splash => ExitDecision::Immediate,
            Phase::Main => {
                let images: Vec<_> = self.tables.keys().copied().collect();
                for image_id in images {
                    self.preserve_listing_editors(image_id);
                }
                self.confirm.open(ConfirmKind::ExitApp);
                self.confirm.drafts_pending = self.listing_recovery.len();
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
        self.poll_located_sample();
        if let Some(Some(path)) = crate::dialogs::take_one(DLG_OPEN) {
            self.queue_open(path);
        }
    }

    /// UI-C-6: логика кадра без отрисовки — окно свёрнуто или закрыто
    /// другими: ответы воркера разбираются, автоанализ подаёт задания.
    pub(crate) fn tick_background(&mut self) {
        self.poll_worker();
        self.poll_emulation();
        self.agent_tick();
        self.memory_tick();
        self.request_missing();
        self.request_open_xrefs();
        self.console_state
            .autosave_tick(self.settings.application.autosave_logs, Some(&self.agent.journal));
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
        memory::exit_clean();
        if !stopped {
            tracing::warn!("worker did not stop in {SHUTDOWN_WAIT:?}; exiting anyway");
        }
        stopped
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

/// Диалог комментария инструкции: адрес и что набрано.
struct CommentState {
    image_id: u64,
    addr: u64,
    text: String,
}

#[cfg(test)]
mod autoanalyze_memory;

#[cfg(test)]
mod live_seeds_test;

#[cfg(test)]
mod mp_live_test;

#[cfg(test)]
mod mp2_live_test;
#[cfg(test)]
mod hub_cost_test;

#[cfg(test)]
mod frame_cost;

#[cfg(test)]
mod panes_test;

mod aa_start;
mod agent;
pub(crate) use agent::color_of;
pub(crate) use recorded::refusal_key;
mod annotations;
mod autoanalyze;
mod classes;
mod context_menus;
mod diagnostics;
mod drop;
mod drop_target;
mod emulate;
mod export;
mod file_triage;
mod heaps;
mod hub;
mod jobs;
mod knowledge_moves;
mod listing;
mod listing_marks;
pub(crate) mod listing_recovery;
mod listing_xrefs;
pub(crate) mod main_menu;
mod memory;
mod messages;
mod notices;
mod one_tab;
mod palette;
mod panes;
mod places;
mod project_io;
mod projects;
mod recorded;
mod region_ask;
mod regions;
mod sample;
mod sample_store;
mod save;
mod shell;
#[cfg(feature = "test-harness")]
mod shots_api;
#[cfg(feature = "test-harness")]
mod shots_ui4;
#[cfg(feature = "test-harness")]
mod shots_ui5;
#[cfg(feature = "test-harness")]
mod shots_ui6;
mod strings;
mod tool_windows;
mod toolbar;
mod vftables;
mod warm;
pub(crate) mod window_layout;
pub(crate) mod windows_menu;
mod xrefs_window;

#[cfg(all(test, windows))]
mod cpu_cost;

#[cfg(test)]
mod tests;
