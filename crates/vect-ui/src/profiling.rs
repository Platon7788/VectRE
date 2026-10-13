//! Профайлер VectRE (замена puffin): ядро `prof-core` из `../useful-lib`,
//! панель `egui-prof` из `../egui-custom-mods`, учёт памяти `prof-alloc`,
//! внешний `prof-viewer` через `prof-shm`. Как профилировать —
//! `docs/profiling.md`.
//!
//! **Организация — как в демо egui-prof (PROF-1).** Окно F11 рисует
//! исследование C (`ProfPanel::show_guided`): источник записи и её полнота,
//! вопрос (время / память / ожидания / сравнение) → область → факты →
//! объект → проверка, а все экспертные виды (таймлайн, статистика, дерево,
//! флейм, память, блокировки, сообщения, стек / исходник) — в одном
//! переключателе. Показатели программы приходят в данные записи, а не в
//! свой HUD: кадры — `profile_frame!` (полоса кадров с бюджетом 60 fps),
//! фазы кадра — зоны `ui` / `tessellate` / `gpu`, память и CPU процесса —
//! графики потока сторожа памяти (`vect_perf::governor`), очередь пула —
//! график `worker.queue`, вызовы MCP — сообщения и график `mcp.wall`,
//! события журнала — сообщения таймлайна ([`Profiling::tracing_layer`]).
//! Стеки — у сообщений Warn+ и ожиданий блокировок (`CallstackConfig`, как
//! в демо), у выделений — при учёте памяти.
//!
//! **Цена, пока не смотрят.** Профайлер ставится при запуске, выключенным
//! (см. [`Profiling::install`]): его создание — десятки микросекунд (TSC
//! калибруется в фоне, prof-core PR-3), ни колец, ни потоков оно не
//! заводит. При выключенной записи зона (`prof_core::profile_scope!`),
//! график, сообщение журнала и блокировка `prof_core::sync` стоят одной
//! relaxed-загрузки флага, аргументы не вычисляются; потоков профайлера
//! нет — коллектор, поток приёма и поток символов появляются с первым
//! открытием окна (история окна, `LiveCollector`). Обёртка аллокатора
//! ([`ALLOC`]) без учёта — одна загрузка того же слова на выделение. Замер
//! цены в CPU — `cargo xtask measure profiler_cpu_cost` (`app/cpu_cost.rs`).
//!
//! **F11** открывает окно «Профайлер» и включает запись; закрытие окна её
//! выключает и отцепляет историю от профайлера
//! ([`ProfPanel::set_visible`]): история остаётся до следующего открытия, а
//! с `VECTRE_PROF_SHM` скрытое окно не пишет в неё — только во внешний
//! вьюер. Окно перерисовывается только по событиям панели — публикация
//! новой истории, результат анализа; записи самого потока UI кадров не
//! заказывают (`ProfPanel` регистрирует поток UI), поэтому в простое кадров
//! нет, открыто окно или нет.
//!
//! **Переменные окружения** (читаются при запуске):
//! * `VECTRE_PROF=1` — запись с запуска (окно открыто сразу): профиль старта,
//!   открытия образа, первой discovery.
//! * `VECTRE_PROF_ALLOC=1` — учёт памяти включён с запуска, стеки
//!   [`DEFAULT_STACK_DEPTH`] кадров; `nostack` — без стеков; `N` (2…62) —
//!   глубина. `VECTRE_PROF_ALLOC_SAMPLE=<байт>` — семплинг по байтам. В окне
//!   учёт и стеки переключаются флажками без перезапуска.
//! * `VECTRE_PROF_SHM=1` — запись уходит и во внешний `prof-viewer`
//!   (разделяемая память, Windows); пишется, только пока вьюер подключён
//!   или открыто окно.

mod window;

#[cfg(test)]
mod tests;

#[cfg(not(feature = "mimalloc-trial"))]
use std::alloc::System;
use std::sync::Arc;

use egui_prof::{ProfPanel, ProfSymbols};
use prof_core::{CallstackConfig, Level, LiveCollector, Profiler, Retention};
use tracing_subscriber::registry::LookupSpan;

use crate::i18n::Locale;

pub(crate) use window::pointer_over_window;

/// Глобальный аллокатор процесса: `System` под обёрткой учёта памяти. Здесь,
/// а не в `main.rs`, чтобы окно переключало глубину стеков
/// ([`prof_alloc::ProfAlloc::set_callstack_depth`]) и чтобы тесты крейта
/// шли с тем же аллокатором, что программа. Учёт выключен
/// ([`Profiling::install`]), пока его не включат переменной или флажком.
#[cfg(not(feature = "mimalloc-trial"))]
#[global_allocator]
static ALLOC: prof_alloc::ProfAlloc<System> =
    prof_alloc::ProfAlloc::new(System, prof_alloc::Config::DEFAULT);

/// MCP-1 (остаток 7e): пробный `mimalloc` под той же обёрткой учёта —
/// только для замера `agent_load` (фича `mimalloc-trial`).
#[cfg(feature = "mimalloc-trial")]
#[global_allocator]
static ALLOC: prof_alloc::ProfAlloc<vect_perf::trial_alloc::TrialAlloc> =
    prof_alloc::ProfAlloc::new(vect_perf::trial_alloc::TRIAL_ALLOC, prof_alloc::Config::DEFAULT);

/// Глубина стека выделения по умолчанию, кадров: хватает, чтобы из
/// аллокатора, коллекций и salsa дойти до запроса и задания, которое его
/// спросило; ≈ 140 нс на записанное выделение (README prof-alloc).
pub(crate) const DEFAULT_STACK_DEPTH: u32 = 16;

/// Удержание истории окна: 10 минут (по умолчанию ядра — минута) — охота
/// на утечку кликами идёт минутами; предел зон — умолчание ядра (~720 МБ).
const HISTORY: Retention =
    Retention { max_age_ns: Some(600_000_000_000), max_zones: Some(20_000_000) };

/// Бюджет колец и очередей синков, байт. Кольцо потока — умолчание ядра
/// (256 КиБ, зонам с запасом); поток, пишущий учёт памяти, ядро само
/// переводит на кольцо `mem_ring_bytes` (4 МиБ): 8 потоков пула, UI и
/// служебные с запасом; сверх бюджета новый поток получает кольцо меньше,
/// но не пропадает.
const MEMORY_BUDGET: usize = 128 << 20;

/// Стеки, кроме зон со стеком и выделений: сообщения от Warn (откуда
/// предупреждение журнала) и ожидания блокировок `prof_core::sync` (кто
/// ждал слота пула) — настройка демо egui-prof. Пишутся только при записи.
const CALLSTACKS: CallstackConfig =
    CallstackConfig { messages: Some(Level::Warn), lock_waits: true, ..CallstackConfig::DEFAULT };

/// Id панели: одна на процесс; сессию живого источника (одна до конца
/// процесса) задаёт `ProfPanel::with_live`.
const PANEL_ID: &str = "vect_profiler_panel";

const ENV_PROF: &str = "VECTRE_PROF";
const ENV_ALLOC: &str = "VECTRE_PROF_ALLOC";
const ENV_ALLOC_SAMPLE: &str = "VECTRE_PROF_ALLOC_SAMPLE";
const ENV_SHM: &str = "VECTRE_PROF_SHM";

/// Настройки запуска профайлера (переменные окружения, см. модуль).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Options {
    /// Писать с запуска, окно открыто сразу.
    pub record_at_start: bool,
    /// Учёт памяти с запуска.
    pub alloc: Option<AllocOptions>,
    /// Внешний `prof-viewer`.
    pub shm: bool,
}

/// Учёт памяти с запуска.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AllocOptions {
    /// Глубина стека (0 — без стеков).
    pub depth: u32,
    /// Шаг семплинга по байтам (0 — каждое выделение).
    pub sample_bytes: u64,
}

impl Options {
    /// Из переменных окружения процесса.
    pub(crate) fn from_env() -> Self {
        Self::parse(|k| std::env::var(k).ok())
    }

    fn parse(var: impl Fn(&str) -> Option<String>) -> Self {
        let alloc = var(ENV_ALLOC).and_then(|v| alloc_depth(&v)).map(|depth| AllocOptions {
            depth,
            sample_bytes: var(ENV_ALLOC_SAMPLE).and_then(|v| v.trim().parse().ok()).unwrap_or(0),
        });
        Self {
            record_at_start: var(ENV_PROF).is_some_and(|v| is_on(&v)),
            alloc,
            shm: var(ENV_SHM).is_some_and(|v| is_on(&v)),
        }
    }
}

fn is_on(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "on" | "true" | "yes")
}

/// `VECTRE_PROF_ALLOC`: `1/on` — стеки по умолчанию, `nostack` — без
/// стеков, `N` ≥ 2 — глубина (предел ядра 62); иное — учёт выключен.
fn alloc_depth(v: &str) -> Option<u32> {
    let v = v.trim().to_ascii_lowercase();
    if is_on(&v) {
        return Some(DEFAULT_STACK_DEPTH);
    }
    if v == "nostack" || v == "nostacks" {
        return Some(0);
    }
    match v.parse::<u32>() {
        Ok(n) if n >= 2 => Some(n.min(62)),
        _ => None,
    }
}

/// Профайлер процесса и его окно (F11).
pub(crate) struct Profiling {
    opts: Options,
    /// Установленный профайлер — с запуска ([`Profiling::install`]); `None`
    /// только у тестов без профайлера.
    profiler: Option<Profiler>,
    /// Панель с живой историей — с первого открытия окна.
    panel: Option<ProfPanel>,
    open: bool,
    /// Подпись источника записи (исследование C): версия, процесс, GPU.
    host: String,
    /// Транспорт во внешний `prof-viewer` (`VECTRE_PROF_SHM`).
    #[cfg(windows)]
    shm: Option<prof_shm::ShmProducer>,
    /// Язык строк панели (меняется в настройках без перезапуска).
    strings: Option<Locale>,
}

impl Profiling {
    /// Профайлер процесса по `opts`, установленный **при запуске** и
    /// выключенный, пока окно закрыто (`VECTRE_PROF` — пишет сразу). Прежде он
    /// ставился на первом F11 из-за 200 мс калибровки TSC на потоке
    /// создателя; с PR-3 prof-core создание — десятки микросекунд, колец и
    /// потоков оно не заводит (замер EXT-1 — `docs/profiling.md`), так что
    /// первый F11 больше не платит за установку, а окно, отчёты замеров и
    /// `prof_core::installed()` видят один профайлер с запуска. История окна
    /// (`LiveCollector`, её потоки) по-прежнему — с первого открытия.
    /// Транспорт во внешний вьюер — [`Profiling::start_transport`], после
    /// журнала.
    pub(crate) fn install(opts: Options) -> Self {
        // Учёт памяти ядро по умолчанию разрешает, а программе он нужен
        // только по просьбе; флаг — до любой записи.
        prof_alloc::set_enabled(opts.alloc.is_some());
        if let Some(a) = opts.alloc {
            ALLOC.set_callstack_depth(a.depth);
            if a.sample_bytes > 0 {
                ALLOC.set_sample_bytes(a.sample_bytes);
            }
        }
        let mut me = Self::empty(opts, None);
        me.ensure_profiler();
        me.set_open(opts.record_at_start);
        me
    }

    /// Над данным профайлером (тесты — не установленный: макросы в него не
    /// пишут, и тесты не делят глобальное состояние).
    #[cfg(test)]
    pub(crate) fn with_profiler(profiler: Profiler, opts: Options) -> Self {
        let mut me = Self::empty(opts, Some(profiler));
        me.set_open(opts.record_at_start);
        me
    }

    fn empty(opts: Options, profiler: Option<Profiler>) -> Self {
        Self {
            opts,
            profiler,
            panel: None,
            open: false,
            host: format!("VectRE {} · pid {}", env!("CARGO_PKG_VERSION"), std::process::id()),
            #[cfg(windows)]
            shm: None,
            strings: None,
        }
    }

    /// Установить профайлер процесса, если его ещё нет (второй в процессе —
    /// тесты — берёт уже установленный).
    fn ensure_profiler(&mut self) -> &Profiler {
        let opts = self.opts;
        self.profiler.get_or_insert_with(|| {
            let built = Profiler::builder()
                .app_name("VectRE")
                .app_version(env!("CARGO_PKG_VERSION"))
                .memory_budget(MEMORY_BUDGET)
                .callstacks(CALLSTACKS)
                .on_demand(opts.shm)
                .build();
            match prof_core::install(built) {
                Ok(p) => p,
                Err(rejected) => prof_core::installed().cloned().unwrap_or(rejected),
            }
        })
    }

    /// Слой журнала: события целей программы (как у консоли,
    /// [`crate::logs::RING_ENV_FILTER`]) — сообщения таймлайна; спаны не
    /// берутся (зоны пишут `profile_scope!`, а слой на спанах выделял бы на
    /// каждый). Без профайлера — `None`.
    pub(crate) fn tracing_layer<S>(&self) -> Option<impl tracing_subscriber::Layer<S> + use<S>>
    where
        S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    {
        use tracing_subscriber::Layer as _;
        use tracing_subscriber::filter::{EnvFilter, FilterExt as _, filter_fn};
        let profiler = self.profiler.clone()?;
        let filter =
            EnvFilter::new(crate::logs::RING_ENV_FILTER).and(filter_fn(|meta| meta.is_event()));
        Some(prof_core::tracing::ProfLayer::new(profiler).with_filter(filter))
    }

    /// Транспорт во внешний `prof-viewer` (`VECTRE_PROF_SHM`): с ним запись
    /// запрошена всегда — режим «по требованию» пишет, только пока есть
    /// синк (вьюер или история окна).
    pub(crate) fn start_transport(&mut self) {
        if !self.opts.shm {
            return;
        }
        #[cfg(windows)]
        if self.shm.is_none()
            && let Some(profiler) = self.profiler.clone()
        {
            self.shm = start_shm(&profiler);
            if self.shm.is_some() {
                profiler.set_enabled(true);
            }
        }
        #[cfg(not(windows))]
        tracing::warn!("{ENV_SHM}: prof-viewer transport is Windows-only");
    }

    #[cfg(windows)]
    fn shm_active(&self) -> bool {
        self.shm.is_some()
    }

    #[cfg(not(windows))]
    fn shm_active(&self) -> bool {
        false
    }

    /// Хост окна: бэкенд и GPU — в подпись источника записи (та же
    /// сессия: выбор и результаты исследования живут).
    pub(crate) fn set_host(&mut self, backend: &str, gpu: &str) {
        self.host = host_label(backend, gpu);
        if let Some(panel) = self.panel.take() {
            self.panel = Some(panel.with_source_label(self.host.clone()));
        }
    }

    /// F11.
    pub(crate) fn toggle(&mut self) {
        self.set_open(!self.open);
    }

    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.open
    }

    #[cfg(test)]
    pub(crate) fn is_recording(&self) -> bool {
        self.profiler.as_ref().is_some_and(Profiler::is_enabled_requested)
    }

    /// Крупнейшие группы живых выделений записи (по стеку, со символами) —
    /// для отчётов замеров: что держит процесс.
    #[cfg(test)]
    pub(crate) fn top_live(&self, n: usize, frames: usize) -> Vec<String> {
        use prof_core::analysis::{MemoryQuery, callstack_text_with, fmt_bytes, memory_report};
        let Some(live) = self.panel.as_ref().and_then(ProfPanel::live) else {
            return Vec::new();
        };
        live.flush();
        let capture = live.read();
        let mut q = MemoryQuery::new(prof_core::TimeRange::all());
        q.leak_frames = 0;
        let r = memory_report(&capture, &q);
        let sym = egui_prof::prof_symbols::Symbolizer::new(
            egui_prof::prof_symbols::SymbolConfig::default(),
        );
        let names = egui_prof::prof_symbols::CaptureSymbols::new(&capture, &sym);
        let mut groups = r.leaks;
        groups.sort_by_key(|g| std::cmp::Reverse(g.bytes));
        groups
            .iter()
            .take(n)
            .map(|g| {
                format!(
                    "{} in {} blocks: {}",
                    fmt_bytes(g.bytes as f64),
                    g.count,
                    callstack_text_with(&capture, g.stack, frames, &names)
                )
            })
            .collect()
    }

    /// Итог записи для отчётов замеров (`app::autoanalyze_memory`,
    /// `app::cpu_cost`): зоны, выделения учёта памяти, потери.
    #[cfg(test)]
    pub(crate) fn record_counts(&self) -> String {
        let (Some(live), Some(profiler)) =
            (self.panel.as_ref().and_then(ProfPanel::live), self.profiler.as_ref())
        else {
            return "nothing recorded".into();
        };
        live.flush();
        let capture = live.read();
        let mem = capture.mem();
        let totals = mem.totals();
        let s = live.stats();
        // ADOPT-1: предел истории памяти (`Capture::mem_max_events`, 6 млн
        // по умолчанию) — сколько событий держит история, срезала ли она
        // начало и сколько записей памяти проредил бэклог.
        format!(
            "{} zones, {} allocations / {} frees recorded, {} live blocks / {} bytes in the \
             memory record, {} memory events held (history cut: {}), dropped events {} \
             (producer) / {} backlog blocks / {} memory events thinned; ingest {} MB in \
             {:.0} ms, {} publishes (last {:.1} ms)",
            capture.zone_count(),
            totals.allocs,
            totals.frees,
            mem.live_count(),
            mem.live_bytes(),
            mem.events().len(),
            capture.mem_retention_cut().is_some(),
            profiler.recorder_stats().dropped_events,
            s.backlog_dropped_blocks,
            s.backlog_thinned_events,
            s.bytes >> 20,
            s.ingest_ns as f64 / 1e6,
            s.publishes,
            s.last_publish_ns as f64 / 1e6,
        )
    }

    /// Открыть (и начать запись) или закрыть (и остановить). С транспортом
    /// во внешний вьюер запись запрошена всегда: режим «по требованию»
    /// пишет, только пока есть синк (вьюер или история окна).
    fn set_open(&mut self, open: bool) {
        if open && self.panel.is_none() {
            let profiler = self.ensure_profiler().clone();
            match LiveCollector::new(profiler) {
                Ok(live) => {
                    live.set_retention(HISTORY);
                    // Подпись — после `with_live` (он ставит безымянный живой
                    // источник этого процесса): `with_source_label` меняет
                    // только её, сессия и возможности источника — его.
                    let mut panel = ProfPanel::new(egui::Id::new(PANEL_ID))
                        .with_live(live)
                        .with_source_label(self.host.clone())
                        .with_theme(crate::theme::prof_theme().clone());
                    // Учёт памяти включает программа (`prof-alloc` — её
                    // `#[global_allocator]`): в «Фактах» вопроса «Память»
                    // без событий памяти — кнопка панели «Включить учёт
                    // памяти» (`ProfEvents::memory_accounting_requested`).
                    let mut source = panel.workspace.source().clone();
                    source.capabilities.memory_accounting = true;
                    panel.workspace.set_source(source);
                    // Стеки — `функция (файл:строка)` по PDB, а не
                    // `модуль+смещение`; символы — в своём потоке.
                    match ProfSymbols::local() {
                        Ok(symbols) => panel = panel.with_symbols(Arc::new(symbols)),
                        Err(e) => tracing::warn!("profiler: symbol thread not started: {e}"),
                    }
                    self.panel = Some(panel);
                }
                Err(e) => {
                    tracing::warn!("profiler: ingest thread not started: {e}");
                    return;
                }
            }
        }
        self.open = open;
        if let Some(panel) = &mut self.panel {
            // Скрытая история не пишется (с `VECTRE_PROF_SHM` запись идёт
            // только во внешний вьюер), но остаётся до следующего открытия.
            panel.set_visible(open);
        }
        let record = open || self.shm_active();
        if let Some(profiler) = &self.profiler {
            profiler.set_enabled(record);
        }
    }

    /// Кадр UI для полосы кадров и анализа хитчей. Выключенная запись —
    /// одна загрузка флага.
    pub(crate) fn frame_mark() {
        prof_core::profile_frame!();
    }
}

/// `VectRE <версия> · pid N · dx12 · <GPU>`.
fn host_label(backend: &str, gpu: &str) -> String {
    format!(
        "VectRE {} · pid {} · {backend} · {}",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        gpu.trim()
    )
}

#[cfg(windows)]
fn start_shm(profiler: &Profiler) -> Option<prof_shm::ShmProducer> {
    let config =
        prof_shm::ShmConfig { name: Some("VectRE".into()), on_demand: true, ..Default::default() };
    match prof_shm::ShmProducer::start(profiler, config) {
        Ok(shm) => {
            tracing::info!(
                "profiler: streaming to prof-viewer (lobby of PROF_SHM_LOBBY / prof.lobby)"
            );
            Some(shm)
        }
        Err(e) => {
            tracing::warn!("profiler: prof-viewer transport not started: {e}");
            None
        }
    }
}
