//! Профайлер VectRE (замена puffin): ядро `prof-core` из `../useful-lib`,
//! панель `egui-prof` из `../egui-custom-mods`, учёт памяти `prof-alloc`,
//! внешний `prof-viewer` через `prof-shm`. Как профилировать —
//! `docs/profiling.md`.
//!
//! **Цена, пока не смотрят.** Профайлер ставится при запуске, выключенным
//! (см. [`Profiling::install`]): его создание — десятки микросекунд (TSC
//! калибруется в фоне, prof-core PR-3), ни колец, ни потоков оно не
//! заводит. При выключенной записи зона (`prof_core::profile_scope!`) и
//! блокировка `prof_core::sync` стоят одной relaxed-загрузки флага,
//! аргументы зон не вычисляются; потоков профайлера нет — коллектор, поток
//! приёма и поток символов появляются с первым открытием окна (история
//! окна, `LiveCollector`). Обёртка аллокатора ([`ALLOC`]) без учёта — одна
//! загрузка того же слова на выделение. Замер цены в CPU —
//! `cargo xtask measure profiler_cpu_cost` (`app/cpu_cost.rs`).
//!
//! **F11** открывает окно «Профайлер» и включает запись; закрытие окна её
//! выключает и отцепляет историю от профайлера
//! ([`ProfPanel::set_visible`]): история остаётся до следующего открытия, а
//! с `VECTRE_PROF_SHM` скрытое окно не пишет в неё — только во внешний
//! вьюер. Стеки памяти подписываются по PDB (`ProfSymbols`, фоновый
//! поток), строки панели — на языке программы. Окно перерисовывается
//! только по событиям панели — публикация новой истории, результат анализа;
//! записи самого потока UI кадров не заказывают (`ProfPanel` регистрирует
//! поток UI), поэтому в простое кадров нет, открыто окно или нет.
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

#[cfg(not(feature = "mimalloc-trial"))]
use std::alloc::System;
use std::sync::Arc;

use egui::{Color32, RichText};
use egui_material_icons::icons::ICON_MONITORING;
use egui_prof::{IoOp, ProfEvents, ProfPanel, ProfStrings, ProfSymbols};
use prof_core::{LiveCollector, Profiler, Retention};

use crate::dialogs;
use crate::i18n::{Key, Locale};
use crate::windows::{WindowSpec, tool_window};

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

const ENV_PROF: &str = "VECTRE_PROF";
const ENV_ALLOC: &str = "VECTRE_PROF_ALLOC";
const ENV_ALLOC_SAMPLE: &str = "VECTRE_PROF_ALLOC_SAMPLE";
const ENV_SHM: &str = "VECTRE_PROF_SHM";

/// Ключ временных данных egui: окно профайлера под указателем (и не
/// перекрыто) — на конец прошлого кадра ([`pointer_over_window`]).
const HOVER_ID: &str = "vect_profiler.hovered";

/// Указатель над окном профайлера — в прошлом кадре (окно рисуется после
/// `App::ui`). Горячие клавиши программы, которые панель egui-prof берёт
/// себе под указателем (F3 / Shift+F3 — поиск зоны, этапы 1–4 от
/// 2026-09-27), в этот момент не срабатывают у программы (EXT-1).
pub(crate) fn pointer_over_window(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(egui::Id::new(HOVER_ID))).unwrap_or(false)
}

const DLG_SAVE: &str = "profiling.save";
const DLG_EXPORT: &str = "profiling.export";
const DLG_BASELINE: &str = "profiling.baseline";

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
    /// Транспорт во внешний `prof-viewer` (`VECTRE_PROF_SHM`).
    #[cfg(windows)]
    shm: Option<prof_shm::ShmProducer>,
    /// Язык строк панели (меняется в настройках без перезапуска).
    strings: Option<Locale>,
    /// Последний итог для строки над панелью.
    status: Option<(String, bool)>,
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
            #[cfg(windows)]
            shm: None,
            strings: None,
            status: None,
        }
    }

    /// Установить профайлер процесса, если его ещё нет (второй в процессе —
    /// тесты — берёт уже установленный), и транспорт во внешний вьюер.
    fn ensure_profiler(&mut self) -> &Profiler {
        let opts = self.opts;
        let profiler = self.profiler.get_or_insert_with(|| {
            let built = Profiler::builder()
                .app_name("VectRE")
                .app_version(env!("CARGO_PKG_VERSION"))
                .memory_budget(MEMORY_BUDGET)
                .on_demand(opts.shm)
                .build();
            match prof_core::install(built) {
                Ok(p) => p,
                Err(rejected) => prof_core::installed().cloned().unwrap_or(rejected),
            }
        });
        #[cfg(windows)]
        if opts.shm && self.shm.is_none() {
            self.shm = start_shm(profiler);
        }
        #[cfg(not(windows))]
        if opts.shm {
            tracing::warn!("{ENV_SHM}: prof-viewer transport is Windows-only");
        }
        profiler
    }

    #[cfg(windows)]
    fn shm_active(&self) -> bool {
        self.shm.is_some()
    }

    #[cfg(not(windows))]
    fn shm_active(&self) -> bool {
        false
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
        format!(
            "{} zones, {} allocations / {} frees recorded, {} live blocks / {} bytes in the \
             memory record, dropped events {} (producer) / {} backlog blocks; ingest {} MB in \
             {:.0} ms, {} publishes (last {:.1} ms)",
            capture.zone_count(),
            totals.allocs,
            totals.frees,
            mem.live_count(),
            mem.live_bytes(),
            profiler.recorder_stats().dropped_events,
            s.backlog_dropped_blocks,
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
                    let mut panel = ProfPanel::new(egui::Id::new("vect_profiler_panel"))
                        .with_live(live)
                        .with_theme(crate::theme::prof_theme());
                    // Стеки учёта памяти — `функция (файл:строка)` по PDB, а
                    // не `модуль+смещение`; символы — в своём потоке.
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

    /// Окно профайлера (если открыто); закрытые диалоги сохранения и
    /// загрузки.
    pub(crate) fn show(&mut self, ctx: &egui::Context, locale: Locale) {
        self.poll_dialogs();
        if !self.open {
            ctx.data_mut(|d| d.insert_temp(egui::Id::new(HOVER_ID), false));
            return;
        }
        self.set_strings(locale);
        let default_pos = {
            let r = ctx.content_rect();
            [r.left() + 40.0, (r.bottom() - 660.0).max(60.0)]
        };
        let spec =
            WindowSpec::sized(default_pos, [1120.0, 620.0], [560.0, 320.0], [8000.0, 6000.0])
                .collapsible();
        let mut open = true;
        let title = locale.t(Key::ProfilerTitle);
        let resp =
            tool_window("vect_profiler", title, ICON_MONITORING, &mut open, spec).show(ctx, |ui| {
                self.header(ui, locale);
                self.panel.as_mut().map(|p| p.show(ui))
            });
        ctx.data_mut(|d| d.insert_temp(egui::Id::new(HOVER_ID), resp.hovered));
        if let Some(Some(ev)) = resp.inner {
            self.handle(ctx, ev, locale);
        }
        if !open {
            self.set_open(false);
        }
    }

    /// Строка над панелью: учёт памяти, стеки, внешний вьюер, итог операции.
    fn header(&mut self, ui: &mut egui::Ui, locale: Locale) {
        ui.horizontal(|ui| {
            let mut memory = prof_core::mem::is_enabled();
            let r = ui
                .checkbox(&mut memory, locale.t(Key::ProfilerMemory))
                .on_hover_text(locale.t(Key::ProfilerMemoryHint));
            if r.changed() {
                prof_alloc::set_enabled(memory);
            }
            let mut stacks = ALLOC.callstack_depth() > 0;
            let r = ui.add_enabled(
                memory,
                egui::Checkbox::new(&mut stacks, locale.t(Key::ProfilerStacks)),
            );
            if r.changed() {
                ALLOC.set_callstack_depth(if stacks { DEFAULT_STACK_DEPTH } else { 0 });
            }
            #[cfg(windows)]
            if let Some(shm) = &self.shm {
                ui.separator();
                let connected = shm.stats().connected;
                let text =
                    if connected { locale.t(Key::ProfilerViewer) } else { "prof-viewer …" };
                ui.label(RichText::new(text).small().color(if connected {
                    crate::theme::ink()
                } else {
                    crate::theme::muted()
                }));
            }
            if let Some((text, ok)) = &self.status {
                ui.separator();
                let color =
                    if *ok { crate::theme::ink_dim() } else { Color32::from_rgb(0xE0, 0x6C, 0x6C) };
                ui.label(RichText::new(text).small().color(color));
            }
        });
    }

    /// Запросы панели, которые выполняет приложение.
    fn handle(&mut self, ctx: &egui::Context, ev: ProfEvents, locale: Locale) {
        if ev.save_requested {
            let dialog = rfd::FileDialog::new()
                .add_filter("prof", &["prof"])
                .set_file_name(default_name("prof"));
            dialogs::spawn(ctx, DLG_SAVE, dialogs::Kind::Save, dialog);
        }
        if ev.export_requested {
            let dialog = rfd::FileDialog::new()
                .add_filter("Chrome Trace", &["json"])
                .set_file_name(default_name("json"));
            dialogs::spawn(ctx, DLG_EXPORT, dialogs::Kind::Save, dialog);
        }
        if ev.baseline_requested {
            let dialog = rfd::FileDialog::new().add_filter("prof", &["prof"]);
            dialogs::spawn(ctx, DLG_BASELINE, dialogs::Kind::File, dialog);
        }
        if let Some(src) = ev.go_to_source {
            // Редактора исходников у VectRE нет — место в буфер обмена.
            let place = format!("{}:{}", src.file, src.line);
            ctx.copy_text(place.clone());
            self.status = Some((format!("{} {place}", locale.t(Key::ProfilerSourceCopied)), true));
        }
        // Итоги фоновых операций панели (база сравнения уже применена).
        for done in ev.io {
            let path = done.path.display().to_string();
            self.status = Some(match (&done.result, done.op) {
                (Err(e), _) => {
                    tracing::warn!("profiler: {path}: {e}");
                    (format!("{path}: {e}"), false)
                }
                (Ok(_), IoOp::Load) => (path, true),
                (Ok(_), IoOp::Save | IoOp::ExportChromeTrace) => {
                    (format!("{} {path}", locale.t(Key::ProfilerSaved)), true)
                }
            });
        }
    }

    /// Строки панели на языке программы.
    fn set_strings(&mut self, locale: Locale) {
        let Some(panel) = &mut self.panel else { return };
        if self.strings == Some(locale) {
            return;
        }
        self.strings = Some(locale);
        panel.theme.strings = match locale {
            Locale::Ru => ProfStrings::ru(),
            Locale::En => ProfStrings::en(),
        };
    }

    /// Закрытые диалоги окна → фоновая запись или загрузка панели
    /// (`ProfPanel::save_to` / `export_chrome_trace` / `load_baseline`,
    /// поток ввода-вывода панели; итог — [`ProfEvents::io`]).
    fn poll_dialogs(&mut self) {
        let pending = [
            (DLG_SAVE, IoOp::Save),
            (DLG_EXPORT, IoOp::ExportChromeTrace),
            (DLG_BASELINE, IoOp::Load),
        ];
        for (id, op) in pending {
            let Some(Some(path)) = dialogs::take_one(id) else { continue };
            let Some(panel) = &mut self.panel else { continue };
            let started = match op {
                IoOp::Save => panel.save_to(path.clone()),
                IoOp::ExportChromeTrace => panel.export_chrome_trace(path.clone()),
                IoOp::Load => panel.load_baseline(path.clone()),
            };
            if let Err(e) = started {
                self.status = Some((format!("{}: {e}", path.display()), false));
            }
        }
    }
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

/// `vectre-<время>.<ext>`: имя по умолчанию в диалоге сохранения.
fn default_name(ext: &str) -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!("vectre-{secs}.{ext}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
    }

    #[test]
    fn options_parse_the_environment() {
        assert_eq!(Options::parse(vars(&[])), Options::default());
        let all = Options::parse(vars(&[
            (ENV_PROF, "1"),
            (ENV_ALLOC, "on"),
            (ENV_ALLOC_SAMPLE, "4096"),
            (ENV_SHM, "true"),
        ]));
        assert!(all.record_at_start && all.shm);
        assert_eq!(
            all.alloc,
            Some(AllocOptions { depth: DEFAULT_STACK_DEPTH, sample_bytes: 4096 })
        );
        let depth =
            |v: &'static str| Options::parse(move |k| (k == ENV_ALLOC).then(|| v.to_owned())).alloc;
        assert_eq!(depth("nostack").map(|a| a.depth), Some(0));
        assert_eq!(depth("24").map(|a| a.depth), Some(24));
        assert_eq!(depth("99").map(|a| a.depth), Some(62));
        assert_eq!(depth("0"), None);
        assert_eq!(depth("off"), None);
        assert!(!Options::parse(vars(&[(ENV_PROF, "0")])).record_at_start);
    }

    /// Не установленный профайлер: макросы в него не пишут, тесты не делят
    /// глобальный флаг записи.
    fn local() -> Profiling {
        Profiling::with_profiler(Profiler::new(), Options::default())
    }

    #[test]
    fn f11_opens_and_records_closing_stops_recording_but_keeps_history() {
        let mut p = local();
        assert!(!p.is_open() && !p.is_recording());
        assert!(p.panel.is_none(), "no collector threads until the window is opened");
        p.toggle();
        assert!(p.is_open() && p.is_recording());
        {
            let slot = prof_core::LocationSlot::new();
            let _z = p
                .profiler
                .as_ref()
                .expect("profiler")
                .zone(&slot, prof_core::Location::new("job", file!(), line!(), "t"));
        }
        let live = p.panel.as_ref().and_then(ProfPanel::live).expect("live history");
        live.flush();
        assert_eq!(live.read().zone_count(), 1);
        p.toggle();
        assert!(!p.is_open() && !p.is_recording());
        let live = p.panel.as_ref().and_then(ProfPanel::live).expect("history kept");
        assert_eq!(live.read().zone_count(), 1);
        // PR-4: закрытое окно отцепляет историю от профайлера (с
        // `VECTRE_PROF_SHM` запись шла бы и в скрытую историю).
        assert!(!live.is_attached(), "a hidden history is not a sink");
        p.toggle();
        assert!(p.panel.as_ref().is_some_and(ProfPanel::is_visible), "reopened — attached again");
    }

    /// PR-5: строки панели — на языке программы, смена без перезапуска.
    #[test]
    fn panel_strings_follow_the_locale() {
        let mut p = local();
        p.toggle();
        p.set_strings(Locale::En);
        assert_eq!(p.panel.as_ref().expect("panel").theme.strings, ProfStrings::en());
        p.set_strings(Locale::Ru);
        assert_eq!(p.panel.as_ref().expect("panel").theme.strings, ProfStrings::ru());
    }

    /// EXT-1: без переменных запуск ставит профайлер процесса выключенным —
    /// окно закрыто, запись не идёт, истории (и её потоков) до первого F11
    /// нет; `prof_core::installed()` — он.
    #[test]
    fn start_up_installs_the_profiler_off_and_no_history() {
        let p = Profiling::install(Options::default());
        let profiler = p.profiler.as_ref().expect("installed at start-up");
        assert!(prof_core::installed().is_some_and(|g| g.id() == profiler.id()));
        assert!(p.panel.is_none() && !p.is_open() && !p.is_recording());
        assert!(!prof_core::is_armed(), "zones cost one flag load");
    }

    #[test]
    fn record_at_start_opens_the_window() {
        let p = Profiling::with_profiler(
            Profiler::new(),
            Options { record_at_start: true, ..Options::default() },
        );
        assert!(p.is_open() && p.is_recording());
    }

    fn frame(
        ctx: &egui::Context,
        p: &mut Profiling,
        time: f64,
    ) -> (Vec<String>, std::time::Duration) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_max(
                egui::Pos2::ZERO,
                egui::pos2(1600.0, 1000.0),
            )),
            time: Some(time),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| p.show(ui.ctx(), Locale::En));
        let texts = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        let delay = out
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .map_or(std::time::Duration::MAX, |v| v.repaint_delay);
        std::mem::take(&mut out.shapes);
        out.drop_without_applying_deltas();
        (texts, delay)
    }

    /// Окно рисует заголовок и панель; без новых данных кадров не
    /// заказывает — ни открытое, ни закрытое (событийная перерисовка).
    #[test]
    fn the_window_paints_the_panel_and_idles_without_frames() {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
        let mut p = local();
        // Первые кадры свежего контекста (шрифты, раскладка) egui
        // перерисовывает сам — смотрим установившийся.
        for i in 0..3 {
            let _ = frame(&ctx, &mut p, f64::from(i) * 0.01);
        }
        let (texts, delay) = frame(&ctx, &mut p, 0.05);
        assert!(texts.is_empty(), "closed window paints nothing: {texts:?}");
        assert_eq!(delay, std::time::Duration::MAX);

        p.toggle();
        let mut last = (Vec::new(), std::time::Duration::ZERO);
        for i in 1..=8 {
            last = frame(&ctx, &mut p, f64::from(i));
        }
        let (texts, delay) = last;
        assert!(texts.iter().any(|t| t == "Profiler"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Memory accounting"), "{texts:?}");
        assert_eq!(
            delay,
            std::time::Duration::MAX,
            "an idle profiler window must not keep painting"
        );
    }

    /// Цена кадра UI (CPU, без GPU): пустой главный экран, профайлер
    /// установлен и не пишет — против окна профайлера открытого и пишущего
    /// (зоны кадра `ui` и панель). Ставит глобальный профайлер — только
    /// отдельным прогоном:
    /// `cargo test -p vect-ui --release --lib idle_frame_cost -- --ignored --nocapture`.
    #[test]
    #[ignore = "measurement, installs the process profiler"]
    #[allow(clippy::print_stderr)]
    fn idle_frame_cost_report() {
        use std::time::{Duration, Instant};
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
        let mut app = crate::app::App::new(|| {});
        let mut p = Profiling::install(Options::default());
        let t0 = Instant::now();
        let frame = |app: &mut crate::app::App, p: &mut Profiling| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_max(
                    egui::Pos2::ZERO,
                    egui::pos2(1600.0, 1000.0),
                )),
                time: Some(t0.elapsed().as_secs_f64()),
                ..Default::default()
            };
            let start = Instant::now();
            Profiling::frame_mark();
            let mut out = ctx.run_ui(input, |ui| {
                {
                    let _ui = prof_core::profile_scope!("ui", category = "ui");
                    let _ = app.ui(ui);
                }
                p.show(ui.ctx(), Locale::En);
            });
            let spent = start.elapsed();
            std::mem::take(&mut out.shapes);
            out.drop_without_applying_deltas();
            spent
        };
        app.end_splash_hold();
        let _ = frame(&mut app, &mut p);
        assert!(app.take_entered_main(), "the splash ended after its hold");
        let measure = |label: &str, app: &mut crate::app::App, p: &mut Profiling| {
            for _ in 0..30 {
                let _ = frame(app, p);
            }
            let mut v: Vec<Duration> = (0..300).map(|_| frame(app, p)).collect();
            v.sort();
            let mean = v.iter().sum::<Duration>() / 300;
            eprintln!("{label}: median {:?}, mean {mean:?}, p95 {:?}", v[150], v[285]);
        };
        measure("profiler off, window closed", &mut app, &mut p);
        p.toggle();
        measure("recording, window open     ", &mut app, &mut p);
        p.toggle();
        measure("off again, window closed   ", &mut app, &mut p);
        eprintln!("{}", p.record_counts());
    }
}
