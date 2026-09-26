//! Профайлер VectRE (замена puffin): ядро `prof-core` из `../useful-lib`,
//! панель `egui-prof` из `../egui-custom-mods`, учёт памяти `prof-alloc`,
//! внешний `prof-viewer` через `prof-shm`. Как профилировать —
//! `docs/profiling.md`.
//!
//! **Цена, пока не смотрят.** Профайлер ставится при первом открытии окна
//! (см. [`Profiling::install`]); до того и при выключенной записи зона
//! (`prof_core::profile_scope!`) и блокировка `prof_core::sync` стоят
//! одной relaxed-загрузки флага, аргументы зон не вычисляются; потоков
//! профайлера нет — коллектор и поток приёма появляются с первым открытием
//! окна. Обёртка аллокатора ([`ALLOC`]) без
//! учёта — одна загрузка того же слова на выделение.
//!
//! **F11** открывает окно «Профайлер» и включает запись; закрытие окна её
//! выключает (история остаётся до следующего открытия). Окно перерисовывается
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

use std::alloc::System;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;

use egui::{Color32, RichText};
use egui_material_icons::icons::ICON_MONITORING;
use egui_prof::{ProfEvents, ProfPanel};
use prof_core::{Capture, LiveCollector, Profiler, Retention};

use crate::dialogs;
use crate::i18n::{Key, Locale};
use crate::windows::{WindowSpec, tool_window};

/// Глобальный аллокатор процесса: `System` под обёрткой учёта памяти. Здесь,
/// а не в `main.rs`, чтобы окно переключало глубину стеков
/// ([`prof_alloc::ProfAlloc::set_callstack_depth`]) и чтобы тесты крейта
/// шли с тем же аллокатором, что программа. Учёт выключен
/// ([`Profiling::install`]), пока его не включат переменной или флажком.
#[global_allocator]
static ALLOC: prof_alloc::ProfAlloc<System> =
    prof_alloc::ProfAlloc::new(System, prof_alloc::Config::DEFAULT);

/// Глубина стека выделения по умолчанию, кадров: хватает, чтобы из
/// аллокатора, коллекций и salsa дойти до запроса и задания, которое его
/// спросило; ≈ 140 нс на записанное выделение (README prof-alloc).
pub(crate) const DEFAULT_STACK_DEPTH: u32 = 16;

/// Удержание истории окна: 10 минут (по умолчанию ядра — минута) — охота
/// на утечку кликами идёт минутами; предел зон — умолчание ядра (~720 МБ).
const HISTORY: Retention =
    Retention { max_age_ns: Some(600_000_000_000), max_zones: Some(20_000_000) };

/// Кольцо записи потока, байт (см. [`Profiling::install`]).
const RING_BYTES: usize = 4 << 20;
/// Бюджет колец и очередей синков, байт: 8 потоков пула, UI и служебные
/// с запасом; сверх него новый поток получает кольцо меньше, но не пропадает.
const MEMORY_BUDGET: usize = 128 << 20;

const ENV_PROF: &str = "VECTRE_PROF";
const ENV_ALLOC: &str = "VECTRE_PROF_ALLOC";
const ENV_ALLOC_SAMPLE: &str = "VECTRE_PROF_ALLOC_SAMPLE";
const ENV_SHM: &str = "VECTRE_PROF_SHM";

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

/// Итог фоновой операции окна (сохранение, экспорт, загрузка базы).
enum Outcome {
    Written(PathBuf),
    Baseline(Arc<Capture>, String),
    Failed(String),
}

/// Профайлер процесса и его окно (F11).
pub(crate) struct Profiling {
    opts: Options,
    /// Установленный профайлер — с первого открытия окна (или с запуска по
    /// переменным, см. [`Profiling::install`]).
    profiler: Option<Profiler>,
    /// Панель с живой историей — с первого открытия окна.
    panel: Option<ProfPanel>,
    open: bool,
    /// Транспорт во внешний `prof-viewer` (`VECTRE_PROF_SHM`).
    #[cfg(windows)]
    shm: Option<prof_shm::ShmProducer>,
    /// Сохранение / экспорт / загрузка базы — вне потока UI.
    jobs: Vec<JoinHandle<Outcome>>,
    /// Последний итог для строки над панелью.
    status: Option<(String, bool)>,
}

impl Profiling {
    /// Профайлер процесса по `opts`. Устанавливается **лениво** — при первом
    /// открытии окна: часы TSC ядра (`quanta`) калибруются при создании до
    /// 200 мс на потоке-создателе, и на этой машине упираются в предел —
    /// ровно столько прибавлял запуск до первого кадра. С `VECTRE_PROF` или
    /// `VECTRE_PROF_SHM` — сразу (запись нужна с запуска). До установки
    /// зоны и блокировки — та же одна загрузка флага.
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
        if opts.record_at_start || opts.shm {
            me.ensure_profiler();
        }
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
            jobs: Vec::new(),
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
                // Кольцо потока берётся с его первой записью, то есть только
                // пока пишем. 256 КиБ ядра хватает зонам, но не учёту памяти:
                // автоанализ kernel32 терял ~400 тыс. событий выделений за
                // прогон (кольца пула полны между сливами); 4 МиБ — без потерь.
                .ring_bytes(RING_BYTES)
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

    /// Итог записи для отчётов замеров (`app_autoanalyze_memory`).
    #[cfg(test)]
    pub(crate) fn summary(&self) -> String {
        let (Some(live), Some(profiler)) =
            (self.panel.as_ref().and_then(ProfPanel::live), self.profiler.as_ref())
        else {
            return "no history".into();
        };
        live.flush();
        let capture = live.read();
        let mem = capture.mem();
        format!(
            "{} zones, {} live blocks / {} bytes in the memory record, dropped events {}",
            capture.zone_count(),
            mem.live_count(),
            mem.live_bytes(),
            profiler.recorder_stats().dropped_events,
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
                    let panel = ProfPanel::new(egui::Id::new("vect_profiler_panel"))
                        .with_live(live)
                        .with_theme(crate::theme::prof_theme());
                    self.panel = Some(panel);
                }
                Err(e) => {
                    tracing::warn!("profiler: ingest thread not started: {e}");
                    return;
                }
            }
        }
        self.open = open;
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

    /// Окно профайлера (если открыто) и итоги фоновых операций.
    pub(crate) fn show(&mut self, ctx: &egui::Context, locale: Locale) {
        self.poll_jobs(locale);
        self.poll_dialogs(ctx);
        if !self.open {
            return;
        }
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
    }

    /// Закрытые диалоги окна → фоновая запись или загрузка.
    fn poll_dialogs(&mut self, ctx: &egui::Context) {
        let capture =
            |me: &Self| me.panel.as_ref().and_then(ProfPanel::live).map(LiveCollector::read);
        if let Some(Some(path)) = dialogs::take_one(DLG_SAVE)
            && let Some(capture) = capture(self)
        {
            self.spawn_job(ctx, move || {
                write_file(&path, |w| prof_core::export::save_capture(&capture, w))
            });
        }
        if let Some(Some(path)) = dialogs::take_one(DLG_EXPORT)
            && let Some(capture) = capture(self)
        {
            self.spawn_job(ctx, move || {
                write_file(&path, |w| prof_core::export::write_chrome_trace(&capture, w))
            });
        }
        if let Some(Some(path)) = dialogs::take_one(DLG_BASELINE) {
            self.spawn_job(ctx, move || load_baseline(&path));
        }
    }

    fn spawn_job(&mut self, ctx: &egui::Context, job: impl FnOnce() -> Outcome + Send + 'static) {
        let ctx = ctx.clone();
        // Работа профайлера, не программы: в учёт памяти не пишется.
        let spawned = std::thread::Builder::new().name("vect-ui-prof-io".into()).spawn(move || {
            let _quiet = prof_core::mem::quiet();
            let outcome = job();
            ctx.request_repaint();
            outcome
        });
        match spawned {
            Ok(handle) => self.jobs.push(handle),
            Err(e) => self.status = Some((e.to_string(), false)),
        }
    }

    fn poll_jobs(&mut self, locale: Locale) {
        let mut i = 0;
        while i < self.jobs.len() {
            if !self.jobs[i].is_finished() {
                i += 1;
                continue;
            }
            let outcome = self.jobs.swap_remove(i).join().unwrap_or_else(|payload| {
                Outcome::Failed(crate::panic_hook::payload_as_str(&*payload).to_owned())
            });
            self.status = Some(match outcome {
                Outcome::Written(path) => {
                    (format!("{} {}", locale.t(Key::ProfilerSaved), path.display()), true)
                }
                Outcome::Baseline(capture, name) => {
                    if let Some(panel) = &mut self.panel {
                        panel.state.set_baseline(Some((capture, name.clone())));
                    }
                    (name, true)
                }
                Outcome::Failed(err) => {
                    tracing::warn!("profiler: {err}");
                    (err, false)
                }
            });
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

fn write_file(
    path: &Path,
    write: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> std::io::Result<()>,
) -> Outcome {
    let res = std::fs::File::create(path).and_then(|f| {
        let mut w = std::io::BufWriter::new(f);
        write(&mut w)?;
        std::io::Write::flush(&mut w)
    });
    match res {
        Ok(()) => Outcome::Written(path.to_owned()),
        Err(e) => Outcome::Failed(format!("{}: {e}", path.display())),
    }
}

fn load_baseline(path: &Path) -> Outcome {
    let loaded = std::fs::read(path)
        .map_err(|e| e.to_string())
        .and_then(|bytes| prof_core::export::load_capture(&bytes).map_err(|e| e.to_string()));
    match loaded {
        Ok(capture) => Outcome::Baseline(Arc::new(capture), path.display().to_string()),
        Err(e) => Outcome::Failed(format!("{}: {e}", path.display())),
    }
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
    }

    /// Без переменных запуск профайлер не ставит: калибровка часов TSC
    /// (до 200 мс) — только при первом F11.
    #[test]
    fn start_up_without_variables_installs_nothing() {
        let p = Profiling::install(Options::default());
        assert!(p.profiler.is_none() && p.panel.is_none() && !p.is_open());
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
        let deadline = Instant::now() + Duration::from_secs(10);
        while !app.take_entered_main() {
            assert!(Instant::now() < deadline, "the splash never ended");
            let _ = frame(&mut app, &mut p);
            std::thread::sleep(Duration::from_millis(20));
        }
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
        eprintln!("{}", p.summary());
    }
}
