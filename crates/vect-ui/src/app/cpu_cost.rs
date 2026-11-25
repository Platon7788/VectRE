//! Цена профайлера в CPU на пути UI (PR-6), замер, не ворота:
//!
//! ```text
//! cargo xtask measure profiler_cpu_cost
//! # то же руками:
//! cargo test -p vect-ui --release --lib app::cpu_cost -- --ignored --nocapture
//! ```
//!
//! **Нагрузка.** Настоящий `App` без окна: открыть образ
//! (`VECTRE_CPU_SAMPLE`, по умолчанию kernel32.dll) → discovery → автоанализ
//! до конца → `VECTRE_CPU_CLICKS` (100) «кликов» — выбрать функцию и ждать
//! полного снимка (декомпиляция), по первым функциям списка, как
//! `memory_gate::decompile_clicks_*`.
//!
//! **Режимы** — как у программы (`profiling::Profiling::install`):
//! * `off` — без переменных: профайлер не установлен, зона и обёртка
//!   аллокатора — одна загрузка флага;
//! * `zones` — `VECTRE_PROF=1`: запись зон, окно «открыто» (история в потоке
//!   приёма);
//! * `alloc` — плюс `VECTRE_PROF_ALLOC=1`: учёт каждого выделения со стеком
//!   16 кадров;
//! * `sampled` — то же с `VECTRE_PROF_ALLOC_SAMPLE=65536` (семплинг по
//!   байтам, средний шаг 64 КиБ).
//!
//! **Что мерится** — CPU (ядро + пользователь), не стена: сумма времени
//! потоков пула `vect-ui-worker-*` (`GetThreadTimes`; работа, которую
//! профайлер замедляет изнутри) и CPU всего процесса (`GetProcessTimes`;
//! плюс коллектор, поток приёма истории, поток UI-опроса). Опрос `App`
//! (сон 2 мс) в CPU почти не виден — поэтому прежний замер
//! `autoanalyze_memory` (темп опроса 20 мс) цену не показывал.
//!
//! **Разброс.** Профайлер — глобальное состояние процесса (ставится раз),
//! поэтому каждый прогон — отдельный процесс: тест перезапускает свой
//! бинарник с `VECTRE_CPU_MODE=<режим>`. `VECTRE_CPU_RUNS` (5) повторов,
//! режимы чередуются (порядок сдвигается на каждом повторе — дрейф машины
//! делится между режимами), итог — медиана и размах (min–max) по фазам.
//! Один прогон руками — `VECTRE_CPU_MODE=<режим>` на бинарнике теста;
//! `VECTRE_CPU_TOP_LIVE=1` в режиме учёта памяти печатает крупнейшие живые
//! группы выделений со стеками (так нашлись тексты C по 220 МБ, `0d89d21`).
#![allow(clippy::print_stderr, clippy::print_stdout)]

use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use super::{App, Phase};
use crate::profiling::{AllocOptions, DEFAULT_STACK_DEPTH, Options, Profiling};
use crate::view::LoadState;

const ENV_MODE: &str = "VECTRE_CPU_MODE";
const ENV_SAMPLE: &str = "VECTRE_CPU_SAMPLE";
const ENV_RUNS: &str = "VECTRE_CPU_RUNS";
const ENV_CLICKS: &str = "VECTRE_CPU_CLICKS";

/// Шаг семплинга режима `sampled`, байт (`VECTRE_PROF_ALLOC_SAMPLE`).
const SAMPLE_BYTES: u64 = 64 << 10;

/// Строка итога дочернего прогона (разбирает родитель).
const RESULT_TAG: &str = "CPU-RESULT";

const WORKER_PREFIX: &str = "vect-ui-worker-";

/// Опрос `App` между проверками: мал, чтобы темп не прятал работу, и
/// невидим в CPU (сон).
const POLL: Duration = Duration::from_millis(2);

/// Предел одной фазы: зависание — провал замера, а не вечный тест.
const PHASE_LIMIT: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Off,
    Zones,
    Alloc,
    Sampled,
}

const MODES: [Mode; 4] = [Mode::Off, Mode::Zones, Mode::Alloc, Mode::Sampled];

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Zones => "zones",
            Self::Alloc => "alloc",
            Self::Sampled => "sampled",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        MODES.into_iter().find(|m| m.name() == s.trim())
    }

    fn options(self) -> Options {
        match self {
            Self::Off => Options::default(),
            Self::Zones => Options { record_at_start: true, ..Options::default() },
            Self::Alloc => Options {
                record_at_start: true,
                alloc: Some(AllocOptions { depth: DEFAULT_STACK_DEPTH, sample_bytes: 0 }),
                shm: false,
            },
            Self::Sampled => Options {
                record_at_start: true,
                alloc: Some(AllocOptions {
                    depth: DEFAULT_STACK_DEPTH,
                    sample_bytes: SAMPLE_BYTES,
                }),
                shm: false,
            },
        }
    }
}

/// Фазы нагрузки.
const PHASES: [&str; 3] = ["open", "autoanalyze", "clicks"];

/// Цена фазы, мс.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Cost {
    workers_ms: f64,
    process_ms: f64,
    wall_ms: f64,
}

/// Отсчёт CPU: потоки пула (по имени) и процесс, нс.
struct Sample {
    at: Instant,
    workers: Vec<(u32, u64)>,
    process_ns: u64,
}

impl Sample {
    fn now() -> Self {
        let threads = cpu::threads();
        let workers = threads
            .into_iter()
            .filter(|t| t.name.starts_with(WORKER_PREFIX))
            .map(|t| (t.id, t.cpu_ns))
            .collect();
        Self { at: Instant::now(), workers, process_ns: cpu::process_ns() }
    }

    /// Цена от `self` до `later`. Поток, которого не было в `self`, начал с
    /// нуля; поток пула, умерший между отсчётами, пропал бы — пул живёт весь
    /// прогон, а процесс считает всех.
    fn until(&self, later: &Self) -> Cost {
        let workers: u64 = later
            .workers
            .iter()
            .map(|(id, ns)| {
                let before = self.workers.iter().find(|(i, _)| i == id).map_or(0, |(_, b)| *b);
                ns.saturating_sub(before)
            })
            .sum();
        Cost {
            workers_ms: workers as f64 / 1e6,
            process_ms: later.process_ns.saturating_sub(self.process_ns) as f64 / 1e6,
            wall_ms: later.at.duration_since(self.at).as_secs_f64() * 1e3,
        }
    }
}

fn sample_path() -> PathBuf {
    std::env::var_os(ENV_SAMPLE)
        .map_or_else(|| PathBuf::from(r"C:\Windows\System32\kernel32.dll"), PathBuf::from)
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(default)
}

/// Крутить опрос `App`, пока `done` не станет истиной.
fn pump(app: &mut App, what: &str, mut done: impl FnMut(&mut App) -> bool) {
    let t = Instant::now();
    while !done(app) {
        app.poll_worker();
        app.request_missing();
        assert!(t.elapsed() < PHASE_LIMIT, "{what}: no progress in {PHASE_LIMIT:?}");
        thread::sleep(POLL);
    }
}

/// Один прогон в режиме `mode` (дочерний процесс): три фазы и итоги записи.
fn child(mode: Mode) {
    let path = sample_path();
    assert!(path.is_file(), "{}: sample is missing", path.display());
    let clicks = env_usize(ENV_CLICKS, 100);
    // Как `main`: установка по переменным — до окна и до пула, вне фаз.
    let profiling = Profiling::install(mode.options());
    vect_perf::set_build_from_env!();

    let s0 = Sample::now();
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.queue_open(path);
    pump(&mut app, "open", |a| a.sample_offer.is_some());
    let id = app.view.current_tab().expect("tab");
    app.dismiss_sample_offer(true);
    pump(&mut app, "discovery", |a| a.view.functions_final(id) && a.autoanalyze.contains_key(&id));
    let total = app.autoanalyze[&id].total;
    let s1 = Sample::now();
    pump(&mut app, "autoanalyze", |a| !a.aa_active(id));
    let s2 = Sample::now();

    let rvas: Vec<u64> = match app.view.functions_of(id) {
        Some(LoadState::Ready(rows)) => rows.iter().take(clicks).map(|r| r.rva).collect(),
        _ => panic!("function list is not ready after autoanalyze"),
    };
    let mut decompiled = 0usize;
    for &rva in &rvas {
        assert!(app.view.select_function(rva), "{rva:#x}: not in the function list");
        pump(&mut app, "click", |a| match a.view.snapshot_of(id, rva) {
            Some(LoadState::Ready(s)) => !s.light,
            Some(LoadState::Failed(_)) => true,
            _ => false,
        });
        decompiled += usize::from(matches!(
            app.view.snapshot_of(id, rva),
            Some(LoadState::Ready(s)) if !s.light
        ));
    }
    let s3 = Sample::now();

    let costs = [s0.until(&s1), s1.until(&s2), s2.until(&s3)];
    // LOG-1: отчёты прогона (открытие, поиск, автоанализ и — после выхода —
    // итог вкладки) обеими печатями: пример для docs/perf-log.md.
    app.shutdown();
    for r in vect_perf::recent(vect_perf::RECENT_CAPACITY) {
        eprintln!("perf-line: {}", r.human_line(vect_perf::Lang::Ru));
        eprintln!("perf-line: {}", r.human_line(vect_perf::Lang::En));
        eprintln!("perf-line: {}", r.machine_line());
    }
    let workers = s3.workers.len();
    let counts = profiling.record_counts();
    if std::env::var_os("VECTRE_CPU_TOP_LIVE").is_some() {
        for line in profiling.top_live(8, 24) {
            eprintln!("live: {line}");
        }
    }
    eprintln!(
        "{}: {total} functions, {} clicks ({decompiled} decompiled), {workers} pool threads, \
         {:.0} MB private at the end, record: {counts}; other threads: {}",
        mode.name(),
        rvas.len(),
        private_mb(),
        other_threads()
    );
    let mut line = format!("{RESULT_TAG} {}", mode.name());
    for c in costs {
        line.push_str(&format!(" {:.3} {:.3} {:.3}", c.workers_ms, c.process_ms, c.wall_ms));
    }
    println!("{line}");
}

/// Частные байты процесса, МБ (сверка с живыми байтами учёта памяти).
fn private_mb() -> f64 {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, get_current_pid};
    let Ok(pid) = get_current_pid() else { return 0.0 };
    let Ok(mut s) = System::new() else { return 0.0 };
    s.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    s.process(pid).map_or(0.0, |p| p.virtual_memory() as f64 / 1_048_576.0)
}

/// CPU живых потоков вне пула, по имени (коллектор и приём профайлера,
/// поток теста), мс — куда уходит разница «процесс − пул».
fn other_threads() -> String {
    let mut by_name: Vec<(String, u64)> = Vec::new();
    for t in cpu::threads().into_iter().filter(|t| !t.name.starts_with(WORKER_PREFIX)) {
        let name = if t.name.is_empty() { "(unnamed)".to_owned() } else { t.name };
        match by_name.iter_mut().find(|(n, _)| *n == name) {
            Some((_, ns)) => *ns += t.cpu_ns,
            None => by_name.push((name, t.cpu_ns)),
        }
    }
    by_name.sort_by_key(|(_, ns)| std::cmp::Reverse(*ns));
    by_name
        .iter()
        .filter(|(_, ns)| *ns >= 10_000_000)
        .map(|(n, ns)| format!("{n} {:.0} ms", *ns as f64 / 1e6))
        .collect::<Vec<_>>()
        .join(", ")
}

fn parse_result(out: &str) -> Option<(Mode, [Cost; 3])> {
    // libtest печатает «test <имя> ... » без перевода строки — итог может
    // оказаться в конце его строки.
    let line = out.lines().find_map(|l| l.find(RESULT_TAG).map(|i| &l[i + RESULT_TAG.len()..]))?;
    let mut it = line.split_whitespace();
    let mode = Mode::parse(it.next()?)?;
    let nums: Vec<f64> = it.map(str::parse).collect::<Result<_, _>>().ok()?;
    if nums.len() != 9 {
        return None;
    }
    let cost =
        |i: usize| Cost { workers_ms: nums[i], process_ms: nums[i + 1], wall_ms: nums[i + 2] };
    Some((mode, [cost(0), cost(3), cost(6)]))
}

/// Медиана, min, max.
fn spread(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(f64::total_cmp);
    let n = v.len();
    let median = if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 };
    (median, v[0], v[n - 1])
}

#[test]
#[ignore = "measurement: cargo xtask measure profiler_cpu_cost"]
fn profiler_cpu_cost_report() {
    if let Some(mode) = std::env::var(ENV_MODE).ok().as_deref().and_then(Mode::parse) {
        child(mode);
        return;
    }
    let path = sample_path();
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{} not present", path.display()));
        return;
    }
    let runs = env_usize(ENV_RUNS, 5).max(1);
    let exe = std::env::current_exe().expect("test binary");
    let name = format!(
        "{}::profiler_cpu_cost_report",
        module_path!().split_once("::").map_or(module_path!(), |(_, rest)| rest)
    );
    let mut results: Vec<(Mode, [Cost; 3])> = Vec::new();
    for rep in 0..runs {
        for k in 0..MODES.len() {
            let mode = MODES[(rep + k) % MODES.len()];
            let out = std::process::Command::new(&exe)
                .args([name.as_str(), "--exact", "--ignored", "--nocapture", "--test-threads=1"])
                .env(ENV_MODE, mode.name())
                .output()
                .expect("spawn the test binary");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let parsed = parse_result(&stdout);
            assert!(
                out.status.success() && parsed.is_some(),
                "run {rep} {}: {}\n{stdout}\n{stderr}",
                mode.name(),
                out.status
            );
            if let Some(line) = stderr.lines().find(|l| l.starts_with(mode.name())) {
                eprintln!("run {rep}: {line}");
            }
            results.extend(parsed);
        }
    }
    eprintln!(
        "\n{}: {runs} runs per mode, CPU ms (median, min–max), Δ against off by median",
        path.display()
    );
    type Metric = (&'static str, fn(&Cost) -> f64);
    let metrics: [Metric; 3] = [
        ("pool threads CPU", |c| c.workers_ms),
        ("process CPU", |c| c.process_ms),
        ("wall", |c| c.wall_ms),
    ];
    for (p, phase) in PHASES.iter().enumerate() {
        for (label, get) in metrics {
            let mut row = format!("{phase:<12} {label:<17}");
            let mut base = None;
            for mode in MODES {
                let v: Vec<f64> =
                    results.iter().filter(|(m, _)| *m == mode).map(|(_, c)| get(&c[p])).collect();
                let (med, lo, hi) = spread(v);
                let delta = base.map_or(String::new(), |b: f64| {
                    format!(" ({:+.1} %)", (med - b) * 100.0 / b.max(1e-9))
                });
                base.get_or_insert(med);
                row.push_str(&format!(" | {}: {med:>8.0} [{lo:.0}–{hi:.0}]{delta}", mode.name()));
            }
            eprintln!("{row}");
        }
    }
}

#[test]
fn a_child_result_line_round_trips() {
    // Итог в конце строки libtest «test … ... ».
    let out = "noise\ntest app::cpu_cost::x ... CPU-RESULT zones 1 2 3 4 5 6 7 8 9\nok\n";
    let (mode, c) = parse_result(out).expect("parsed");
    assert_eq!(mode, Mode::Zones);
    assert_eq!(c[2], Cost { workers_ms: 7.0, process_ms: 8.0, wall_ms: 9.0 });
    assert!(parse_result("CPU-RESULT zones 1 2").is_none());
    assert_eq!(spread(vec![3.0, 1.0, 2.0]), (2.0, 1.0, 3.0));
    assert_eq!(spread(vec![4.0, 1.0, 2.0, 3.0]), (2.5, 1.0, 4.0));
}

#[test]
fn thread_cpu_times_see_a_busy_named_thread() {
    let spin = thread::Builder::new()
        .name("vect-ui-cpu-probe".into())
        .spawn(|| {
            let t = Instant::now();
            let mut x = 0u64;
            while t.elapsed() < Duration::from_millis(60) {
                x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
            }
            let me = cpu::threads().into_iter().find(|t| t.name == "vect-ui-cpu-probe");
            (x, me.map(|t| t.cpu_ns))
        })
        .expect("spawn");
    let (_, ns) = spin.join().expect("join");
    let ns = ns.expect("the named thread is enumerated");
    // 60 мс вращения: хоть сколько-то CPU, даже на занятой машине.
    assert!(ns >= 5_000_000, "{ns} ns");
    assert!(cpu::process_ns() >= ns);
}

/// CPU потоков и процесса (Windows: Toolhelp + `GetThreadTimes`).
#[allow(unsafe_code)]
mod cpu {
    use windows_sys::Win32::Foundation::{
        CloseHandle, FILETIME, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, GetThreadDescription,
        GetThreadTimes, OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::core::PWSTR;

    pub(super) struct Thread {
        pub id: u32,
        pub name: String,
        /// Ядро + пользователь, нс.
        pub cpu_ns: u64,
    }

    fn ns(t: FILETIME) -> u64 {
        ((u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)) * 100
    }

    const ZERO: FILETIME = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };

    /// CPU процесса (все потоки, и умершие), нс.
    pub(super) fn process_ns() -> u64 {
        let (mut c, mut e, mut k, mut u) = (ZERO, ZERO, ZERO, ZERO);
        // SAFETY: псевдо-дескриптор текущего процесса; четыре выходных
        // FILETIME — живые локальные.
        let ok = unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) };
        if ok == 0 { 0 } else { ns(k) + ns(u) }
    }

    /// Живые потоки процесса с именами и CPU.
    pub(super) fn threads() -> Vec<Thread> {
        let mut out = Vec::new();
        // SAFETY: без указателей; результат проверяется ниже.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        // SAFETY: без аргументов.
        let pid = unsafe { GetCurrentProcessId() };
        let mut te = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            cntUsage: 0,
            th32ThreadID: 0,
            th32OwnerProcessID: 0,
            tpBasePri: 0,
            tpDeltaPri: 0,
            dwFlags: 0,
        };
        // SAFETY: `snap` — живой снимок, `te` с заполненным `dwSize`.
        let mut ok = unsafe { Thread32First(snap, &mut te) };
        while ok != 0 {
            if te.th32OwnerProcessID == pid
                && let Some(t) = thread(te.th32ThreadID)
            {
                out.push(t);
            }
            // SAFETY: как у `Thread32First`.
            ok = unsafe { Thread32Next(snap, &mut te) };
        }
        // SAFETY: снимок наш, закрывается один раз.
        unsafe { CloseHandle(snap) };
        out
    }

    fn thread(id: u32) -> Option<Thread> {
        // SAFETY: без указателей; нулевой дескриптор — поток уже вышел.
        let h: HANDLE = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, id) };
        if h.is_null() {
            return None;
        }
        let (mut c, mut e, mut k, mut u) = (ZERO, ZERO, ZERO, ZERO);
        // SAFETY: `h` открыт с правом запроса; выходные — живые локальные.
        let ok = unsafe { GetThreadTimes(h, &mut c, &mut e, &mut k, &mut u) };
        let mut name = String::new();
        let mut p: PWSTR = std::ptr::null_mut();
        // SAFETY: `h` открыт с THREAD_QUERY_LIMITED_INFORMATION — этого
        // достаточно; строку выделяет система, освобождаем `LocalFree`.
        let hr = unsafe { GetThreadDescription(h, &mut p) };
        if hr >= 0 && !p.is_null() {
            let mut len = 0usize;
            // SAFETY: система вернула строку с завершающим нулём.
            while unsafe { *p.add(len) } != 0 {
                len += 1;
            }
            // SAFETY: `len` символов до нуля прочитаны выше.
            let wide = unsafe { std::slice::from_raw_parts(p, len) };
            name = String::from_utf16_lossy(wide);
        }
        if !p.is_null() {
            // SAFETY: строка `GetThreadDescription`, освобождается один раз.
            unsafe { LocalFree(p as HLOCAL) };
        }
        // SAFETY: дескриптор наш, закрывается один раз.
        unsafe { CloseHandle(h) };
        (ok != 0).then(|| Thread { id, name, cpu_ns: ns(k) + ns(u) })
    }
}
