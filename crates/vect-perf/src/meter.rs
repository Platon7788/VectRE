//! Замер фазы: стена с вычетом пауз, CPU потоков, пик частных байт.
//!
//! Цена — на границах фазы: два-три системных вызова в начале и в конце.
//! Пик между границами снимает один общий семплер раз в [`PEAK_SAMPLE`], пока
//! жива хоть одна фаза; кончилась последняя — поток спит на условной
//! переменной. Внутри фазы (на функцию, на задание) замер не делает ничего.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::report::{Cpu, CpuScope};
use crate::sys;

/// Шаг семплера пика частных байт. Пик, который фаза поставила выше пика
/// жизни процесса, точен и без семплера (`PeakPagefileUsage`); семплер
/// нужен, когда процесс раньше уже бывал выше.
pub const PEAK_SAMPLE: Duration = Duration::from_millis(250);

/// Стена фазы и пауза в ней. Время явно передаётся в методы — тесты
/// проверяют вычет паузы без часов.
#[derive(Debug, Clone)]
pub struct PhaseClock {
    start: Instant,
    paused_since: Option<Instant>,
    paused: Duration,
}

impl PhaseClock {
    #[must_use]
    pub fn start_at(start: Instant) -> Self {
        Self { start, paused_since: None, paused: Duration::ZERO }
    }

    /// Пауза с `now`; повторная пауза ничего не меняет.
    pub fn pause_at(&mut self, now: Instant) {
        self.paused_since.get_or_insert(now);
    }

    /// Продолжение с `now`: время паузы копится.
    pub fn resume_at(&mut self, now: Instant) {
        if let Some(since) = self.paused_since.take() {
            self.paused += now.saturating_duration_since(since);
        }
    }

    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.paused_since.is_some()
    }

    /// Стена от начала до `now`, паузы включены.
    #[must_use]
    pub fn wall_at(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.start)
    }

    /// Пауза до `now`, текущая незакрытая — тоже.
    #[must_use]
    pub fn paused_at(&self, now: Instant) -> Duration {
        self.paused + self.paused_since.map_or(Duration::ZERO, |s| now.saturating_duration_since(s))
    }
}

/// Потоки, чей CPU считается вместе, — пул заданий. Поток регистрирует себя
/// сам ([`Self::register_current`]) при старте; дескриптор держится до
/// конца группы, так что CPU вышедшего потока тоже в сумме.
#[derive(Default)]
pub struct ThreadGroup {
    threads: Mutex<Vec<sys::ThreadHandle>>,
}

impl ThreadGroup {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Добавить текущий поток. Без замера (не Windows) — ничего.
    pub fn register_current(&self) {
        if let Some(h) = sys::ThreadHandle::current() {
            self.threads.lock().unwrap_or_else(PoisonError::into_inner).push(h);
        }
    }

    /// Сколько потоков в группе.
    #[must_use]
    pub fn len(&self) -> usize {
        self.threads.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// CPU всех потоков группы (ядро + пользователь); `None` — замера нет
    /// или в группе никого.
    #[must_use]
    pub fn cpu(&self) -> Option<Duration> {
        let threads = self.threads.lock().unwrap_or_else(PoisonError::into_inner);
        let mut sum: Option<Duration> = None;
        for t in threads.iter() {
            if let Some(c) = t.cpu() {
                sum = Some(sum.unwrap_or_default() + c);
            }
        }
        sum
    }
}

impl std::fmt::Debug for ThreadGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThreadGroup").field("threads", &self.len()).finish()
    }
}

/// Чей CPU мерит фаза.
#[derive(Debug, Clone)]
pub enum CpuSource {
    /// Поток, на котором фаза началась и кончится (открытие, discovery в
    /// задании пула; обход в блокирующем потоке сервера).
    Thread,
    /// Потоки группы — пул заданий UI за время фазы. Фазы, идущие
    /// одновременно (автоанализ двух вкладок), делят один пул: каждая видит
    /// CPU всего пула за своё время.
    Group(Arc<ThreadGroup>),
    /// Весь процесс (CLI: команда — это процесс).
    Process,
}

impl CpuSource {
    fn read(&self) -> Option<Duration> {
        match self {
            Self::Thread => sys::current_thread_cpu(),
            Self::Group(g) => g.cpu(),
            Self::Process => sys::process_cpu(),
        }
    }

    fn scope(&self) -> CpuScope {
        match self {
            Self::Thread => CpuScope::Thread,
            Self::Group(_) => CpuScope::Pool,
            Self::Process => CpuScope::Process,
        }
    }
}

/// Что намерила фаза.
#[derive(Debug, Clone, PartialEq)]
pub struct Measured {
    pub wall: Duration,
    pub paused: Duration,
    pub cpu: Option<Cpu>,
    pub peak_private: Option<u64>,
}

/// Замер одной фазы: часы с паузой, CPU выбранных потоков, пик памяти.
#[derive(Debug)]
pub struct PhaseMeter {
    clock: PhaseClock,
    cpu: CpuSource,
    cpu_start: Option<Duration>,
    peak: PeakWatch,
}

impl PhaseMeter {
    #[must_use]
    pub fn start(cpu: CpuSource) -> Self {
        let peak = PeakWatch::start();
        let cpu_start = cpu.read();
        Self { clock: PhaseClock::start_at(Instant::now()), cpu, cpu_start, peak }
    }

    pub fn pause(&mut self) {
        self.clock.pause_at(Instant::now());
    }

    pub fn resume(&mut self) {
        self.clock.resume_at(Instant::now());
    }

    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.clock.is_paused()
    }

    /// Стена до сих пор, паузы включены.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.clock.wall_at(Instant::now())
    }

    /// Кончить фазу. Для [`CpuSource::Thread`] — на том же потоке, что начал.
    #[must_use]
    pub fn finish(self) -> Measured {
        let now = Instant::now();
        let cpu = match (self.cpu_start, self.cpu.read()) {
            (Some(a), Some(b)) => Some(Cpu { time: b.saturating_sub(a), scope: self.cpu.scope() }),
            _ => None,
        };
        Measured {
            wall: self.clock.wall_at(now),
            paused: self.clock.paused_at(now),
            cpu,
            peak_private: self.peak.finish(),
        }
    }
}

/// Пик частных байт процесса за время фазы.
///
/// Если пик жизни процесса вырос за фазу, новый пик поставлен в ней — он
/// точный. Иначе — наибольшее из отсчётов семплера и значений на границах
/// (фаза шла ниже прежнего пика процесса; между отсчётами пик мог быть выше
/// на то, что выделилось и освободилось за [`PEAK_SAMPLE`]).
#[derive(Debug)]
pub struct PeakWatch {
    start_lifetime_peak: Option<u64>,
    max: Arc<AtomicU64>,
}

impl PeakWatch {
    #[must_use]
    pub fn start() -> Self {
        let now = sys::private_bytes();
        let max = Arc::new(AtomicU64::new(now.map_or(0, |(cur, _)| cur)));
        if now.is_some() {
            sampler().watch(&max);
        }
        Self { start_lifetime_peak: now.map(|(_, peak)| peak), max }
    }

    #[must_use]
    pub fn finish(self) -> Option<u64> {
        let start_peak = self.start_lifetime_peak?;
        let (cur, peak) = sys::private_bytes()?;
        Some(if peak > start_peak { peak } else { self.max.load(Ordering::Relaxed).max(cur) })
    }
}

/// Общий семплер пика: один поток на процесс, спит, пока нет фаз.
struct Sampler {
    watchers: Mutex<Vec<Weak<AtomicU64>>>,
    wake: Condvar,
}

fn sampler() -> &'static Sampler {
    static S: OnceLock<&'static Sampler> = OnceLock::new();
    S.get_or_init(|| {
        let s: &'static Sampler =
            Box::leak(Box::new(Sampler { watchers: Mutex::new(Vec::new()), wake: Condvar::new() }));
        let spawned =
            std::thread::Builder::new().name("vect-perf-peak".into()).spawn(move || s.run());
        if let Err(err) = spawned {
            tracing::warn!(%err, "perf peak sampler not started — peaks from phase boundaries only");
        }
        s
    })
}

impl Sampler {
    fn watch(&self, max: &Arc<AtomicU64>) {
        self.watchers.lock().unwrap_or_else(PoisonError::into_inner).push(Arc::downgrade(max));
        self.wake.notify_one();
    }

    fn run(&self) {
        let mut watchers = self.watchers.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            watchers.retain(|w| w.strong_count() > 0);
            if watchers.is_empty() {
                watchers = self.wake.wait(watchers).unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            let (next, _) = self
                .wake
                .wait_timeout(watchers, PEAK_SAMPLE)
                .unwrap_or_else(PoisonError::into_inner);
            watchers = next;
            if let Some((cur, _)) = sys::private_bytes() {
                for w in watchers.iter().filter_map(Weak::upgrade) {
                    w.fetch_max(cur, Ordering::Relaxed);
                }
            }
        }
    }
}

/// Функций в секунду по активному (без пауз) времени; `None` — активного
/// времени нет.
#[must_use]
pub fn per_second(count: usize, active: Duration) -> Option<f64> {
    let s = active.as_secs_f64();
    (s > 0.0).then(|| count as f64 / s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paused_time_is_counted_apart_and_a_second_pause_changes_nothing() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut c = PhaseClock::start_at(t0);
        c.pause_at(at(1_000));
        c.pause_at(at(1_500));
        assert!(c.is_paused());
        assert_eq!(c.paused_at(at(2_000)), Duration::from_millis(1_000), "open pause counts");
        c.resume_at(at(3_000));
        c.resume_at(at(3_500));
        assert_eq!(c.paused_at(at(10_000)), Duration::from_secs(2));
        assert_eq!(c.wall_at(at(10_000)), Duration::from_secs(10));
    }

    #[test]
    fn throughput_is_over_active_time() {
        assert_eq!(per_second(100, Duration::from_secs(4)), Some(25.0));
        assert_eq!(per_second(100, Duration::ZERO), None);
    }

    #[test]
    fn a_meter_measures_wall_and_reports_the_scope_of_its_cpu() {
        let mut m = PhaseMeter::start(CpuSource::Thread);
        m.pause();
        std::thread::sleep(Duration::from_millis(20));
        m.resume();
        let r = m.finish();
        assert!(r.paused >= Duration::from_millis(20), "{r:?}");
        assert!(r.wall >= r.paused);
        if cfg!(all(windows, feature = "measure")) {
            assert_eq!(r.cpu.as_ref().map(|c| c.scope), Some(CpuScope::Thread));
            assert!(r.peak_private.is_some_and(|p| p > 0));
        } else {
            assert!(r.cpu.is_none() && r.peak_private.is_none());
        }
    }

    #[cfg(all(windows, feature = "measure"))]
    #[test]
    fn a_group_sums_its_threads_including_one_that_exited() {
        let g = Arc::new(ThreadGroup::new());
        let spin = |g: Arc<ThreadGroup>| {
            std::thread::spawn(move || {
                g.register_current();
                let t = Instant::now();
                let mut x = 0u64;
                while t.elapsed() < Duration::from_millis(60) {
                    x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
                }
            })
        };
        spin(g.clone()).join().expect("join");
        spin(g.clone()).join().expect("join");
        assert_eq!(g.len(), 2);
        // Два потока по 60 мс вращения — больше одного тика Windows (15,6 мс).
        assert!(g.cpu().expect("cpu") >= Duration::from_millis(30), "{:?}", g.cpu());
    }

    /// Цена границ фазы (замер, не проверка): `start` + `finish` на поток
    /// и на пул из восьми потоков, мкс на пару.
    /// `cargo test -p vect-perf --release -- --ignored --nocapture phase_boundary_cost`
    #[test]
    #[ignore = "measurement"]
    fn phase_boundary_cost() {
        let pool = Arc::new(ThreadGroup::new());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let pool = pool.clone();
                std::thread::spawn(move || pool.register_current())
            })
            .collect();
        for h in handles {
            h.join().expect("join");
        }
        for (name, source) in [("thread", CpuSource::Thread), ("pool of 8", CpuSource::Group(pool))]
        {
            const N: u32 = 2_000;
            let t = Instant::now();
            for _ in 0..N {
                let m = PhaseMeter::start(source.clone());
                std::hint::black_box(m.finish());
            }
            eprintln!(
                "{name}: {:.1} us per phase (start + finish)",
                t.elapsed().as_secs_f64() * 1e6 / f64::from(N)
            );
        }
    }

    #[cfg(all(windows, feature = "measure"))]
    #[test]
    fn the_peak_of_a_phase_sees_a_block_freed_before_its_end() {
        crate::test_process::isolated(
            "meter::tests::the_peak_of_a_phase_sees_a_block_freed_before_its_end",
            "VECT_PHASE_PEAK_ORACLE_CHILD",
            || {
                let w = PeakWatch::start();
                let (before, _) = sys::private_bytes().expect("counters");
                sys::tests::with_committed_block(96 << 20, || {
                    // Семплер или пик жизни процесса — блок виден в любом случае.
                    std::thread::sleep(PEAK_SAMPLE * 2);
                });
                // Регион уже освобождён: проверяем именно запомненный пик.
                let peak = w.finish().expect("peak");
                assert!(peak >= before + (64 << 20), "{before} → {peak}");
            },
        );
    }
}
