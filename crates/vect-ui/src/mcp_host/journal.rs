//! MG-6: журнал вызовов GUI-хоста — канал «MCP» консоли (спек MG §9).
//!
//! [`McpJournal`] — приёмник записей vect-mcp ([`CallSink`]): кольцо
//! последних [`CAPACITY`] вызовов (`Arc<CallRecord>`, снимок копирует
//! указатели) и метрики по инструменту — счётчики исходов, кольцо последних
//! [`DURATIONS`] длительностей, байты ответов, число вызовов за последние
//! [`RATE_WINDOW_SECS`] секунд (60 корзин по секунде).
//!
//! **Цена записи.** Запись — на потоке tokio хоста, после ответа агенту:
//! один короткий замок (вставка в кольцо, счётчики, корзина), никакого
//! ввода-вывода, никакой сортировки. Перцентили считаются **по требованию**
//! ([`McpJournal::metrics`]) — только пока на экране таблица метрик —
//! копией длительностей вне замка. UI будится на запись, только пока
//! консоль открыта на канале MCP ([`McpJournal::wake_on_record`]), как
//! [`crate::logs::LogRing`]. Закрытая консоль — ни кадров, ни работы.
//!
//! **Часы** подложены ([`Clock`]): окно 60 с в тестах детерминировано.
//!
//! `Internal` (сбой сервера) — ещё и `warn` в общий журнал: канал «Журнал»
//! не тонет в вызовах, но сбой виден и там.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use vect_mcp::journal::{ArgsMode, CallRecord, CallSink, Outcome};

/// Ёмкость кольца записей (спек MG §9.5, не настраивается).
pub(crate) const CAPACITY: usize = 5_000;

/// Длительностей на инструмент для перцентилей (спек MG §9.3).
pub(crate) const DURATIONS: usize = 1_000;

/// Окно частоты вызовов, секунды.
pub(crate) const RATE_WINDOW_SECS: u64 = 60;

/// Цель `tracing` строки `warn` о сбое вызова в общем журнале.
pub(crate) const LOG_TARGET: &str = "vect_ui::mcp";

/// Источник времени окна частоты.
pub(crate) type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Вызовы за последние [`RATE_WINDOW_SECS`] секунд: корзина на секунду
/// (номер секунды от начала журнала и счёт).
#[derive(Debug, Clone)]
struct RateWindow {
    buckets: [(u64, u32); RATE_WINDOW_SECS as usize],
}

impl Default for RateWindow {
    fn default() -> Self {
        // Номер `u64::MAX` — «корзина пуста» (секунды такой не бывает).
        Self { buckets: [(u64::MAX, 0); RATE_WINDOW_SECS as usize] }
    }
}

impl RateWindow {
    fn add(&mut self, sec: u64) {
        let b = &mut self.buckets[(sec % RATE_WINDOW_SECS) as usize];
        if b.0 != sec {
            *b = (sec, 0);
        }
        b.1 = b.1.saturating_add(1);
    }

    /// Вызовов в секундах `(now − 60, now]`.
    fn count(&self, now: u64) -> u32 {
        self.buckets
            .iter()
            .filter(|(s, _)| *s != u64::MAX && *s <= now && now - *s < RATE_WINDOW_SECS)
            .map(|(_, n)| *n)
            .sum()
    }
}

/// Накопленное по одному инструменту.
#[derive(Debug, Clone, Default)]
struct ToolStats {
    calls: u64,
    refused: u64,
    invalid: u64,
    internal: u64,
    cancelled: u64,
    writes: u64,
    bytes: u64,
    /// Последние [`DURATIONS`] длительностей (стена вызова).
    durations: VecDeque<Duration>,
    rate: RateWindow,
}

impl ToolStats {
    fn add(&mut self, r: &CallRecord, sec: u64) {
        self.calls += 1;
        match r.outcome {
            Outcome::Ok => {}
            Outcome::Refused => self.refused += 1,
            Outcome::Invalid => self.invalid += 1,
            Outcome::Internal => self.internal += 1,
            Outcome::Cancelled => self.cancelled += 1,
        }
        if r.write {
            self.writes += 1;
        }
        self.bytes += r.result_bytes as u64;
        if self.durations.len() == DURATIONS {
            self.durations.pop_front();
        }
        self.durations.push_back(r.wall);
        self.rate.add(sec);
    }
}

/// Метрики инструмента для таблицы (спек MG §9.3) — снимок.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ToolMetrics {
    pub(crate) name: String,
    pub(crate) calls: u64,
    pub(crate) refused: u64,
    pub(crate) invalid: u64,
    pub(crate) internal: u64,
    pub(crate) cancelled: u64,
    pub(crate) writes: u64,
    pub(crate) bytes: u64,
    /// p50 / p95 / max по последним [`DURATIONS`] вызовам.
    pub(crate) p50: Duration,
    pub(crate) p95: Duration,
    pub(crate) max: Duration,
    /// Вызовов за последние [`RATE_WINDOW_SECS`] секунд.
    pub(crate) last_minute: u32,
}

impl ToolMetrics {
    /// Не `ok`: отказы, ошибки протокола, сбои, отмены.
    pub(crate) fn errors(&self) -> u64 {
        self.refused + self.invalid + self.internal + self.cancelled
    }

    /// Средний размер ответа, байты.
    pub(crate) fn avg_bytes(&self) -> u64 {
        self.bytes.checked_div(self.calls).unwrap_or(0)
    }
}

/// Перцентиль `p` (0..=100) отсортированной выборки — по ближайшему рангу
/// (`⌈p·n/100⌉`-й элемент); пустая — ноль.
pub(crate) fn percentile(sorted: &[Duration], p: u32) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let n = sorted.len();
    let rank = (n * p as usize).div_ceil(100).clamp(1, n);
    sorted[rank - 1]
}

struct Inner {
    records: VecDeque<Arc<CallRecord>>,
    tools: BTreeMap<String, ToolStats>,
    rate: RateWindow,
    /// Записей с начала (и после «Очистить» — тоже растёт): ключ
    /// [`McpJournal::since`].
    pushed: u64,
}

/// Журнал вызовов GUI-хоста (см. модуль). Живёт в `App` всё время: кольцо
/// переживает перезапуск хоста, хост получает его при каждом старте.
pub(crate) struct McpJournal {
    inner: prof_core::sync::Mutex<Inner>,
    /// Растёт на запись, «Очистить» и «Сбросить» — UI перестраивает снимок,
    /// только когда она сменилась.
    revision: AtomicU64,
    /// Записей с начала — копия `Inner::pushed` для простоя автосохранения
    /// (одна атомарная загрузка на кадр, без замка).
    pushed: AtomicU64,
    /// Режим аргументов (`journal_args`): читается на каждом вызове.
    args_full: AtomicBool,
    waker: OnceLock<Box<dyn Fn() + Send + Sync>>,
    wake_enabled: AtomicBool,
    clock: Clock,
    origin: Instant,
}

impl McpJournal {
    pub(crate) fn new() -> Self {
        Self::with_clock(Arc::new(Instant::now))
    }

    /// Журнал с подложенными часами (тесты окна частоты).
    pub(crate) fn with_clock(clock: Clock) -> Self {
        let origin = clock();
        Self {
            inner: prof_core::sync::Mutex::named(
                "mcp.journal",
                Inner {
                    records: VecDeque::new(),
                    tools: BTreeMap::new(),
                    rate: RateWindow::default(),
                    pushed: 0,
                },
            ),
            revision: AtomicU64::new(0),
            pushed: AtomicU64::new(0),
            args_full: AtomicBool::new(false),
            waker: OnceLock::new(),
            wake_enabled: AtomicBool::new(false),
            clock,
            origin,
        }
    }

    fn lock(&self) -> prof_core::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn now_sec(&self) -> u64 {
        (self.clock)().saturating_duration_since(self.origin).as_secs()
    }

    /// Будильник кадра на новую запись (ставится один раз).
    pub(crate) fn set_waker(&self, wake: impl Fn() + Send + Sync + 'static) {
        let _ = self.waker.set(Box::new(wake));
    }

    /// Будить ли кадр на каждую запись (консоль открыта на канале MCP).
    pub(crate) fn wake_on_record(&self, on: bool) {
        self.wake_enabled.store(on, Ordering::Relaxed);
    }

    /// Полные аргументы (JSON до 2 КиБ) или сводка — для следующих вызовов.
    pub(crate) fn set_args_full(&self, full: bool) {
        self.args_full.store(full, Ordering::Relaxed);
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    /// Записей с начала журнала (ключ [`Self::since`]).
    pub(crate) fn pushed(&self) -> u64 {
        self.pushed.load(Ordering::Acquire)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.lock().records.is_empty()
    }

    /// Все записи кольца, по порядку (указатели), и порядковый номер первой
    /// из них в журнале (с 1; растёт и через «Очистить») — устойчивый ключ
    /// строки таблицы: `seq` записи считает каждый запуск хоста заново.
    pub(crate) fn snapshot(&self) -> (u64, Vec<Arc<CallRecord>>) {
        let g = self.lock();
        let first = g.pushed - g.records.len() as u64 + 1;
        (first, g.records.iter().cloned().collect())
    }

    /// Записи, пришедшие после счёта `pushed`, и текущий счёт — одним
    /// снимком (автосохранение: каждая запись — один раз; вытесненные
    /// кольцом не возвращаются).
    pub(crate) fn since(&self, pushed: u64) -> (u64, Vec<Arc<CallRecord>>) {
        let g = self.lock();
        let n = usize::try_from(g.pushed.saturating_sub(pushed))
            .unwrap_or(usize::MAX)
            .min(g.records.len());
        (g.pushed, g.records.iter().skip(g.records.len() - n).cloned().collect())
    }

    /// «Очистить»: записи кольца (метрики остаются — их «Сбросить»).
    pub(crate) fn clear(&self) {
        let mut g = self.lock();
        g.records.clear();
        self.revision.fetch_add(1, Ordering::AcqRel);
    }

    /// «Сбросить»: метрики сессии.
    pub(crate) fn reset_metrics(&self) {
        let mut g = self.lock();
        g.tools.clear();
        g.rate = RateWindow::default();
        self.revision.fetch_add(1, Ordering::AcqRel);
    }

    /// Вызовов всех инструментов за последние 60 с (точка «MCP» статус-бара).
    pub(crate) fn last_minute(&self) -> u32 {
        let now = self.now_sec();
        self.lock().rate.count(now)
    }

    /// Метрики по инструментам (по имени). Перцентили — здесь: копия
    /// длительностей под замком, сортировка вне его.
    pub(crate) fn metrics(&self) -> Vec<ToolMetrics> {
        let now = self.now_sec();
        let copied: Vec<(ToolMetrics, Vec<Duration>)> = {
            let g = self.lock();
            g.tools
                .iter()
                .map(|(name, s)| {
                    let m = ToolMetrics {
                        name: name.clone(),
                        calls: s.calls,
                        refused: s.refused,
                        invalid: s.invalid,
                        internal: s.internal,
                        cancelled: s.cancelled,
                        writes: s.writes,
                        bytes: s.bytes,
                        p50: Duration::ZERO,
                        p95: Duration::ZERO,
                        max: Duration::ZERO,
                        last_minute: s.rate.count(now),
                    };
                    (m, s.durations.iter().copied().collect())
                })
                .collect()
        };
        copied
            .into_iter()
            .map(|(mut m, mut d)| {
                d.sort_unstable();
                m.p50 = percentile(&d, 50);
                m.p95 = percentile(&d, 95);
                m.max = d.last().copied().unwrap_or_default();
                m
            })
            .collect()
    }

    /// Сцены снимков: запись, как от хоста.
    #[cfg(feature = "test-harness")]
    pub(crate) fn push_for_shots(&self, rec: CallRecord) {
        self.push(rec);
    }

    fn push(&self, rec: CallRecord) {
        let sec = self.now_sec();
        let internal = (rec.outcome == Outcome::Internal)
            .then(|| (rec.name.clone(), rec.image.clone().unwrap_or_default(), rec.error.clone()));
        let rec = Arc::new(rec);
        {
            let mut g = self.lock();
            if g.records.len() >= CAPACITY {
                g.records.pop_front();
            }
            g.records.push_back(Arc::clone(&rec));
            g.pushed += 1;
            self.pushed.store(g.pushed, Ordering::Release);
            if let Some(stats) = g.tools.get_mut(&rec.name) {
                stats.add(&rec, sec);
            } else {
                let mut stats = ToolStats::default();
                stats.add(&rec, sec);
                g.tools.insert(rec.name.clone(), stats);
            }
            g.rate.add(sec);
            // Под замком: `since` и снимок видят ревизию и записи вместе.
            self.revision.fetch_add(1, Ordering::AcqRel);
        }
        // Вне замка: подписчик `tracing` (кольцо консоли) берёт свой.
        if let Some((name, image, error)) = internal {
            tracing::warn!(target: LOG_TARGET, image, "MCP {name} failed: {error}");
        }
        if self.wake_enabled.load(Ordering::Relaxed)
            && let Some(wake) = self.waker.get()
        {
            wake();
        }
    }
}

impl Default for McpJournal {
    fn default() -> Self {
        Self::new()
    }
}

/// PROF-1: вызов агента — в запись профайлера: сообщение таймлайна (кто,
/// что, итог, стена и ожидание места) и графики `mcp.wall` / `mcp.queued`
/// (длительности) — задержки MCP видны рядом с заданиями пула, которые их
/// обслужили. Без записи — одна загрузка флага, строка не форматируется.
fn profile_call(rec: &CallRecord) {
    use prof_core::{PlotDef, PlotFormat};
    let ns = |d: Duration| d.as_nanos() as f64;
    prof_core::profile_plot!("mcp.wall", ns(rec.wall), PlotDef::new(PlotFormat::Duration));
    prof_core::profile_plot!("mcp.queued", ns(rec.queued), PlotDef::new(PlotFormat::Duration));
    prof_core::profile_message!(
        "MCP {} {} — {} — {:.1} ms (queued {:.1} ms)",
        rec.origin,
        rec.name,
        rec.outcome.key(),
        rec.wall.as_secs_f64() * 1e3,
        rec.queued.as_secs_f64() * 1e3
    );
}

/// Приёмник хоста: тот же журнал за `Arc`.
pub(crate) struct JournalSink(pub(crate) Arc<McpJournal>);

impl CallSink for JournalSink {
    fn record(&self, rec: CallRecord) {
        profile_call(&rec);
        self.0.push(rec);
    }

    fn args_mode(&self) -> ArgsMode {
        if self.0.args_full.load(Ordering::Relaxed) { ArgsMode::Full } else { ArgsMode::Summary }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;
    use std::time::SystemTime;

    use vect_mcp::journal::CallKind;

    use super::*;

    pub(crate) fn record(name: &str, outcome: Outcome, wall_ms: u64) -> CallRecord {
        CallRecord {
            seq: 0,
            at: SystemTime::UNIX_EPOCH,
            kind: CallKind::Tool,
            name: name.to_owned(),
            args: String::new(),
            image: Some("img1".to_owned()),
            queued: Duration::ZERO,
            wall: Duration::from_millis(wall_ms),
            outcome,
            result_bytes: 100,
            write: false,
            perf: Vec::new(),
            error: String::new(),
            change: None,
            origin: String::new(),
        }
    }

    /// Часы, которые тест двигает сам.
    fn manual_clock() -> (Clock, Arc<Mutex<Instant>>) {
        let now = Arc::new(Mutex::new(Instant::now()));
        let read = Arc::clone(&now);
        (Arc::new(move || *read.lock().unwrap()), now)
    }

    #[test]
    fn the_ring_drops_the_oldest_and_bumps_the_revision() {
        let j = McpJournal::new();
        assert_eq!((j.revision(), j.snapshot().1.len()), (0, 0));
        for i in 0..CAPACITY + 3 {
            j.push(CallRecord { seq: i as u64, ..record("entry", Outcome::Ok, 1) });
        }
        assert_eq!(j.snapshot().1.len(), CAPACITY);
        assert_eq!(j.revision(), (CAPACITY + 3) as u64);
        let (first, snap) = j.snapshot();
        assert_eq!(first, 4, "the ordinal of the oldest kept record");
        assert_eq!(snap.first().map(|r| r.seq), Some(3));
        assert_eq!(snap.last().map(|r| r.seq), Some((CAPACITY + 2) as u64));
        // Метрики считают все вызовы, не только те, что в кольце.
        assert_eq!(j.metrics()[0].calls, (CAPACITY + 3) as u64);
        let rev = j.revision();
        j.clear();
        assert!(j.revision() > rev && j.is_empty());
        assert_eq!(j.metrics()[0].calls, (CAPACITY + 3) as u64, "clear keeps the metrics");
        j.reset_metrics();
        assert!(j.metrics().is_empty());
    }

    #[test]
    fn since_returns_each_record_once_even_after_clear_and_reset() {
        let j = McpJournal::new();
        j.push(record("a", Outcome::Ok, 1));
        let (n, got) = j.since(0);
        assert_eq!((n, got.len()), (1, 1));
        j.reset_metrics();
        assert!(j.since(n).1.is_empty(), "a reset is not a record");
        j.push(record("b", Outcome::Ok, 1));
        j.push(record("c", Outcome::Ok, 1));
        let (n2, got) = j.since(n);
        let names: Vec<&str> = got.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["b", "c"]);
        j.clear();
        j.push(record("d", Outcome::Ok, 1));
        let (_, got) = j.since(n2);
        assert_eq!(got.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["d"]);
    }

    #[test]
    fn percentiles_of_a_known_sample() {
        let j = McpJournal::new();
        // 1..=100 мс в перемешанном порядке.
        for i in 0..100u64 {
            j.push(record("decompile", Outcome::Ok, (i * 37) % 100 + 1));
        }
        let m = &j.metrics()[0];
        assert_eq!(m.p50, Duration::from_millis(50));
        assert_eq!(m.p95, Duration::from_millis(95));
        assert_eq!(m.max, Duration::from_millis(100));
        assert_eq!((m.calls, m.bytes, m.avg_bytes()), (100, 10_000, 100));
        assert_eq!(percentile(&[], 50), Duration::ZERO);
        let one = [Duration::from_millis(7)];
        assert_eq!((percentile(&one, 50), percentile(&one, 95)), (one[0], one[0]));
    }

    #[test]
    fn durations_keep_only_the_last_thousand() {
        let j = McpJournal::new();
        for _ in 0..DURATIONS {
            j.push(record("cfg", Outcome::Ok, 500));
        }
        for _ in 0..DURATIONS {
            j.push(record("cfg", Outcome::Ok, 2));
        }
        let m = &j.metrics()[0];
        assert_eq!((m.p95, m.max), (Duration::from_millis(2), Duration::from_millis(2)));
        assert_eq!(m.calls, 2 * DURATIONS as u64);
    }

    #[test]
    fn outcomes_are_counted_per_tool() {
        let j = McpJournal::new();
        for o in [
            Outcome::Ok,
            Outcome::Refused,
            Outcome::Invalid,
            Outcome::Internal,
            Outcome::Cancelled,
            Outcome::Ok,
        ] {
            j.push(record("rename", o, 1));
        }
        j.push(CallRecord { write: true, ..record("rename", Outcome::Ok, 1) });
        j.push(record("images", Outcome::Ok, 1));
        let m = j.metrics();
        assert_eq!(m.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), ["images", "rename"]);
        let r = &m[1];
        assert_eq!((r.calls, r.refused, r.invalid, r.internal, r.cancelled), (7, 1, 1, 1, 1));
        assert_eq!((r.errors(), r.writes), (4, 1));
    }

    #[test]
    fn the_minute_window_follows_the_injected_clock() {
        let (clock, now) = manual_clock();
        let j = McpJournal::with_clock(clock);
        let step = |secs: u64| {
            let mut t = now.lock().unwrap();
            *t += Duration::from_secs(secs);
        };
        j.push(record("entry", Outcome::Ok, 1));
        j.push(record("entry", Outcome::Ok, 1));
        step(30);
        j.push(record("cfg", Outcome::Ok, 1));
        assert_eq!(j.last_minute(), 3);
        step(29); // 59 с от первых двух — ещё в окне
        assert_eq!(j.last_minute(), 3);
        step(1); // 60 с — первые выпали
        assert_eq!(j.last_minute(), 1);
        let m = j.metrics();
        assert_eq!((m[0].name.as_str(), m[0].last_minute), ("cfg", 1));
        assert_eq!((m[1].name.as_str(), m[1].last_minute, m[1].calls), ("entry", 0, 2));
        // Корзина той же секунды через минуту — не прежний счёт.
        step(30);
        j.push(record("cfg", Outcome::Ok, 1));
        assert_eq!(j.last_minute(), 1);
        step(600);
        assert_eq!(j.last_minute(), 0);
    }

    #[test]
    fn the_args_mode_follows_the_setting_and_wakes_only_when_asked() {
        let j = Arc::new(McpJournal::new());
        let sink = JournalSink(Arc::clone(&j));
        assert_eq!(sink.args_mode(), ArgsMode::Summary);
        j.set_args_full(true);
        assert_eq!(sink.args_mode(), ArgsMode::Full);
        let woke = Arc::new(AtomicU64::new(0));
        let w = Arc::clone(&woke);
        j.set_waker(move || {
            w.fetch_add(1, Ordering::Relaxed);
        });
        sink.record(record("a", Outcome::Ok, 1));
        assert_eq!(woke.load(Ordering::Relaxed), 0, "the console is closed: no wake");
        j.wake_on_record(true);
        sink.record(record("a", Outcome::Ok, 1));
        assert_eq!(woke.load(Ordering::Relaxed), 1);
    }

    /// `Internal` — ещё и `warn` в общий журнал (с текстом сбоя).
    #[test]
    fn an_internal_failure_also_warns_in_the_general_log() {
        let ring = crate::logs::LogRing::new(16);
        let layer = crate::logs::RingBufferLayer::new(ring.clone());
        use tracing_subscriber::layer::SubscriberExt;
        let subscriber = tracing_subscriber::registry().with(layer);
        let j = McpJournal::new();
        // Пока подписчик один, tracing-core считает интерес места `warn!` по
        // потоку, который его зарегистрировал, — и тест рядом, без подписчика,
        // выключает его для всех. Со вторым подписчиком он спрашивает каждого.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        tracing::subscriber::with_default(subscriber, || {
            // Место, посчитанное раньше, пересчитать при живом своём.
            tracing::callsite::rebuild_interest_cache();
            j.push(record("entry", Outcome::Ok, 1));
            j.push(CallRecord {
                error: "VectRE GUI is closing".to_owned(),
                ..record("functions", Outcome::Internal, 1)
            });
        });
        let logged = ring.snapshot();
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert_eq!(logged[0].level, crate::logs::LogLevel::Warn);
        assert_eq!(logged[0].target, LOG_TARGET);
        assert!(logged[0].message.contains("functions"), "{}", logged[0].message);
        assert!(logged[0].message.contains("VectRE GUI is closing"), "{}", logged[0].message);
    }
}
