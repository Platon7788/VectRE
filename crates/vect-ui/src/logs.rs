//! In-memory log ring for the Console.
//!
//! Bounded capacity, drop-oldest. Entries are `Arc<LogEntry>` so a snapshot
//! clones pointers. A monotonic `revision` lets the UI skip work when idle.
//! The ring is filled by a `tracing` layer filtered to `vect_*` crates.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::Event;
use tracing::field::{Field, Visit};
use tracing::{Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

/// Ring capacity. 10 000 lines is the spec's "does not stall the UI" target
/// when the Console is virtualised.
pub const RING_CAPACITY: usize = 10_000;

/// EnvFilter for the ring layer: workspace crates only, every level.
/// `off` first so wgpu/egui TRACE cannot flood the 10k window.
pub(crate) const RING_ENV_FILTER: &str = "off,\
vect_ui=trace,vect_theme=trace,vect_analysis=trace,vect_db=trace,\
vect_decomp=trace,vect_deobf=trace,vect_disasm=trace,vect_image=trace,\
vect_ir=trace,vect_lift=trace,vect_print=trace,vect_project=trace,\
vect_symbols=trace,vect_types=trace,vect_vir_interp=trace,vect_cli=trace,\
vect_mcp=trace,vect_perf=trace";

pub fn global_ring() -> Option<&'static LogRing> {
    GLOBAL_RING.get()
}

pub(crate) fn install_global_ring(ring: LogRing) {
    let _ = GLOBAL_RING.set(ring);
}

static GLOBAL_RING: OnceLock<LogRing> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp_unix_ms: u64,
    pub level: LogLevel,
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    fn from_tracing(l: &Level) -> Self {
        match *l {
            Level::TRACE => Self::Trace,
            Level::DEBUG => Self::Debug,
            Level::INFO => Self::Info,
            Level::WARN => Self::Warn,
            Level::ERROR => Self::Error,
        }
    }
}

#[derive(Clone)]
pub struct LogRing {
    inner: Arc<Inner>,
    capacity: usize,
}

struct Inner {
    /// Профилируемый замок: пишут все потоки через `tracing`, читает UI.
    entries: prof_core::sync::Mutex<VecDeque<Arc<LogEntry>>>,
    revision: AtomicU64,
    /// UI-C-24: будильник UI на новую запись — только пока консоль открыта.
    waker: OnceLock<Box<dyn Fn() + Send + Sync>>,
    wake_enabled: std::sync::atomic::AtomicBool,
}

impl LogRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                entries: prof_core::sync::Mutex::named(
                    "logs.ring",
                    VecDeque::with_capacity(capacity),
                ),
                revision: AtomicU64::new(0),
                waker: OnceLock::new(),
                wake_enabled: std::sync::atomic::AtomicBool::new(false),
            }),
            capacity,
        }
    }

    /// Будильник кадра на новую запись (ставится один раз, циклом событий).
    pub(crate) fn set_waker(&self, wake: impl Fn() + Send + Sync + 'static) {
        let _ = self.inner.waker.set(Box::new(wake));
    }

    /// Будить ли кадр на каждую новую запись (консоль открыта).
    pub(crate) fn wake_on_push(&self, on: bool) {
        self.inner.wake_enabled.store(on, Ordering::Relaxed);
    }

    pub fn revision(&self) -> u64 {
        self.inner.revision.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub fn tail(&self, n: usize) -> Vec<Arc<LogEntry>> {
        let guard = lock(&self.inner.entries);
        let take = n.min(guard.len());
        guard.iter().rev().take(take).rev().cloned().collect()
    }

    pub fn snapshot(&self) -> Vec<Arc<LogEntry>> {
        lock(&self.inner.entries).iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        lock(&self.inner.entries).len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        lock(&self.inner.entries).is_empty()
    }

    pub fn clear(&self) {
        let mut guard = lock(&self.inner.entries);
        guard.clear();
        // Под замком: `since` видит ревизию и записи согласованными.
        self.inner.revision.fetch_add(1, Ordering::AcqRel);
    }

    /// Записи, пришедшие после ревизии `rev`, и текущая ревизия — одним
    /// снимком под замком (ревизия растёт на каждую запись и на `clear`;
    /// вытесненные кольцом записи не возвращаются).
    pub(crate) fn since(&self, rev: u64) -> (u64, Vec<Arc<LogEntry>>) {
        let guard = lock(&self.inner.entries);
        let now = self.inner.revision.load(Ordering::Acquire);
        let n = usize::try_from(now.saturating_sub(rev)).unwrap_or(usize::MAX).min(guard.len());
        (now, guard.iter().skip(guard.len() - n).cloned().collect())
    }

    pub(crate) fn push_entry(&self, entry: LogEntry) {
        self.push(Arc::new(entry));
    }

    fn push(&self, entry: Arc<LogEntry>) {
        {
            let mut guard = lock(&self.inner.entries);
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(entry);
            // Под замком: `since` видит ревизию и записи согласованными.
            self.inner.revision.fetch_add(1, Ordering::AcqRel);
        }
        if self.inner.wake_enabled.load(Ordering::Relaxed)
            && let Some(wake) = self.inner.waker.get()
        {
            wake();
        }
    }
}

fn lock(
    m: &prof_core::sync::Mutex<VecDeque<Arc<LogEntry>>>,
) -> prof_core::sync::MutexGuard<'_, VecDeque<Arc<LogEntry>>> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Same directory the Console autosave / export uses: `<app dir>/logs`
/// (APPDIR: portable — next to the executable).
pub(crate) fn default_logs_dir() -> std::path::PathBuf {
    vect_perf::app_dir::app_dir()
        .map(|d| d.join("logs"))
        .unwrap_or_else(|| std::path::PathBuf::from("logs"))
}

/// UTC civil time from unix seconds. Shared with panic filenames.
pub(crate) fn civil_utc(secs: u64) -> (i32, u32, u32, u32, u32, u32) {
    let z = (secs / 86400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let tod = (secs % 86400) as u32;
    let h = tod / 3600;
    let mi = (tod % 3600) / 60;
    let s = tod % 60;
    (y as i32, m as u32, d, h, mi, s)
}

/// `tracing` layer that writes every interested event into the ring.
pub struct RingBufferLayer {
    ring: LogRing,
}

impl RingBufferLayer {
    pub fn new(ring: LogRing) -> Self {
        Self { ring }
    }
}

impl<S> Layer<S> for RingBufferLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        let entry = Arc::new(LogEntry {
            timestamp_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64),
            level: LogLevel::from_tracing(meta.level()),
            target: meta.target().to_string(),
            message: visitor.finish(),
        });
        self.ring.push(entry);
    }
}

#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl MessageVisitor {
    fn finish(self) -> String {
        let mut out = self.message.unwrap_or_default();
        for (k, v) in self.fields {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&k);
            out.push('=');
            out.push_str(&v);
        }
        out
    }
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let name = field.name();
        if name == "message" {
            self.message = Some(format!("{value:?}"));
        } else if !is_log_bridge_field(name) {
            self.fields.push((name.to_string(), format!("{value:?}")));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let name = field.name();
        if name == "message" {
            self.message = Some(value.to_string());
        } else if !is_log_bridge_field(name) {
            self.fields.push((name.to_string(), value.to_string()));
        }
    }
}

fn is_log_bridge_field(name: &str) -> bool {
    matches!(name, "log.target" | "log.module_path" | "log.file" | "log.line")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(i: u64) -> Arc<LogEntry> {
        Arc::new(LogEntry {
            timestamp_unix_ms: i,
            level: LogLevel::Info,
            target: "t".into(),
            message: format!("msg {i}"),
        })
    }

    #[test]
    fn ring_capacity_is_10k() {
        assert_eq!(RING_CAPACITY, 10_000);
    }

    #[test]
    fn ring_filter_is_off_then_vect_crates() {
        assert!(RING_ENV_FILTER.starts_with("off,"));
        assert!(RING_ENV_FILTER.contains("vect_ui=trace"));
        // LOG-1: машинная строка отчёта о времени — цель `vect_perf`.
        assert!(RING_ENV_FILTER.contains(&format!("{}=trace", vect_perf::TRACING_TARGET)));
        assert!(!RING_ENV_FILTER.contains("wgpu"));
    }

    #[test]
    fn ring_pushes_and_tails() {
        let ring = LogRing::new(4);
        for i in 0..3 {
            ring.push(entry(i));
        }
        let tail = ring.tail(10);
        assert_eq!(tail.len(), 3);
        assert_eq!(tail[0].message, "msg 0");
        assert_eq!(tail[2].message, "msg 2");
    }

    #[test]
    fn ring_drops_oldest_on_overflow() {
        let ring = LogRing::new(3);
        for i in 0..5 {
            ring.push(entry(i));
        }
        assert_eq!(ring.len(), 3);
        let tail = ring.tail(3);
        assert_eq!(tail[0].message, "msg 2");
        assert_eq!(tail[2].message, "msg 4");
    }

    #[test]
    fn tail_returns_last_n_in_order() {
        let ring = LogRing::new(10);
        for i in 0..5 {
            ring.push(entry(i));
        }
        let tail = ring.tail(2);
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].message, "msg 3");
        assert_eq!(tail[1].message, "msg 4");
    }

    #[test]
    fn revision_bumps_on_every_push() {
        let ring = LogRing::new(4);
        assert_eq!(ring.revision(), 0);
        ring.push(entry(1));
        assert_eq!(ring.revision(), 1);
        ring.push(entry(2));
        assert_eq!(ring.revision(), 2);
    }

    #[test]
    fn revision_bumps_on_clear() {
        let ring = LogRing::new(4);
        ring.push(entry(1));
        ring.push(entry(2));
        let rev_before = ring.revision();
        ring.clear();
        assert!(ring.revision() > rev_before);
        assert!(ring.is_empty());
    }

    #[test]
    fn since_returns_what_came_after_a_revision() {
        let ring = LogRing::new(3);
        ring.push(entry(1));
        let (rev, all) = ring.since(0);
        assert_eq!((rev, all.len()), (1, 1));
        for i in 2..=6 {
            ring.push(entry(i));
        }
        // Пять новых, кольцо держит три — отдаёт три последних.
        let (rev2, new) = ring.since(rev);
        assert_eq!(rev2, 6);
        let msgs: Vec<&str> = new.iter().map(|e| e.message.as_str()).collect();
        assert_eq!(msgs, ["msg 4", "msg 5", "msg 6"]);
        assert!(ring.since(rev2).1.is_empty());
        ring.clear();
        ring.push(entry(7));
        let (_, after_clear) = ring.since(rev2);
        assert_eq!(after_clear.len(), 1, "clear bumps the revision, not the entries");
    }

    #[test]
    fn snapshot_is_cheap_arc_clone_not_deep_copy() {
        let ring = LogRing::new(4);
        let e = entry(42);
        ring.push(e.clone());
        let snap = ring.snapshot();
        assert!(Arc::ptr_eq(&snap[0], &e));
    }

    #[test]
    fn message_visitor_captures_message_and_fields() {
        let ring = LogRing::new(4);
        let layer = RingBufferLayer::new(ring.clone());

        use tracing_subscriber::layer::SubscriberExt;
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(count = 42, "user connected");
        });

        let tail = ring.tail(1);
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].level, LogLevel::Info);
        assert!(
            tail[0].message.contains("user connected") && tail[0].message.contains("count=42"),
            "unexpected rendered message: {}",
            tail[0].message
        );
    }
}
