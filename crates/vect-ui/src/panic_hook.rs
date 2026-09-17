//! Process-wide panic hook: file + console ring + Windows MessageBox.
//!
//! Release Windows uses `windows_subsystem = "windows"`, so the default
//! hook's `eprint` is invisible. `report_fatal` only covers `Result` from
//! [`crate::run`]. This hook is installed before the event loop so `panic!`,
//! unwrap, and worker-thread unwinds leave a `panic-*.log` next to the
//! console autosave directory (`<exe>/logs`).

use std::backtrace::Backtrace;
use std::io::Write;
use std::panic::{self, PanicHookInfo};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::logs::{self, LogEntry, LogLevel};

static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Install once. Safe to call from `main`, [`crate::run`], and tests.
pub fn install() {
    if INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }
    // `Backtrace::force_capture` does not need `RUST_BACKTRACE`. We still
    // request full traces for the default hook / child processes when the
    // var is unset. `set_var` is `unsafe` on this toolchain; do it only
    // here, once, before extra threads exist.
    if std::env::var_os("RUST_BACKTRACE").is_none() {
        set_backtrace_env();
    }
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        report_panic(info);
        previous(info);
    }));
}

#[allow(unsafe_code)]
fn set_backtrace_env() {
    // SAFETY: `install` runs once at process start (UI main, before the
    // worker thread). No other thread is racing env mutation yet.
    unsafe {
        std::env::set_var("RUST_BACKTRACE", "full");
    }
}

#[cfg(test)]
pub fn is_installed() -> bool {
    INSTALLED.load(Ordering::SeqCst)
}

/// Render a panic payload as a single line (tests + worker `catch_unwind`).
pub fn payload_as_str(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "Box<dyn Any>".to_owned()
    }
}

#[cfg(test)]
pub fn format_report(payload: &str, backtrace: &Backtrace) -> String {
    format!("VectRE panic: {payload}\n\n{backtrace}\n")
}

pub fn panic_log_name(year: i32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> String {
    format!("panic-{year:04}{month:02}{day:02}-{hour:02}{min:02}{sec:02}.log")
}

fn report_panic(info: &PanicHookInfo<'_>) {
    let payload = payload_as_str(info.payload());
    let location = info
        .location()
        .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
        .unwrap_or_else(|| "<unknown>".into());
    let backtrace = Backtrace::force_capture();
    let body = format!("VectRE panic at {location}\n{payload}\n\n{backtrace}\n");

    let path = write_panic_file(&body);
    push_ring_line(&payload, path.as_ref());

    #[cfg(all(windows, not(debug_assertions)))]
    show_windows_box(&payload, path.as_ref());

    let _ = writeln!(std::io::stderr(), "{body}");
}

fn write_panic_file(body: &str) -> Option<PathBuf> {
    let dir = logs::default_logs_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return None;
    }
    let (y, mo, d, h, mi, s) = unix_civil_utc();
    let path = dir.join(panic_log_name(y, mo, d, h, mi, s));
    match std::fs::write(&path, body) {
        Ok(()) => Some(path),
        Err(_) => None,
    }
}

fn push_ring_line(payload: &str, path: Option<&PathBuf>) {
    let Some(ring) = logs::global_ring() else {
        return;
    };
    let where_file = path.map(|p| format!(" full backtrace: {}", p.display())).unwrap_or_default();
    let now =
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    ring.push_entry(LogEntry {
        timestamp_unix_ms: now,
        level: LogLevel::Error,
        target: "vect_ui::panic".into(),
        message: format!("panic: {payload}{where_file}"),
    });
}

#[cfg(all(windows, not(debug_assertions)))]
fn show_windows_box(payload: &str, path: Option<&PathBuf>) {
    let mut msg = format!("VectRE crashed.\n\n{payload}\n");
    if let Some(p) = path {
        msg.push_str("\nFull backtrace written to:\n");
        msg.push_str(&p.display().to_string());
    } else {
        msg.push_str("\nCould not write panic-*.log under the program logs directory.");
    }
    const MAX: usize = 1400;
    if msg.len() > MAX {
        msg.truncate(MAX);
        msg.push_str("\n…");
    }
    crate::chrome::win32::fatal_message_box(&msg);
}

fn unix_civil_utc() -> (i32, u32, u32, u32, u32, u32) {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    logs::civil_utc(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_is_idempotent_and_marked() {
        install();
        install();
        assert!(is_installed(), "hook installer must stick after the first call");
    }

    #[test]
    fn payload_as_str_reads_str_and_string() {
        let a: Box<dyn std::any::Any + Send> = Box::new("boom");
        assert_eq!(payload_as_str(&*a), "boom");
        let b: Box<dyn std::any::Any + Send> = Box::new(String::from("oops"));
        assert_eq!(payload_as_str(&*b), "oops");
    }

    #[test]
    fn format_report_includes_payload() {
        let text = format_report("index out of bounds", &Backtrace::force_capture());
        assert!(text.contains("index out of bounds"));
        assert!(text.contains("VectRE panic"));
    }

    #[test]
    fn panic_log_name_is_sortable() {
        assert_eq!(panic_log_name(2026, 9, 17, 20, 30, 5), "panic-20260917-203005.log");
    }

    #[test]
    fn write_panic_file_lands_under_logs_dir() {
        let dir = logs::default_logs_dir();
        let path = write_panic_file("unit-test panic body\n").expect("write panic log");
        assert!(path.starts_with(&dir), "{} not under {}", path.display(), dir.display());
        assert!(
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("panic-") && n.ends_with(".log")),
            "{}",
            path.display()
        );
        let body = std::fs::read_to_string(&path).expect("read");
        assert!(body.contains("unit-test panic body"));
        let _ = std::fs::remove_file(&path);
    }
}
