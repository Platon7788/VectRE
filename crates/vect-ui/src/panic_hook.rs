//! Process-wide panic hook: file + console ring + Windows MessageBox.
//!
//! Release Windows uses `windows_subsystem = "windows"`, so the default
//! hook's `eprint` is invisible. `report_fatal` only covers `Result` from
//! [`crate::run`]. This hook is installed before the event loop so `panic!`,
//! unwrap, and worker-thread unwinds leave a `panic-*.log` next to the
//! console autosave directory (`<exe>/logs`).

use std::backtrace::Backtrace;
use std::cell::Cell;
use std::io::Write;
use std::panic::{self, PanicHookInfo};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::logs::{self, LogEntry, LogLevel};

static INSTALLED: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// UI-C-7: глубина [`catching`] на этом потоке. Паника, которую поймает
    /// `catch_unwind` вызывающего (задание воркера, писатель проекта), —
    /// не крах программы: лог и кольцо консоли, но без модального окна,
    /// которое заблокировало бы поток до клика.
    static CAUGHT: Cell<u32> = const { Cell::new(0) };
}

/// Выполнить `f`, пометив поток как «паника будет поймана» — хук не
/// покажет окно краха. Зовётся внутри `catch_unwind`.
pub fn catching<R>(f: impl FnOnce() -> R) -> R {
    struct Depth;
    impl Drop for Depth {
        fn drop(&mut self) {
            CAUGHT.with(|c| c.set(c.get().saturating_sub(1)));
        }
    }
    CAUGHT.with(|c| c.set(c.get().saturating_add(1)));
    let _depth = Depth;
    f()
}

/// Паника на этом потоке будет поймана вызывающим (см. [`catching`]).
#[cfg(any(test, all(windows, not(debug_assertions))))]
pub fn is_caught() -> bool {
    CAUGHT.with(Cell::get) > 0
}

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

    // Тестовая сборка окна не показывает: хук ставят тесты `install`, и
    // тест, который нарочно паникует в задаче (`project_writer`
    // `a_panicking_task_does_not_kill_the_writer`), под `--release` открывал
    // «VectRE crashed» и держал прогон до клика. Файл и кольцо — как всегда.
    #[cfg(all(windows, not(debug_assertions), not(test)))]
    if !is_caught() {
        show_windows_box(&payload, path.as_ref());
    }

    let _ = writeln!(std::io::stderr(), "{body}");
}

/// Записать отчёт в свой файл. Имя — секунда UTC, но файл создаётся только
/// новым (`create_new`): вторая паника в ту же секунду (поток пула и
/// UI-поток, или тесты процесса, у которых хук стоит) получает `-1`, `-2`…
/// Раньше `fs::write` перезаписывал отчёт первой — и тест
/// `write_panic_file_lands_under_logs_dir` под нагрузкой читал чужое тело.
fn write_panic_file(body: &str) -> Option<PathBuf> {
    let dir = logs::default_logs_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return None;
    }
    let (y, mo, d, h, mi, s) = unix_civil_utc();
    create_unique(&dir, &panic_log_name(y, mo, d, h, mi, s), body)
}

/// `name`, `stem-1.log`, `stem-2.log`… — первое имя, которое создалось
/// новым. Имя, которое не открывается (Windows: файл, удалённый, пока его
/// держит антивирус или индексатор, — «ожидает удаления», и `create_new`
/// даёт «доступ запрещён»; каталог с этим именем), — занято, берётся
/// следующее: раньше такой отказ терял отчёт целиком (и изредка ронял
/// `two_panics_in_one_second_keep_both_reports`, когда соседний тест
/// удалял свой отчёт той же секунды).
fn create_unique(dir: &Path, name: &str, body: &str) -> Option<PathBuf> {
    use std::io::ErrorKind;
    let stem = name.trim_end_matches(".log");
    for n in 0..1000u32 {
        let path = if n == 0 { dir.join(name) } else { dir.join(format!("{stem}-{n}.log")) };
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => return f.write_all(body.as_bytes()).ok().map(|()| path),
            Err(e)
                if matches!(e.kind(), ErrorKind::AlreadyExists | ErrorKind::PermissionDenied) => {}
            Err(_) => return None,
        }
    }
    None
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

#[cfg(all(windows, not(debug_assertions), not(test)))]
fn show_windows_box(payload: &str, path: Option<&PathBuf>) {
    let mut msg = format!("VectRE crashed.\n\n{payload}\n");
    if let Some(p) = path {
        msg.push_str("\nFull backtrace written to:\n");
        msg.push_str(&p.display().to_string());
    } else {
        msg.push_str("\nCould not write panic-*.log under the program logs directory.");
    }
    truncate_on_char(&mut msg, MESSAGE_BOX_MAX);
    crate::chrome::win32::fatal_message_box(&msg);
}

/// Предел текста окна краха (байты UTF-8).
#[cfg(any(test, all(windows, not(debug_assertions))))]
const MESSAGE_BOX_MAX: usize = 1400;

/// UI-C-7: `String::truncate` по байту посреди кириллической буквы —
/// паника внутри хука паники, то есть abort. Режем по границе символа.
#[cfg(any(test, all(windows, not(debug_assertions))))]
fn truncate_on_char(msg: &mut String, max: usize) {
    if msg.len() > max {
        let cut = msg.floor_char_boundary(max);
        msg.truncate(cut);
        msg.push_str("\n…");
    }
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
    fn truncating_a_cyrillic_message_never_splits_a_char() {
        // «ы» — 2 байта: любой нечётный предел падает внутрь буквы.
        let mut msg = "ы".repeat(MESSAGE_BOX_MAX);
        truncate_on_char(&mut msg, MESSAGE_BOX_MAX - 1);
        assert!(msg.ends_with('…'));
        assert!(msg.len() <= MESSAGE_BOX_MAX + "\n…".len());
        let mut short = String::from("коротко");
        truncate_on_char(&mut short, MESSAGE_BOX_MAX);
        assert_eq!(short, "коротко");
    }

    #[test]
    fn a_panic_inside_catching_is_marked_caught_and_the_mark_unwinds() {
        assert!(!is_caught());
        let seen = std::panic::catch_unwind(|| {
            catching(|| {
                assert!(is_caught());
                panic!("caught on purpose");
            })
        });
        assert!(seen.is_err());
        assert!(!is_caught(), "the mark is cleared by unwinding");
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

    /// A name that cannot be opened (here: a directory; on Windows also a
    /// file pending deletion) is taken — the report goes to the next name.
    #[test]
    fn an_unopenable_name_is_skipped_not_the_report_lost() {
        let dir = std::env::temp_dir().join(format!("vect-ui-panic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("panic-x.log")).expect("blocker");
        let path = create_unique(&dir, "panic-x.log", "body").expect("the next name");
        assert_eq!(path, dir.join("panic-x-1.log"));
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "body");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_panics_in_one_second_keep_both_reports() {
        let a = write_panic_file("first report\n").expect("first");
        let b = write_panic_file("second report\n").expect("second");
        assert_ne!(a, b, "the second report must not overwrite the first");
        assert!(std::fs::read_to_string(&a).expect("read a").contains("first report"));
        assert!(std::fs::read_to_string(&b).expect("read b").contains("second report"));
        let _ = std::fs::remove_file(&a);
        let _ = std::fs::remove_file(&b);
    }
}
