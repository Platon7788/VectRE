//! Хлебные крошки сторожа (дизайн §2.7f): файл `<каталог>/<pid>` — что
//! процесс считает сейчас (корни идущей работы), его частные байты и
//! потолок. Пишет поток сторожа, не чаще [`EVERY`] и только при смене;
//! работы нет — файла нет; штатный выход удаляет его ([`Crumbs::remove`]).
//! Крошка мёртвого процесса при старте следующего — «прошлый запуск
//! кончился посреди …» ([`harvest`]): процесс убит Job Object на потолке,
//! упал или снят извне. Живой процесс отличается от мёртвого с тем же pid
//! по времени создания.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::{GIB, lock, os};

/// Не чаще раза за столько крошка переписывается.
const EVERY: Duration = Duration::from_millis(250);

/// Запуск, кончившийся посреди работы (крошка мёртвого процесса).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviousRun {
    pub exe: String,
    pub pid: u32,
    pub roots: Vec<String>,
    pub used: u64,
    pub ceiling: u64,
}

impl fmt::Display for PreviousRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let gib = |b: u64| b as f64 / GIB as f64;
        write!(
            f,
            "the previous run of {} (pid {}) ended while computing: {} — private memory {:.1} GiB \
             of the {:.1} GiB ceiling at the last record",
            self.exe,
            self.pid,
            self.roots.join("; "),
            gib(self.used),
            gib(self.ceiling)
        )
    }
}

pub(super) struct Crumbs {
    file: PathBuf,
    exe: String,
    created: u64,
    dirty: AtomicBool,
    /// Последняя запись и её содержимое (повтор того же не пишется).
    last: Mutex<(Option<Instant>, String)>,
}

impl Crumbs {
    pub(super) fn new(dir: PathBuf) -> Self {
        let pid = std::process::id();
        let exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "?".to_owned());
        Self {
            file: dir.join(pid.to_string()),
            exe,
            created: os::process_created(pid).unwrap_or(0),
            dirty: AtomicBool::new(false),
            last: Mutex::new((None, String::new())),
        }
    }

    /// Набор идущей работы сменился.
    pub(super) fn touch(&self) {
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// Переписать крошку, если набор сменился и [`EVERY`] прошло.
    pub(super) fn flush<'a>(&self, roots: impl Iterator<Item = &'a str>, used: u64, ceiling: u64) {
        if !self.dirty.load(Ordering::Relaxed) {
            return;
        }
        let mut last = lock(&self.last);
        if last.0.is_some_and(|t| t.elapsed() < EVERY) {
            return;
        }
        self.dirty.store(false, Ordering::Relaxed);
        let mut roots: Vec<&str> = roots.collect();
        roots.dedup();
        let text = if roots.is_empty() {
            String::new()
        } else {
            let mut t = format!(
                "exe={}\npid={}\ncreated={}\nused={used}\nceiling={ceiling}\n",
                self.exe,
                std::process::id(),
                self.created
            );
            for r in roots {
                t.push_str("root=");
                t.push_str(&r.replace('\n', " "));
                t.push('\n');
            }
            t
        };
        if text == last.1 {
            return;
        }
        let written = if text.is_empty() {
            match std::fs::remove_file(&self.file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        } else {
            self.file
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::write(&self.file, &text))
        };
        if let Err(err) = written {
            tracing::debug!(%err, file = %self.file.display(), "memory governor crumb not written");
        }
        *last = (Some(Instant::now()), text);
    }

    pub(super) fn remove(&self) {
        let _ = std::fs::remove_file(&self.file);
        *lock(&self.last) = (Some(Instant::now()), String::new());
    }
}

/// Крошки мёртвых процессов в `dir` — прочитать и удалить. Свою (тот же
/// pid — остаток прошлого процесса с тем же номером) тоже: живой процесс с
/// этим pid — мы.
pub(super) fn harvest(dir: &Path) -> Vec<PreviousRun> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let own = std::process::id();
    let mut out = Vec::new();
    for e in entries.flatten() {
        let path = e.path();
        let Some(pid) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.parse().ok())
        else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let run = parse(&text, pid);
        if pid != own && !is_previous(run.1, os::process_identity(pid)) {
            continue;
        }
        let _ = std::fs::remove_file(&path);
        if !run.0.roots.is_empty() {
            out.push(run.0);
        }
    }
    out.sort_by_key(|r| r.pid);
    out
}

/// Unknown не доказывает смерть; Created требует валидный stamp для PID ABA.
fn is_previous(recorded: Option<u64>, identity: os::ProcessIdentity) -> bool {
    match identity {
        os::ProcessIdentity::Gone => true,
        os::ProcessIdentity::Created(actual) => {
            recorded.filter(|&c| c != 0).is_some_and(|c| c != actual)
        }
        os::ProcessIdentity::Unknown => false,
    }
}

/// Крошка → запуск и время создания процесса.
fn parse(text: &str, pid: u32) -> (PreviousRun, Option<u64>) {
    let mut run = PreviousRun { exe: "?".into(), pid, roots: Vec::new(), used: 0, ceiling: 0 };
    let mut created = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        match k {
            "exe" => run.exe = v.to_owned(),
            "created" => created = v.parse().ok(),
            "used" => run.used = v.parse().unwrap_or(0),
            "ceiling" => run.ceiling = v.parse().unwrap_or(0),
            "root" => run.roots.push(v.to_owned()),
            _ => {}
        }
    }
    (run, created)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(windows, feature = "measure"))]
    #[test]
    fn a_crumb_of_a_dead_process_is_reported_once_and_removed() {
        let dir = std::env::temp_dir().join(format!("vect-crumbs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // pid 4 — System, создан не в это время; pid вне диапазона — мёртв.
        let dead = dir.join("4000000001");
        std::fs::write(
            &dead,
            "exe=vect-ui.exe\npid=4000000001\ncreated=1\nused=3221225472\nceiling=4294967296\n\
             root=warm signatures (L2.exe)\n",
        )
        .unwrap();
        std::fs::write(dir.join("not-a-pid"), "x").unwrap();
        let runs = harvest(&dir);
        assert_eq!(runs.len(), 1, "{runs:?}");
        assert_eq!(runs[0].roots, ["warm signatures (L2.exe)"]);
        assert_eq!(runs[0].used, 3 * GIB);
        let text = runs[0].to_string();
        assert!(text.contains("vect-ui.exe") && text.contains("3.0 GiB of the 4.0 GiB"), "{text}");
        assert!(!dead.exists(), "harvested crumbs are removed");
        assert!(harvest(&dir).is_empty(), "reported once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Без probe нельзя объявить чужой процесс мёртвым и удалить его запись.
    #[cfg(not(all(windows, feature = "measure")))]
    #[test]
    fn unavailable_process_identity_keeps_foreign_crumb_without_previous_report() {
        let dir = std::env::temp_dir().join(format!("vect-crumbs-unknown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid = 4_000_000_001;
        assert_ne!(pid, std::process::id());
        assert_eq!(os::process_created(pid), None);
        let file = dir.join(pid.to_string());
        for created in [0, 123] {
            let text = format!("exe=vect-ui.exe\ncreated={created}\nroot=census (live.dll)\n");
            std::fs::write(&file, &text).unwrap();
            assert!(harvest(&dir).is_empty(), "unknown identity is not a previous run");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_known_identity_proves_a_previous_run() {
        use os::ProcessIdentity::{Created, Gone, Unknown};
        assert!(!is_previous(Some(10), Created(10)));
        assert!(is_previous(Some(10), Created(11)));
        assert!(is_previous(Some(10), Gone));
        assert!(!is_previous(Some(10), Unknown));
        for stamp in [None, Some(0)] {
            assert!(is_previous(stamp, Gone));
            for identity in [Created(10), Unknown] {
                assert!(!is_previous(stamp, identity));
            }
        }
    }

    #[test]
    fn the_crumb_follows_the_running_roots_and_a_clean_exit_removes_it() {
        let dir = std::env::temp_dir().join(format!("vect-crumbs-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let c = Crumbs::new(dir.clone());
        c.touch();
        c.flush(["census (a.dll)"].into_iter(), GIB, 4 * GIB);
        let text = std::fs::read_to_string(&c.file).expect("written");
        assert!(text.contains("root=census (a.dll)"), "{text}");
        // Свой живой процесс — не «прошлый запуск».
        let (run, created) = parse(&text, std::process::id());
        // Без measure Crumbs записывает sentinel 0: parse обязан вернуть
        // его же, а не Option системного вызова, который здесь отключён.
        assert_eq!(created, Some(os::process_created(std::process::id()).unwrap_or(0)));
        assert_eq!(run.roots, ["census (a.dll)"]);
        c.remove();
        assert!(!c.file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
