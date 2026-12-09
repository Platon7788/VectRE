//! Штамп зелёного полного `cargo xtask check` (`target/xtask-check-pass.txt`).
//!
//! Пишется, только если: шаги не фильтровались, ни один обязательный шаг не
//! упал, строгий режим включён (`VECTRE_GATES_STRICT=1`), а HEAD и чистота
//! рабочего дерева (включая неотслеживаемые файлы) одинаковы в начале и в
//! конце прогона, и `../remu64` (HEAD и отслеживаемые правки) тоже не
//! сдвинулся. Advisory-шаги (`deny`) с WARN/SKIP штамп не отменяют.
//! Каждый полный прогон сначала удаляет старый штамп. `cargo xtask publish`
//! публикует только коммит, sha которого записан в штампе.
//!
//! Формат — три строки `ключ=значение`:
//!
//! ```text
//! sha=<40 hex>
//! remu64=<40 hex>[-dirty]
//! utc=2026-12-09T12:00:00Z
//! ```

use std::path::{Path, PathBuf};
use std::process::Command;

/// Путь штампа в корне репозитория.
pub fn path(root: &Path) -> PathBuf {
    root.join("target").join("xtask-check-pass.txt")
}

/// Состояние репозитория в начале прогона.
#[derive(Debug, PartialEq, Eq)]
pub struct Start {
    sha: String,
    clean: bool,
    remu64: Option<String>,
}

/// Начало полного прогона: старый штамп удаляется, HEAD запоминается.
pub fn begin(root: &Path) -> Option<Start> {
    let _ = std::fs::remove_file(path(root));
    let start = Start {
        sha: git(root, &["rev-parse", "HEAD"])?,
        clean: clean(root)?,
        remu64: remu64(root),
    };
    if !start.clean {
        println!("check stamp: working tree is not clean, no stamp will be written");
    }
    Some(start)
}

/// Конец успешного полного прогона: пишет штамп, если всё совпало.
pub fn finish(root: &Path, start: Option<Start>, strict: bool) {
    let Some(start) = start else {
        println!("check stamp: git state unknown, no stamp written");
        return;
    };
    let now = git(root, &["rev-parse", "HEAD"]);
    let why = if !strict {
        Some("strict mode is off")
    } else if !start.clean || clean(root) != Some(true) {
        Some("working tree is not clean")
    } else if now.as_deref() != Some(start.sha.as_str()) {
        Some("HEAD moved during the run")
    } else if start.remu64.is_none() {
        Some("../remu64 state unknown")
    } else if remu64(root) != start.remu64 {
        Some("../remu64 moved during the run")
    } else {
        None
    };
    if let Some(why) = why {
        println!("check stamp: not written ({why})");
        return;
    }
    let remu = start.remu64.as_deref().unwrap_or_default();
    let text = format!("sha={}\nremu64={remu}\nutc={}\n", start.sha, utc_now());
    let p = path(root);
    match std::fs::create_dir_all(p.parent().expect("target dir"))
        .and_then(|()| std::fs::write(&p, text))
    {
        Ok(()) => println!("check stamp: {} for {}", p.display(), start.sha),
        Err(e) => eprintln!("warning: cannot write {}: {e}", p.display()),
    }
}

/// Прочитанный штамп.
#[derive(Debug, PartialEq, Eq)]
pub struct Stamp {
    pub sha: String,
    /// `../remu64` прогона: sha, с суффиксом `-dirty` при отслеживаемых
    /// правках (как трейлер `Remu64-Source-Commit`).
    pub remu64: String,
    pub utc: String,
}

pub fn parse(text: &str) -> Option<Stamp> {
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('=').map(|v| v.trim().to_owned()))
    };
    let sha = get("sha")?;
    (sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Stamp {
        sha,
        remu64: get("remu64").unwrap_or_default(),
        utc: get("utc").unwrap_or_default(),
    })
}

pub fn read(root: &Path) -> Option<Stamp> {
    parse(&std::fs::read_to_string(path(root)).ok()?)
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let o = Command::new("git").arg("-C").arg(root).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_owned())
}

/// HEAD `../remu64` и `-dirty`, если у него отслеживаемые правки (те же
/// правила, что у проверки зависимости в `publish/deps.rs`).
fn remu64(root: &Path) -> Option<String> {
    let dir = root.join("..").join("remu64");
    let sha = git(&dir, &["rev-parse", "HEAD"])?;
    let dirty = !git(&dir, &["status", "--porcelain", "--untracked-files=no"])?.is_empty();
    Some(if dirty { format!("{sha}-dirty") } else { sha })
}

fn clean(root: &Path) -> Option<bool> {
    git(root, &["status", "--porcelain"]).map(|s| s.is_empty())
}

/// Текущее время UTC, `YYYY-MM-DDTHH:MM:SSZ`.
fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_utc(secs)
}

/// Секунды Unix → ISO-8601 (алгоритм `civil_from_days`, H. Hinnant).
fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_format() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_utc(1_798_761_599), "2026-12-31T23:59:59Z");
    }

    #[test]
    fn stamp_roundtrip_and_rejects_garbage() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let s =
            parse(&format!("sha={sha}\nremu64={sha}-dirty\nutc=2026-12-09T00:00:00Z\n")).unwrap();
        assert_eq!(s.sha, sha);
        assert_eq!(s.remu64, format!("{sha}-dirty"));
        assert_eq!(s.utc, "2026-12-09T00:00:00Z");
        assert!(parse("sha=abc\n").is_none());
        assert!(parse("utc=x\n").is_none());
    }
}
