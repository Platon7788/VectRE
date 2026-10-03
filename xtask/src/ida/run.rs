//! Где IDA и запуск экспорта: IDAPython-скрипт `xtask/ida/export_ida.py`
//! через idalib в обычном процессе Python (IDAPython в самой IDA не нужен).
//!
//! База IDA владельца никогда не открывается на месте: `.i64`/`.idb`
//! копируется в рабочий каталог, открывается копия и закрывается без
//! сохранения; бинарь копируется туда же один (без PDB рядом — сверяется
//! обнаружение, а не чтение символов, как у `compare-ghidra`). Свой
//! `IDAUSR` на прогон: путь к IDA для idalib, PDB только локально
//! (`PDB_NETWORK = 0`) — пользовательские настройки IDA не трогаются.
//! Рабочий каталог удаляется после прогона. Ход прогона — в stderr: stdout
//! команды — только отчёт (`--json` остаётся чистым JSON).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{Context, ensure};

use crate::corpus::repo_root;

/// Каталог установки IDA, если в нём есть idalib для Python.
fn ida_dir_ok(dir: &Path) -> bool {
    dir.join("idalib").join("python").join("idapro").join("__init__.py").is_file()
}

/// Найти IDA: `--idat <idat.exe | каталог>` → `IDADIR` → пробы
/// `<root>/IDA*` (по убыванию имени — новейшая первой).
pub fn find_ida(explicit: Option<&Path>, env: Option<&str>, roots: &[PathBuf]) -> Option<PathBuf> {
    if let Some(p) = explicit {
        let dir = if p.is_file() { p.parent()?.to_path_buf() } else { p.to_path_buf() };
        return ida_dir_ok(&dir).then_some(dir);
    }
    if let Some(d) = env.filter(|s| !s.is_empty()).map(PathBuf::from)
        && ida_dir_ok(&d)
    {
        return Some(d);
    }
    for root in roots {
        let Ok(entries) = fs::read_dir(root) else { continue };
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.to_ascii_uppercase().starts_with("IDA"))
            })
            .collect();
        dirs.sort();
        if let Some(d) = dirs.into_iter().rev().find(|d| ida_dir_ok(d)) {
            return Some(d);
        }
    }
    None
}

pub fn default_roots() -> Vec<PathBuf> {
    if cfg!(windows) {
        vec![PathBuf::from(r"D:\"), PathBuf::from(r"C:\"), PathBuf::from(r"C:\Program Files")]
    } else {
        vec![]
    }
}

/// База IDA (`.i64`/`.idb`), а не бинарь.
pub fn is_database(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("i64") || e.eq_ignore_ascii_case("idb"))
}

/// Прогнать экспорт и вернуть путь к JSONL в `out`.
pub fn run_export(ida: &Path, python: &str, input: &Path, out: &Path) -> anyhow::Result<PathBuf> {
    let name = input.file_name().context("input name")?.to_owned();
    let stem = input.file_stem().and_then(|s| s.to_str()).context("input name")?.to_owned();
    let work = out.join(format!("work-{stem}"));
    let _ = fs::remove_dir_all(&work);
    let (idausr, db, tmp) = (work.join("idausr"), work.join("db"), work.join("tmp"));
    for d in [idausr.join("cfg"), db.clone(), tmp.clone()] {
        fs::create_dir_all(&d).with_context(|| d.display().to_string())?;
    }
    let config = serde_json::json!({ "Paths": { "ida-install-dir": ida.to_string_lossy() } });
    fs::write(idausr.join("ida-config.json"), config.to_string())?;
    fs::write(idausr.join("cfg").join("pdb.cfg"), "PDB_NETWORK = 0\n")?;
    let copy = db.join(&name);
    fs::copy(input, &copy)
        .with_context(|| format!("copy {} -> {}", input.display(), copy.display()))?;
    let json = out.join(format!("{stem}.ida.jsonl"));
    let _ = fs::remove_file(&json);
    let script = repo_root().join("xtask").join("ida").join("export_ida.py");
    ensure!(script.is_file(), "{} is missing", script.display());
    let mut cmd = Command::new(python);
    cmd.arg(&script).arg(&copy).arg(&json);
    if !is_database(input) {
        cmd.arg("--new-db").arg(db.join(format!("{stem}-new")));
    }
    cmd.env("IDAUSR", &idausr)
        .env("VECTRE_IDA_DIR", ida)
        .env("_NT_SYMBOL_PATH", "")
        .env("TMP", &tmp)
        .env("TEMP", &tmp);
    eprintln!("ida: {} (idalib via {python}) on a copy of {}", ida.display(), input.display());
    let started = Instant::now();
    let output = cmd.output().with_context(|| format!("run {python}"))?;
    let log = out.join(format!("{stem}.ida.log"));
    let text = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    fs::write(&log, &text)?;
    for line in text.lines().filter(|l| l.starts_with("export_ida:")) {
        eprintln!("     {line}");
    }
    eprintln!("     {:.1} s", started.elapsed().as_secs_f64());
    let removed = fs::remove_dir_all(&work);
    ensure!(
        output.status.success() && json.is_file(),
        "IDA export failed (status {}); log: {}",
        output.status,
        log.display()
    );
    removed.with_context(|| format!("remove the database copy {}", work.display()))?;
    Ok(json)
}

/// Наш листинг для сверки имён: `#[ignore]`-тест `vect-ui`, который строит
/// чанки листинга, как GUI, и пишет `OurLine` в JSONL.
pub fn run_listing_dump(binary: &Path, out: &Path) -> anyhow::Result<PathBuf> {
    let stem = binary.file_stem().and_then(|s| s.to_str()).context("binary name")?;
    let dump = out.join(format!("{stem}.listing.jsonl"));
    let _ = fs::remove_file(&dump);
    eprintln!(
        "listing: cargo test -p vect-ui --release ida_listing_dump (VectRE listing as the GUI builds it)"
    );
    let started = Instant::now();
    let status = Command::new("cargo")
        .current_dir(repo_root())
        .args(["test", "-p", "vect-ui", "--release", "--lib", "ida_listing_dump"])
        .args(["--", "--ignored", "--nocapture"])
        .env("VECTRE_IDA_LISTING", binary)
        .env("VECTRE_IDA_LISTING_OUT", &dump)
        // Вывод теста — в stderr: stdout команды — отчёт (`--json`).
        .stdout(std::io::stderr())
        .status()
        .context("run cargo test -p vect-ui")?;
    eprintln!("     {:.1} s", started.elapsed().as_secs_f64());
    ensure!(status.success() && dump.is_file(), "listing dump failed ({status})");
    Ok(dump)
}
