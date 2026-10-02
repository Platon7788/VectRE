//! Где Ghidra и запуск `analyzeHeadless`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{Context, ensure};

use crate::corpus::repo_root;

// ── где Ghidra ─────────────────────────────────────────────────────────────

/// Скрипт headless внутри установки.
pub(super) fn headless_in(dir: &Path) -> PathBuf {
    let name = if cfg!(windows) { "analyzeHeadless.bat" } else { "analyzeHeadless" };
    dir.join("support").join(name)
}

/// Найти `analyzeHeadless`: явный каталог → переменная окружения → пробы
/// `<root>/ghidra_*_PUBLIC` в порядке убывания имени (новейшая первой).
pub fn find_headless(
    explicit: Option<&Path>,
    env: Option<&str>,
    probe_roots: &[PathBuf],
) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        return Some(headless_in(dir)).filter(|p| p.is_file());
    }
    if let Some(dir) = env.filter(|s| !s.is_empty()) {
        let p = headless_in(Path::new(dir));
        if p.is_file() {
            return Some(p);
        }
    }
    for root in probe_roots {
        let Ok(entries) = fs::read_dir(root) else { continue };
        let mut candidates: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("ghidra_") && n.ends_with("_PUBLIC"))
            })
            .collect();
        candidates.sort();
        for dir in candidates.into_iter().rev() {
            let p = headless_in(&dir);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

pub(super) fn default_probe_roots() -> Vec<PathBuf> {
    if cfg!(windows) { vec![PathBuf::from(r"D:\"), PathBuf::from(r"C:\")] } else { vec![] }
}

// ── запуск ─────────────────────────────────────────────────────────────────

/// Прогнать headless и вернуть путь к JSON. Exe копируется в `<out>/in`
/// один, без PDB (см. шапку модуля); проект Ghidra — в `<out>/proj`,
/// удаляется после прогона (`-deleteProject`).
pub(super) fn run_headless(
    headless: &Path,
    exe: &Path,
    out: &Path,
    limit: u32,
    with_c: bool,
) -> anyhow::Result<PathBuf> {
    let stem = exe.file_stem().and_then(|s| s.to_str()).context("exe name")?;
    let in_dir = out.join("in");
    let proj = out.join("proj");
    fs::create_dir_all(&in_dir)?;
    fs::create_dir_all(&proj)?; // Ghidra требует, чтобы каталог проекта существовал.
    let lone_exe = in_dir.join(exe.file_name().context("exe name")?);
    fs::copy(exe, &lone_exe)
        .with_context(|| format!("copy {} -> {}", exe.display(), lone_exe.display()))?;
    let json = out.join(format!("{stem}.json"));
    let _ = fs::remove_file(&json);
    let script_dir = repo_root().join("xtask").join("ghidra");
    ensure!(
        script_dir.join("ExportFunctions.java").is_file(),
        "{} has no ExportFunctions.java",
        script_dir.display()
    );
    let mut cmd = Command::new(headless);
    cmd.arg(&proj)
        .arg(format!("vectre-{stem}"))
        .arg("-import")
        .arg(&lone_exe)
        .arg("-postScript")
        .arg("ExportFunctions.java")
        .arg(&json)
        .arg(limit.to_string());
    if with_c {
        cmd.arg("c");
    }
    cmd.arg("-scriptPath").arg(&script_dir).arg("-deleteProject");
    println!("ghidra: {}", headless.display());
    println!(
        "        {} -import {} (limit {limit}{})",
        proj.display(),
        lone_exe.display(),
        if with_c { ", c" } else { "" }
    );
    let started = Instant::now();
    let output = cmd.output().with_context(|| headless.display().to_string())?;
    let log = String::from_utf8_lossy(&output.stderr).into_owned()
        + &String::from_utf8_lossy(&output.stdout);
    fs::write(out.join(format!("{stem}.log")), &log)?;
    for line in log.lines().filter(|l| l.contains("ExportFunctions:") || l.contains("SCRIPT ERROR"))
    {
        println!("        {}", line.trim());
    }
    println!("        {:.1} s", started.elapsed().as_secs_f64());
    ensure!(
        output.status.success() && json.is_file(),
        "analyzeHeadless failed (status {}); log: {}",
        output.status,
        out.join(format!("{stem}.log")).display()
    );
    Ok(json)
}
