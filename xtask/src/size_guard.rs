//! SPLIT-0: сторож правила «каждый `.rs` — не больше 1000 строк».
//!
//! Правило владельца (2026-10-02): после SPLIT ни один `.rs` в VectRE не
//! длиннее [`LIMIT`] строк; цель — 700. Сторож считает все `*.rs` под
//! `crates/` и `xtask/` (кроме каталогов `target` и скрытых): `src/`,
//! `tests/`, `benches/`, `examples/`, `build.rs`, фаззинг
//! `crates/vect-image/fuzz`. Строки — `str::lines().count()`, считается всё:
//! доки, комментарии, пустые строки, тесты.
//!
//! Файлы, которые были длиннее предела до SPLIT, перечислены в храповике
//! `xtask/size_allow.txt` (`путь максимум`) с точным текущим размером. Список
//! только сокращается: файл из списка не растёт ни на строку, похудевший —
//! понижает свой максимум (`cargo xtask size --tighten`), ставший ≤ 1000 —
//! уходит из списка. Новых записей нет: новый файл > 1000 — только делить.
//!
//! Второе правило — `#[path]` (P7 плана SPLIT): в коде крейта он разрешён,
//! только если путь выходит за каталог крейта (общая фикстура другого
//! крейта); в `tests/` — любой (общие помощники `tests/common/`). Старые
//! случаи внутри крейта — в [`PATH_GRANDFATHERED`], его опустошает SPLIT-1.
//!
//! План и принципы: `docs/superpowers/plans/2026-10-02-split.md`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use anyhow::{Context, bail};

use crate::corpus::repo_root;

/// Предел строк одного `.rs`.
pub const LIMIT: usize = 1000;

/// С этого размера `cargo xtask size` предупреждает: файл пора делить в
/// том же батче, который его растит.
const WARN_FROM: usize = 900;

/// Храповик — путь от корня репозитория.
const ALLOW_FILE: &str = "xtask/size_allow.txt";

/// Где лежит план — в текст ошибки.
const PLAN: &str = "docs/superpowers/plans/2026-10-02-split.md";

/// `#[path]` внутри крейта, которые были до сторожа: `(файл, путь)`. SPLIT-1
/// превращает их в обычные `mod` и опустошает список; новых сюда не
/// добавлять. Запись, которой больше нет в дереве, — ошибка (список только
/// сокращается).
const PATH_GRANDFATHERED: &[(&str, &str)] = &[
    ("crates/vect-decomp/src/out_of_ssa.rs", "out_of_ssa_tests.rs"),
    ("crates/vect-ui/src/app.rs", "app_agent.rs"),
    ("crates/vect-ui/src/app.rs", "app_autoanalyze_memory.rs"),
    ("crates/vect-ui/src/app.rs", "app_cpu_cost.rs"),
    ("crates/vect-ui/src/app.rs", "app_frame_cost.rs"),
    ("crates/vect-ui/src/app.rs", "app_live_seeds_test.rs"),
    ("crates/vect-ui/src/app.rs", "app_panes_test.rs"),
];

/// Нарушение правила размера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// Файла нет в храповике, и он длиннее предела.
    Unlisted { path: String, lines: usize },
    /// Файл из храповика вырос выше своего максимума.
    Grew { path: String, lines: usize, cap: usize },
    /// Файл из храповика похудел: максимум надо понизить.
    Tighten { path: String, lines: usize, cap: usize },
    /// Файл из храповика уже не длиннее предела: запись убрать.
    Remove { path: String, lines: usize },
    /// Запись храповика о файле, которого нет.
    Stale { path: String },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unlisted { path, lines } => write!(
                f,
                "{path}: {lines} lines > {LIMIT} — split it by topic (target ≤ 700; {PLAN})"
            ),
            Self::Grew { path, lines, cap } => write!(
                f,
                "{path}: {lines} lines grew past its cap {cap} in {ALLOW_FILE} — split it \
                 (the cap never rises; {PLAN})"
            ),
            Self::Tighten { path, lines, cap } => write!(
                f,
                "{path}: {lines} lines < cap {cap} — tighten: `cargo xtask size --tighten`"
            ),
            Self::Remove { path, lines } => write!(
                f,
                "{path}: {lines} lines ≤ {LIMIT} — remove it from {ALLOW_FILE} \
                 (`cargo xtask size --tighten`)"
            ),
            Self::Stale { path } => write!(
                f,
                "{path}: no such file — stale entry in {ALLOW_FILE} \
                 (`cargo xtask size --tighten`)"
            ),
        }
    }
}

/// Сверка размеров с храповиком: `files` — `(путь, строк)`, `allow` — путь →
/// максимум. Порядок вывода — по пути.
pub fn check(files: &[(String, usize)], allow: &BTreeMap<String, usize>) -> Vec<Violation> {
    let sizes: BTreeMap<&str, usize> = files.iter().map(|(p, n)| (p.as_str(), *n)).collect();
    let mut out = Vec::new();
    for (&path, &lines) in &sizes {
        if lines > LIMIT && !allow.contains_key(path) {
            out.push(Violation::Unlisted { path: path.to_owned(), lines });
        }
    }
    for (path, &cap) in allow {
        let path = path.clone();
        out.push(match sizes.get(path.as_str()) {
            None => Violation::Stale { path },
            Some(&lines) if lines <= LIMIT => Violation::Remove { path, lines },
            Some(&lines) if lines > cap => Violation::Grew { path, lines, cap },
            Some(&lines) if lines < cap => Violation::Tighten { path, lines, cap },
            Some(_) => continue,
        });
    }
    out.sort_by(|a, b| key(a).cmp(key(b)));
    out
}

fn key(v: &Violation) -> &str {
    match v {
        Violation::Unlisted { path, .. }
        | Violation::Grew { path, .. }
        | Violation::Tighten { path, .. }
        | Violation::Remove { path, .. }
        | Violation::Stale { path } => path,
    }
}

/// Разбор храповика: `путь максимум` на строку, `#` — комментарий до конца
/// строки, пустые строки пропускаются. Повтор пути — ошибка.
pub fn parse_allow(text: &str) -> Result<BTreeMap<String, usize>, String> {
    let mut out = BTreeMap::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(path), Some(cap), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(format!("{ALLOW_FILE}:{}: expected `<path> <max>`, got {raw:?}", i + 1));
        };
        let cap: usize =
            cap.parse().map_err(|e| format!("{ALLOW_FILE}:{}: max {cap:?}: {e}", i + 1))?;
        if out.insert(path.to_owned(), cap).is_some() {
            return Err(format!("{ALLOW_FILE}:{}: duplicate path {path}", i + 1));
        }
    }
    Ok(out)
}

/// Текст храповика: шапка и записи по убыванию размера.
fn render_allow(allow: &BTreeMap<String, usize>) -> String {
    let mut rows: Vec<(&String, &usize)> = allow.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let mut out = String::from(
        "# SPLIT храповик: файлы .rs длиннее 1000 строк, существовавшие до сторожа\n\
         # (xtask/src/size_guard.rs). Максимум = точный размер; список только\n\
         # сокращается (`cargo xtask size --tighten`), новых записей нет — новый\n\
         # файл > 1000 строк делится. План: docs/superpowers/plans/2026-10-02-split.md\n",
    );
    for (path, cap) in rows {
        out.push_str(&format!("{path} {cap}\n"));
    }
    out
}

/// Все `*.rs` под `crates/` и `xtask/` корня `root`: `(путь с '/', строк)`,
/// по пути. Каталоги `target` и скрытые пропускаются.
pub fn rust_files(root: &Path) -> anyhow::Result<Vec<(String, usize)>> {
    let mut out = Vec::new();
    for top in ["crates", "xtask"] {
        walk(root, &root.join(top), &mut out)?;
    }
    out.sort();
    Ok(out)
}

/// `.rs` под `dir` рекурсивно (без каталогов `target` и скрытых) в `out`:
/// `(путь от root с '/', строк)`. Тот же обход берёт `split-verify`.
pub(crate) fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, usize)>) -> anyhow::Result<()> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Ok(()) };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if entry.file_type()?.is_dir() {
            if name != "target" && !name.starts_with('.') {
                walk(root, &path, out)?;
            }
        } else if name.ends_with(".rs") {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("read {}", path.display()))?;
            out.push((rel(root, &path), text.lines().count()));
        }
    }
    Ok(())
}

/// Путь от корня с `/` как разделителем.
fn rel(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// `#[path = "…"]` в тексте файла `file` (путь от корня), нарушающие P7:
/// `(строка, путь)`. Файл под каталогом `tests` — любой путь законен; иначе
/// законен только путь, выходящий за каталог крейта (общая фикстура другого
/// крейта). Каталог крейта — всё до последнего `src`/`tests`/`benches`/
/// `examples`/`fuzz_targets`; путь отсчитывается от каталога файла (внутри
/// inline-`mod` Rust берёт каталог глубже — для вопроса «вышел ли за крейт»
/// это не важно).
pub fn path_violations(file: &str, text: &str) -> Vec<(usize, String)> {
    let parts: Vec<&str> = file.split('/').collect();
    let dirs = &parts[..parts.len().saturating_sub(1)];
    if dirs.contains(&"tests") {
        return Vec::new();
    }
    let crate_len = dirs
        .iter()
        .rposition(|d| matches!(*d, "src" | "benches" | "examples" | "fuzz_targets"))
        .unwrap_or(dirs.len());
    let crate_dir = &dirs[..crate_len];
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let Some(target) = path_attr(line) else { continue };
        let mut at: Vec<&str> = dirs.to_vec();
        for seg in target.split(['/', '\\']) {
            match seg {
                "" | "." => {}
                ".." => {
                    at.pop();
                }
                s => at.push(s),
            }
        }
        if at.starts_with(crate_dir) {
            out.push((i + 1, target.to_owned()));
        }
    }
    out
}

/// Путь из строки `#[path = "…"]` (только сам атрибут в начале строки).
fn path_attr(line: &str) -> Option<&str> {
    let rest = line.trim_start().strip_prefix("#[path")?.trim_start();
    let rest = rest.strip_prefix('=')?.trim_start().strip_prefix('"')?;
    let end = rest.find('"')?;
    rest[end + 1..].trim_start().starts_with(']').then(|| &rest[..end])
}

/// Нарушения `#[path]` во всём дереве, кроме [`PATH_GRANDFATHERED`], и
/// записи этого списка, которых в дереве больше нет.
fn path_check(root: &Path, files: &[(String, usize)]) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = Vec::new();
    for (file, _) in files {
        let text = std::fs::read_to_string(root.join(file))?;
        for (line, target) in path_violations(file, &text) {
            if PATH_GRANDFATHERED.contains(&(file.as_str(), target.as_str())) {
                seen.push((file.clone(), target));
            } else {
                out.push(format!(
                    "{file}:{line}: #[path = {target:?}] inside the crate — use a plain `mod` \
                     in the module's directory (P7, {PLAN})"
                ));
            }
        }
    }
    for (file, target) in PATH_GRANDFATHERED {
        if !seen.iter().any(|(f, t)| f == file && t == target) {
            out.push(format!(
                "{file}: #[path = {target:?}] is gone — remove it from PATH_GRANDFATHERED \
                 (xtask/src/size_guard.rs)"
            ));
        }
    }
    Ok(out)
}

fn read_allow(root: &Path) -> anyhow::Result<BTreeMap<String, usize>> {
    let text = std::fs::read_to_string(root.join(ALLOW_FILE))
        .with_context(|| format!("read {ALLOW_FILE}"))?;
    parse_allow(&text).map_err(anyhow::Error::msg)
}

/// `cargo xtask size [--tighten]`: топ-20, файлы ≥ [`WARN_FROM`] —
/// предупреждением, нарушения — ошибкой. `--tighten` переписывает храповик
/// только вниз: понижает максимумы, убирает записи ≤ [`LIMIT`] и
/// отсутствующих; новых не добавляет.
pub fn size(args: &[String]) -> anyhow::Result<()> {
    let tighten = match args {
        [] => false,
        [a] if a == "--tighten" => true,
        _ => bail!("usage: cargo xtask size [--tighten]"),
    };
    let root = repo_root();
    let files = rust_files(&root)?;
    let mut allow = read_allow(&root)?;
    if tighten {
        let mut changed = 0;
        for v in check(&files, &allow) {
            match v {
                Violation::Tighten { path, lines, .. } => {
                    allow.insert(path, lines);
                    changed += 1;
                }
                Violation::Remove { path, .. } | Violation::Stale { path } => {
                    allow.remove(&path);
                    changed += 1;
                }
                Violation::Unlisted { .. } | Violation::Grew { .. } => {}
            }
        }
        std::fs::write(root.join(ALLOW_FILE), render_allow(&allow))?;
        println!("{ALLOW_FILE}: {changed} entr(ies) tightened or removed");
    }

    let total: usize = files.iter().map(|f| f.1).sum();
    let mut by_size: Vec<&(String, usize)> = files.iter().collect();
    by_size.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    println!(
        "{} .rs files, {total} lines; {} over {LIMIT}; {} entries in {ALLOW_FILE}",
        files.len(),
        files.iter().filter(|f| f.1 > LIMIT).count(),
        allow.len()
    );
    println!("\ntop 20:");
    for (path, lines) in by_size.iter().take(20) {
        let cap = allow.get(path).map(|c| format!("  (cap {c})")).unwrap_or_default();
        println!("  {lines:>6}  {path}{cap}");
    }
    let near: Vec<_> = by_size.iter().filter(|f| (WARN_FROM..=LIMIT).contains(&f.1)).collect();
    if !near.is_empty() {
        println!(
            "\nwarning: {} file(s) at {WARN_FROM}..={LIMIT} lines — split them in the batch that grows them:",
            near.len()
        );
        for (path, lines) in near {
            println!("  {lines:>6}  {path}");
        }
    }

    let mut errors: Vec<String> = check(&files, &allow).iter().map(ToString::to_string).collect();
    errors.extend(path_check(&root, &files)?);
    if !errors.is_empty() {
        println!();
        for e in &errors {
            eprintln!("error: {e}");
        }
        bail!("{} size guard error(s)", errors.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
