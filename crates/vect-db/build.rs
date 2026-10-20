//! CAS-1: отпечаток кода анализа (`VECTRE_ANALYZER_BUILD`) — часть эпохи
//! кэша анализа (`cache::epoch_of`).
//!
//! Ответ запроса — функция байтов образа **и кода**, который его считает:
//! крейтов анализа VectRE, живых path-зависимостей `rdex` и `remu64` (их
//! правка меняет ответ без смены каких-либо версий), сторонних крейтов
//! (`Cargo.lock`) и компилятора. Хеш — по исходникам (`src/**/*.rs`,
//! `Cargo.toml`), а не по бинарю: GUI, `vectre-mcp` и `vectre` одной сборки
//! делят кэш. Аналог `compiler_check` у ccache.

use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

/// Крейты воркспейса, чей код решает ответ продуктов кэша.
const OURS: &[&str] = &[
    "vect-analysis",
    "vect-lift",
    "vect-ir",
    "vect-disasm",
    "vect-decomp",
    "vect-deobf",
    "vect-types",
    "vect-image",
    "vect-symbols",
    "vect-vir-interp",
    "vect-db",
];

/// Соседние репозитории (путь — как в `[workspace.dependencies]`). К ним —
/// их path-зависимости по `Cargo.toml` (CAS-1b: деманглеры
/// `vendor/undname`, `vendor/cpp_demangle`, от которых зависят имена).
/// Временная мера: когда выйдет `rdex::facts::PRODUCER_DIGEST` (FACTS 25,
/// хеш rdex по всем его path-зависимостям, фичам и rustc), эпоха берёт его,
/// а здесь остаются только крейты VectRE.
const SIBLINGS: &[&str] = &["../remu64/rdex", "../remu64/remu64"];

/// Каталоги path-зависимостей манифеста `dir/Cargo.toml` (строки
/// `path = "../…"`; пути целей `[[bin]]`/`[[bench]]` — внутри крейта, без `..`).
fn path_deps(dir: &Path) -> Vec<PathBuf> {
    let Ok(text) = std::fs::read_to_string(dir.join("Cargo.toml")) else { return Vec::new() };
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(at) = line.find("path") else { continue };
        let rest = line[at + 4..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else { continue };
        let Some(rest) = rest.trim_start().strip_prefix('"') else { continue };
        let Some(end) = rest.find('"') else { continue };
        let p = &rest[..end];
        if p.starts_with("..") && dir.join(p).join("Cargo.toml").is_file() {
            out.push(dir.join(p));
        }
    }
    out
}

/// `roots` и все их path-зависимости, транзитивно, без повторов.
fn with_path_deps(roots: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut stack = roots;
    while let Some(d) = stack.pop() {
        let key = std::fs::canonicalize(&d).unwrap_or_else(|_| d.clone());
        if seen.iter().any(|s| std::fs::canonicalize(s).unwrap_or_else(|_| s.clone()) == key) {
            continue;
        }
        stack.extend(path_deps(&d));
        seen.push(d);
    }
    seen
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => files(&p, out),
            Ok(_) if p.extension().is_some_and(|x| x == "rs") => out.push(p),
            _ => {}
        }
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let workspace = manifest.join("../..");
    let mut crates: Vec<PathBuf> = OURS.iter().map(|c| workspace.join("crates").join(c)).collect();
    crates.extend(with_path_deps(SIBLINGS.iter().map(|s| workspace.join(s)).collect()));
    // Порядок обхода не должен влиять на хеш.
    crates.sort_by_key(|d| std::fs::canonicalize(d).unwrap_or_else(|_| d.clone()));
    let mut h = Sha256::new();
    h.update(b"vectre-analyzer-build/2\n");
    for dir in &crates {
        let src = dir.join("src");
        let toml = dir.join("Cargo.toml");
        println!("cargo:rerun-if-changed={}", src.display());
        println!("cargo:rerun-if-changed={}", toml.display());
        let mut list = Vec::new();
        files(&src, &mut list);
        list.push(toml);
        list.sort();
        for f in list {
            let Ok(bytes) = std::fs::read(&f) else { continue };
            let rel = f.strip_prefix(&workspace).unwrap_or(&f);
            h.update(rel.to_string_lossy().replace('\\', "/").as_bytes());
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(&bytes);
        }
    }
    let lock = workspace.join("Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock.display());
    if let Ok(bytes) = std::fs::read(&lock) {
        h.update(b"Cargo.lock");
        h.update(&bytes);
    }
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    if let Ok(out) = std::process::Command::new(rustc).arg("-vV").output() {
        h.update(&out.stdout);
    }
    let target = std::env::var("TARGET").unwrap_or_default();
    h.update(target.as_bytes());
    let digest: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    println!("cargo:rustc-env=VECTRE_ANALYZER_BUILD={digest}");
}
