//! CAS-1: отпечаток кода анализа (`VECTRE_ANALYZER_BUILD`) — часть эпохи
//! кэша анализа (`cache::epoch_of`).
//!
//! Ответ запроса — функция байтов образа **и кода**, который его считает:
//! крейтов анализа VectRE, сторонних крейтов (`Cargo.lock`), компилятора и
//! кода rdex с `remu64` и деманглерами. Последнее — не здесь: с F25 эпоха
//! берёт `rdex::facts::PRODUCER_DIGEST` (rdex хеширует себя, все свои path-
//! зависимости, фичи, `rustc -vV`, цель и флаги компилятора; версии его
//! крейтов с crates.io — в нашем `Cargo.lock`, он здесь). Хеш — по
//! исходникам (`src/**/*.rs`, `Cargo.toml`), а не по бинарю: GUI,
//! `vectre-mcp` и `vectre` одной сборки делят кэш. Аналог `compiler_check`
//! у ccache.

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
    // Порядок обхода не должен влиять на хеш.
    crates.sort_by_key(|d| std::fs::canonicalize(d).unwrap_or_else(|_| d.clone()));
    let mut h = Sha256::new();
    h.update(b"vectre-analyzer-build/3\n");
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
