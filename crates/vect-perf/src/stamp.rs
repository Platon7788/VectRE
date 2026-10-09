//! Коммит сборки для build-скрипта бинаря: `vect_perf::stamp::emit()` в
//! `build.rs` ставит `VECTRE_COMMIT` (короткий хеш `HEAD`) и следит за
//! `HEAD` и ссылкой ветки — новый коммит пересобирает только этот пакет.
//! Читает файлы `.git` сам, без `git` в `PATH`; вне репозитория переменной
//! нет, и отчёт пишет `build=unknown`.
//!
//! Незакоммиченные правки не видны: следить за каждым файлом дерева значило
//! бы пересобирать бинарь на каждое сохранение.

use std::path::{Path, PathBuf};

/// Длина короткого хеша (как у `git log --oneline`).
pub const SHORT: usize = 7;

/// Вызвать из `build.rs`.
///
/// MCP-2: кроме коммита — отпечаток исходников (`VECTRE_SOURCE`: FNV-1a 64
/// по путям и байтам `*.rs` / `*.toml` под `crates/`, корневым
/// `Cargo.toml` и `Cargo.lock`) и «грязное» ли дерево (`VECTRE_DIRTY`:
/// `1` / `0` по `git status --porcelain` тех же путей; `git` нет —
/// переменной нет, `server_info` скажет `unknown`). За `crates/` и обоими
/// файлами build-скрипт следит: правка исходника перезапускает его — бинарь
/// и так пересобирается, потому что зависит от этих крейтов.
pub fn emit() {
    let Some(dir) = std::env::var_os("CARGO_MANIFEST_DIR") else { return };
    let Some(found) = resolve(Path::new(&dir)) else { return };
    for path in &found.watch {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    if let Some(commit) = found.commit {
        println!("cargo:rustc-env=VECTRE_COMMIT={commit}");
    }
    let Some(root) = Path::new(&dir).ancestors().find(|d| d.join(".git").exists()) else {
        return;
    };
    for watched in ["crates", "Cargo.toml", "Cargo.lock"] {
        println!("cargo:rerun-if-changed={}", root.join(watched).display());
    }
    println!("cargo:rustc-env=VECTRE_SOURCE={:016x}", source_fingerprint(root));
    if let Some(dirty) = dirty_tree(root) {
        println!("cargo:rustc-env=VECTRE_DIRTY={}", u8::from(dirty));
    }
}

/// FNV-1a 64 по отсортированным относительным путям и байтам исходников
/// воркспейса `root` (см. [`emit`]). Не криптография: два дерева с одним
/// коммитом различаются, одно и то же дерево даёт одно число.
#[must_use]
pub fn source_fingerprint(root: &Path) -> u64 {
    let mut files = Vec::new();
    collect_sources(&root.join("crates"), &mut files);
    for f in ["Cargo.toml", "Cargo.lock"] {
        files.push(root.join(f));
    }
    files.sort();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for f in files {
        let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy().replace('\\', "/");
        eat(rel.as_bytes());
        eat(&[0]);
        // Перевод строки не в счёт: `core.autocrlf` не делает дерево другим.
        let bytes: Vec<u8> =
            std::fs::read(&f).unwrap_or_default().into_iter().filter(|&b| b != b'\r').collect();
        eat(&bytes);
        eat(&[0]);
    }
    h
}

fn collect_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if e.file_name() != "target" {
                collect_sources(&p, out);
            }
        } else if p.extension().is_some_and(|x| x == "rs" || x == "toml") {
            out.push(p);
        }
    }
}

/// Есть ли незакоммиченные правки (и новые файлы) под `crates/`, в
/// `Cargo.toml`, `Cargo.lock`; `None` — `git` не ответил.
#[must_use]
pub fn dirty_tree(root: &Path) -> Option<bool> {
    let out = std::process::Command::new("git")
        .args(["status", "--porcelain", "--", "crates", "Cargo.toml", "Cargo.lock"])
        .current_dir(root)
        .output()
        .ok()?;
    out.status.success().then(|| !out.stdout.iter().all(u8::is_ascii_whitespace))
}

/// Что нашлось в `.git`: коммит и файлы, за которыми следить.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub commit: Option<String>,
    pub watch: Vec<PathBuf>,
}

/// Найти `.git` вверх от `start` и прочитать коммит `HEAD`.
#[must_use]
pub fn resolve(start: &Path) -> Option<Found> {
    let dot_git = start.ancestors().map(|d| d.join(".git")).find(|p| p.exists())?;
    // Рабочая копия `git worktree`: `.git` — файл `gitdir: <путь>`; ссылки
    // веток — в общем каталоге (`commondir`).
    let git_dir = if dot_git.is_file() {
        let text = std::fs::read_to_string(&dot_git).ok()?;
        let rel = text.trim().strip_prefix("gitdir:")?.trim();
        dot_git.parent()?.join(rel)
    } else {
        dot_git
    };
    let common = std::fs::read_to_string(git_dir.join("commondir"))
        .ok()
        .map_or_else(|| git_dir.clone(), |c| git_dir.join(c.trim()));
    let head_path = git_dir.join("HEAD");
    let head = std::fs::read_to_string(&head_path).ok()?;
    let mut found = Found { commit: None, watch: vec![head_path] };
    let head = head.trim();
    let full = match head.strip_prefix("ref:") {
        Some(name) => {
            let name = name.trim();
            let loose = common.join(name);
            let packed = common.join("packed-refs");
            if loose.is_file() {
                found.watch.push(loose.clone());
            } else if let Some(parent) = loose.parent().filter(|p| p.is_dir()) {
                // Ветка только в `packed-refs`: первый коммит создаст файл
                // ссылки — следим за каталогом, где он появится.
                found.watch.push(parent.to_path_buf());
            }
            if packed.is_file() {
                found.watch.push(packed.clone());
            }
            std::fs::read_to_string(&loose)
                .ok()
                .map(|s| s.trim().to_owned())
                .or_else(|| packed_ref(&packed, name))
        }
        None => Some(head.to_owned()),
    };
    found.commit = full.filter(|h| is_hash(h)).map(|h| h[..SHORT].to_owned());
    Some(found)
}

fn packed_ref(packed: &Path, name: &str) -> Option<String> {
    let text = std::fs::read_to_string(packed).ok()?;
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.starts_with('^'))
        .find_map(|l| l.split_once(' ').filter(|(_, r)| *r == name).map(|(h, _)| h.to_owned()))
}

fn is_hash(h: &str) -> bool {
    h.len() >= SHORT && h.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vect-perf-stamp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    const HASH: &str = "1d743bd0123456789abcdef0123456789abcdef0";

    #[test]
    fn a_loose_branch_ref_gives_the_short_hash_and_is_watched() {
        let root = temp("loose");
        let git = root.join(".git");
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/stage-log1\n").unwrap();
        std::fs::write(git.join("refs/heads/stage-log1"), format!("{HASH}\n")).unwrap();
        let crate_dir = root.join("crates/x");
        std::fs::create_dir_all(&crate_dir).unwrap();
        let f = resolve(&crate_dir).expect("found");
        assert_eq!(f.commit.as_deref(), Some("1d743bd"));
        assert_eq!(f.watch, [git.join("HEAD"), git.join("refs/heads/stage-log1")]);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_packed_ref_and_a_detached_head_resolve_too() {
        let root = temp("packed");
        let git = root.join(".git");
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/master\n").unwrap();
        std::fs::write(
            git.join("packed-refs"),
            format!("# pack-refs with: peeled\n{HASH} refs/heads/master\n^{HASH}\n"),
        )
        .unwrap();
        let f = resolve(&root).expect("found");
        assert_eq!(f.commit.as_deref(), Some("1d743bd"));
        assert!(f.watch.contains(&git.join("refs/heads")), "{:?}", f.watch);
        assert!(f.watch.contains(&git.join("packed-refs")), "{:?}", f.watch);
        std::fs::write(git.join("HEAD"), format!("{HASH}\n")).unwrap();
        assert_eq!(resolve(&root).expect("found").commit.as_deref(), Some("1d743bd"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn this_repository_has_a_commit() {
        // Сам воркспейс — git-репозиторий (при сборке из архива теста нечего
        // проверять).
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        if let Some(f) = resolve(here) {
            let c = f.commit.expect("HEAD resolves");
            assert_eq!(c.len(), SHORT);
        }
    }

    /// MCP-2: отпечаток меняется с байтами и с путём, не меняется от `\r`
    /// и от `target/`.
    #[test]
    fn the_source_fingerprint_follows_bytes_and_paths_only() {
        let root = temp("fp");
        std::fs::create_dir_all(root.join("crates/a/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/a/target")).unwrap();
        std::fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(root.join("crates/a/src/lib.rs"), "fn a() {}\n").unwrap();
        let first = source_fingerprint(&root);
        std::fs::write(root.join("crates/a/src/lib.rs"), "fn a() {}\r\n").unwrap();
        std::fs::write(root.join("crates/a/target/x.rs"), "junk").unwrap();
        std::fs::write(root.join("crates/a/src/notes.md"), "not a source").unwrap();
        assert_eq!(source_fingerprint(&root), first);
        std::fs::write(root.join("crates/a/src/lib.rs"), "fn b() {}\n").unwrap();
        let second = source_fingerprint(&root);
        assert_ne!(second, first);
        std::fs::rename(root.join("crates/a/src/lib.rs"), root.join("crates/a/src/main.rs"))
            .unwrap();
        assert_ne!(source_fingerprint(&root), second);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_build_label_says_dirty_with_the_fingerprint() {
        let b = crate::BuildInfo::new("0.1.0", Some("1d743bd"), false);
        assert_eq!(b.label(), "1d743bd");
        let clean = b.clone().with_source(Some("0123456789abcdef"), Some("0"));
        assert_eq!(clean.label(), "1d743bd");
        let dirty = b.clone().with_source(Some("0123456789abcdef"), Some("1"));
        assert_eq!(dirty.label(), "1d743bd+dirty.01234567");
        let unknown = b.with_source(Some("0123456789abcdef"), None);
        assert_eq!(unknown.label(), "1d743bd+src.01234567");
    }
}
