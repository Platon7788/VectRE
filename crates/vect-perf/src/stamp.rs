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
pub fn emit() {
    let Some(dir) = std::env::var_os("CARGO_MANIFEST_DIR") else { return };
    let Some(found) = resolve(Path::new(&dir)) else { return };
    for path in &found.watch {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    if let Some(commit) = found.commit {
        println!("cargo:rustc-env=VECTRE_COMMIT={commit}");
    }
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
}
