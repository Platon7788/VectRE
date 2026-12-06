use super::{fingerprint, fingerprint_subtree};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn repo() -> PathBuf {
    let temp = std::env::temp_dir();
    assert!(matches!(temp.components().next(), Some(std::path::Component::Prefix(p))
        if matches!(p.kind(), std::path::Prefix::Disk(b'D' | b'E') | std::path::Prefix::VerbatimDisk(b'D' | b'E'))));
    let base = temp.join(format!(
        "diff1-provenance-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&base).unwrap();
    git(&base, &["init", "-q"]);
    base
}

fn git(root: &Path, args: &[&str]) {
    let run = Command::new("git")
        .env("LC_ALL", "C")
        .env("LANG", "C.UTF-8")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
}

#[test]
fn ordinary_live_worktree_bytes_and_untracked_relevant_inputs_are_bound() {
    let root = repo();
    fs::create_dir(root.join("ipc")).unwrap();
    fs::create_dir(root.join("outside")).unwrap();
    fs::write(root.join(".gitignore"), b"*.tmp\n").unwrap();
    fs::write(root.join("ipc/file.c"), b"first").unwrap();
    git(&root, &["add", ".", "--"]);
    let a = fingerprint(&root).unwrap();
    let ipc = fingerprint_subtree(&root, Path::new("ipc")).unwrap();
    fs::write(root.join("outside/new.c"), b"untracked").unwrap();
    assert_ne!(a, fingerprint(&root).unwrap());
    assert_eq!(ipc, fingerprint_subtree(&root, Path::new("ipc")).unwrap());
    fs::write(root.join("ipc/ignored.tmp"), b"noise").unwrap();
    assert_eq!(ipc, fingerprint_subtree(&root, Path::new("ipc")).unwrap());
    fs::write(root.join("ipc/file.c"), b"edited").unwrap();
    let b = fingerprint_subtree(&root, Path::new("ipc")).unwrap();
    assert_ne!(ipc, b);
    assert_eq!(b, fingerprint_subtree(&root, Path::new("ipc")).unwrap());
    fs::write(root.join("ipc/file.c"), b"").unwrap();
    let empty = fingerprint_subtree(&root, Path::new("ipc")).unwrap();
    fs::remove_file(root.join("ipc/file.c")).unwrap();
    assert_ne!(empty, fingerprint_subtree(&root, Path::new("ipc")).unwrap());
    assert!(fingerprint_subtree(&root, Path::new("ipc/../outside")).is_err());
    assert!(fingerprint_subtree(&root, Path::new("ipc:file")).is_err());
}

fn junction(link: &Path, external: &Path) {
    let cmd = std::env::var_os("ComSpec").unwrap();
    let run = Command::new(cmd)
        .env("LC_ALL", "C")
        .env("LANG", "C.UTF-8")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(link)
        .arg(external)
        .output()
        .unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
}

#[test]
fn a_junction_cannot_supply_tracked_or_untracked_bytes() {
    let root = repo();
    let external = root.with_extension("other");
    fs::create_dir(&external).unwrap();
    fs::write(external.join("input.c"), b"synthetic outside bytes").unwrap();
    let name = root.join("ipc");
    fs::create_dir(&name).unwrap();
    fs::write(name.join("input.c"), b"inside bytes").unwrap();
    git(&root, &["add", "ipc"]);
    assert!(fingerprint(&root).is_ok());
    fs::remove_file(name.join("input.c")).unwrap();
    fs::remove_dir(&name).unwrap();
    junction(&name, &external);
    assert!(fingerprint(&root).unwrap_err().contains("reparse"));
    assert!(fingerprint_subtree(&root, Path::new("ipc")).unwrap_err().contains("reparse"));

    let root = repo();
    junction(&root.join("untracked-junction"), &external);
    assert!(fingerprint(&root).unwrap_err().contains("reparse"));
}
