//! Stamps the commit of the sibling `../remu64` checkout this build compiled
//! against into `VECTRE_REMU64_COMMIT`, for the emulation run report.
//!
//! `<sha>` for a clean tree, `<sha>-dirty` when tracked files differ from it,
//! `unknown` without a git checkout there (a source release). The script
//! reruns when HEAD, the index or a ref moves; an edit to a tracked file alone
//! does not rerun it, so `-dirty` is the state at build time.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let remu = manifest.join("..").join("..").join("..").join("remu64");
    let git = remu.join(".git");
    for watched in ["HEAD", "index", "packed-refs", "refs/heads"] {
        let path = git.join(watched);
        if path.exists() {
            println!("cargo::rerun-if-changed={}", path.display());
        }
    }
    println!("cargo::rerun-if-changed=build.rs");
    let stamp = commit(&remu).unwrap_or_else(|| "unknown".to_owned());
    println!("cargo::rustc-env=VECTRE_REMU64_COMMIT={stamp}");
}

fn commit(dir: &Path) -> Option<String> {
    if !dir.join(".git").exists() {
        return None;
    }
    let sha = git(dir, &["rev-parse", "HEAD"])?;
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let dirty = !git(dir, &["status", "--porcelain", "--untracked-files=no"])?.is_empty();
    Some(if dirty { format!("{sha}-dirty") } else { sha })
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}
