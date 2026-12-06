//! DIFF-1 regression tests on fresh local Git data only.
#![cfg(windows)]

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch(PathBuf);

impl Scratch {
    fn repo() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let parent = std::env::temp_dir();
        fs_guard::plain(&parent, true).expect("TMP/TEMP must select a plain local D:/E: directory");
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = fs_guard::create_dir(
            &parent,
            &format!("vectre-diff-checkout-{}-{id}", std::process::id()),
        )
        .unwrap();
        let fixture = Self(path);
        let _ = fixture_git(&fixture.0, &["init", "-q", "--template=", "--object-format=sha1"]);
        let top = fixture_git(&fixture.0, &["rev-parse", "--show-toplevel"]);
        let top = absolute_output(&top).unwrap();
        fs_guard::require_same_path(&fixture.0, &top)
            .expect("fixture init must not bind an ancestor Git repo");
        fixture
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // The name was created anew in the guarded temporary directory. Never
        // apply recursive cleanup to a redirected directory or a volume root.
        if fs_guard::plain(&self.0, true).is_ok() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

/// Private setup/control command. Only this fixture command allows replacement
/// objects; the production `run_git` helper is tested separately below.
fn setup(root: &Path) -> Command {
    let mut command = git(root);
    command
        .env_remove("GIT_NO_REPLACE_OBJECTS")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "NUL");
    command
}

fn fixture_git(root: &Path, args: &[&str]) -> Vec<u8> {
    let mut command = setup(root);
    command.args(args);
    invoke(command, "disposable DIFF regression setup").unwrap()
}

fn hash_bytes(root: &Path, file: &Path) -> String {
    let mut command = setup(root);
    // Stream the chosen file through stdin; the oracle never asks Git to
    // resolve that file's name, so it cannot inherit the tested prefix bug.
    command
        .args(["hash-object", "--no-filters", "--stdin"])
        .stdin(Stdio::from(File::open(file).unwrap()));
    archive::parse_oid(&invoke(command, "hash explicitly opened fixture bytes").unwrap()).unwrap()
}

#[test]
fn archived_source_hashes_resolve_in_the_archive_not_the_enclosing_repo() {
    let scratch = Scratch::repo();
    let root = &scratch.0;
    let archive_root = fs_guard::create_dir(root, "archive").unwrap();
    let name = "shared file.c";
    let enclosing = root.join(name);
    let inner = archive_root.join(name);
    fs::write(&enclosing, b"/* enclosing checkout */\n").unwrap();
    fs::write(&inner, b"/* extracted archive */\n").unwrap();
    let parent_hash = hash_bytes(root, &enclosing);
    let child_hash = hash_bytes(root, &inner);
    assert_ne!(parent_hash, child_hash);
    let actual = hash_files(&archive_root, &[name.to_owned()], &root.join("hash-inputs.txt"))
        .expect("Git must hash a file in the exact requested archive directory");
    assert_eq!(
        actual,
        [child_hash],
        "Git must not hash the enclosing checkout's identically named file"
    );

    let only_archive = "only archive.c";
    let only = archive_root.join(only_archive);
    fs::write(&only, b"/* no enclosing counterpart */\n").unwrap();
    assert!(!root.join(only_archive).exists());
    let actual =
        hash_files(&archive_root, &[only_archive.to_owned()], &root.join("second-inputs.txt"))
            .expect("an archive file need not have an enclosing checkout counterpart");
    assert_eq!(actual, [hash_bytes(root, &only)]);
}

#[test]
fn base_git_tree_inventory_ignores_local_replace_objects() {
    let scratch = Scratch::repo();
    let root = &scratch.0;
    fs::write(root.join("original.txt"), b"ordinary tree\n").unwrap();
    fixture_git(root, &["add", "--", "original.txt"]);
    let original = archive::parse_oid(&fixture_git(root, &["write-tree"])).unwrap();
    fixture_git(root, &["rm", "-q", "--cached", "--", "original.txt"]);
    fs::write(root.join("replacement.txt"), b"replacement tree\n").unwrap();
    fixture_git(root, &["add", "--", "replacement.txt"]);
    let replacement = archive::parse_oid(&fixture_git(root, &["write-tree"])).unwrap();
    assert_ne!(original, replacement);
    fixture_git(root, &["replace", &original, &replacement]);

    let args = ["ls-tree", "-z", "--name-only", &original];
    assert_eq!(
        fixture_git(root, &args),
        b"replacement.txt\0",
        "fixture must actually substitute the Git object"
    );
    assert_eq!(run_git(root, &args, "enumerate original base tree").unwrap(), b"original.txt\0");
}
