//! Bind the current local checkout and a byte-exact archive of a committed base.
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Output, Stdio},
};

use anyhow::{Context, Result, anyhow, ensure};
use sha2::{Digest, Sha256};

use super::{archive, fs_guard, manifest};

const INPUTS: &[&str] = &[
    ".cargo",
    ".gitattributes",
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "xtask",
    "crates",
    "corpus",
    "app",
    "tools",
];

fn git(root: &Path) -> Command {
    let mut command = Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
            command.env_remove(&name);
        }
    }
    command
        .current_dir(root)
        .env("LC_ALL", "C")
        .env("LANG", "C.UTF-8")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .args(["-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false"]);
    command
}

fn result(output: Output, what: &str) -> Result<Vec<u8>> {
    ensure!(
        output.status.success(),
        "{what}: {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim_end()
    );
    Ok(output.stdout)
}

fn invoke(mut command: Command, what: &str) -> Result<Vec<u8>> {
    result(command.output().with_context(|| format!("launch {what}"))?, what)
}

fn run_git(root: &Path, args: &[&str], what: &str) -> Result<Vec<u8>> {
    let mut command = git(root);
    command.args(args);
    invoke(command, what)
}

fn absolute_output(bytes: &[u8]) -> Result<PathBuf> {
    let raw = std::str::from_utf8(bytes)?;
    let path = raw.strip_suffix("\r\n").or_else(|| raw.strip_suffix('\n')).unwrap_or(raw);
    ensure!(
        !path.is_empty() && !path.chars().any(char::is_control),
        "Git did not name one local path"
    );
    let path = PathBuf::from(path);
    fs_guard::plain(&path, true)?;
    Ok(path)
}

pub(super) fn source_root(cwd: &Path) -> Result<PathBuf> {
    fs_guard::plain(cwd, true)?;
    absolute_output(&run_git(cwd, &["rev-parse", "--show-toplevel"], "locate source checkout")?)
}

pub(super) fn owner(source: &Path) -> Result<PathBuf> {
    let top = source_root(source)?;
    fs_guard::require_same_path(source, &top)?;
    let common = absolute_output(&run_git(
        source,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        "locate common Git metadata",
    )?)?;
    ensure!(
        common.file_name() == Some(OsStr::new(".git")),
        "expected ordinary project Git metadata"
    );
    let owner = common.parent().ok_or_else(|| anyhow!("Git metadata has no owning checkout"))?;
    ensure!(
        fs::canonicalize(source)?.starts_with(fs::canonicalize(owner)?),
        "only the main checkout or a checkout inside its workspace can use c-diff"
    );
    Ok(owner.to_path_buf())
}

pub(super) fn revision(source: &Path, rev: &str) -> Result<String> {
    let arg = archive::rev_arg(rev).map_err(|e| anyhow!(e))?;
    let out = run_git(
        source,
        &["rev-parse", "--verify", "--end-of-options", &arg],
        "resolve local base revision",
    )?;
    archive::parse_oid(&out).map_err(|e| anyhow!(e))
}

fn relative_name(path: &Path) -> Result<String> {
    let parts: Option<Vec<_>> = path
        .components()
        .map(|part| match part {
            Component::Normal(p) => p.to_str().filter(|s| archive::portable_component(s)),
            _ => None,
        })
        .collect();
    let parts = parts.ok_or_else(|| anyhow!("invalid input path {:?} in inventory", path))?;
    ensure!(!parts.is_empty(), "empty input path");
    Ok(parts.join("/"))
}

fn blob_names(raw: &[u8]) -> Result<Vec<&str>> {
    let list = std::str::from_utf8(raw)?;
    let rows = list.strip_suffix('\0').ok_or_else(|| anyhow!("unterminated Git tree listing"))?;
    rows.split('\0')
        .map(|line| {
            let (header, _) =
                line.split_once('\t').ok_or_else(|| anyhow!("missing Git tree fields"))?;
            header
                .rsplit_once(' ')
                .map(|(_, oid)| oid)
                .ok_or_else(|| anyhow!("missing Git tree object"))
        })
        .collect()
}

fn hash_files(root: &Path, paths: &[String], list_file: &Path) -> Result<Vec<String>> {
    let mut list = OpenOptions::new().write(true).create_new(true).open(list_file)?;
    for path in paths {
        // Git discovers the enclosing repository for an archived source
        // directory and does not apply its prefix to stdin-paths.
        let full = root.join(path);
        fs_guard::plain(&full, false)?;
        let name = full.to_str().ok_or_else(|| anyhow!("non-UTF-8 source path"))?;
        writeln!(list, "{}", name.replace('\\', "/"))?;
    }
    drop(list);
    let mut command = git(root);
    command
        .args(["hash-object", "--no-filters", "--stdin-paths"])
        .stdin(Stdio::from(File::open(list_file)?));
    let bytes = invoke(command, "hash exact source files")?;
    let text = std::str::from_utf8(&bytes)?;
    let names = text
        .lines()
        .map(|line| archive::parse_oid(line.as_bytes()).map_err(|e| anyhow!(e)))
        .collect::<Result<Vec<_>>>()?;
    ensure!(names.len() == paths.len(), "Git source hash list has missing entries");
    Ok(names)
}

fn inventory(base: &Path) -> Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    let mut dirs = vec![base.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            let m = fs::symlink_metadata(&path)?;
            ensure!(!fs_guard::is_redirect(&m), "redirect in extracted base: {}", path.display());
            if m.is_dir() {
                dirs.push(path);
            } else {
                ensure!(m.is_file(), "not a regular archived file: {}", path.display());
                let name = relative_name(path.strip_prefix(base)?)?;
                ensure!(found.insert(name), "duplicate file in extracted base");
            }
        }
    }
    Ok(found)
}

pub(super) struct ManifestProof {
    pub(super) original: [u8; 32],
    pub(super) relocated: [u8; 32],
}

fn write_manifest(path: &Path, original: &str, relocated: &str) -> Result<ManifestProof> {
    let proof = ManifestProof {
        original: Sha256::digest(original.as_bytes()).into(),
        relocated: Sha256::digest(relocated.as_bytes()).into(),
    };
    fs::write(path, relocated)?;
    Ok(proof)
}

pub(super) fn extract(
    source: &Path,
    commit: &str,
    run: &Path,
    base: &Path,
    siblings: &Path,
) -> Result<ManifestProof> {
    let raw = run_git(
        source,
        &["ls-tree", "-r", "-z", "--full-tree", commit],
        "enumerate base Git tree",
    )?;
    let paths = archive::tree_paths(&raw).map_err(|e| anyhow!(e))?;
    let expected = paths.iter().map(|p| relative_name(p)).collect::<Result<Vec<_>>>()?;
    let wanted = blob_names(&raw)?;
    let pack = run.join("base.tar");
    let mut arg = OsString::from("--output=");
    arg.push(&pack);
    let mut command = git(source);
    command.args(["archive", "--format=tar"]).arg(arg).arg(commit);
    invoke(command, "write local base Git archive")?;
    fs_guard::plain(&pack, false)?;
    fs_guard::plain(base, true)?;
    let mut tar = Command::new("tar");
    tar.current_dir(run)
        .env("LC_ALL", "C")
        .env("LANG", "C.UTF-8")
        .arg("-xf")
        .arg(&pack)
        .arg("-C")
        .arg(base);
    invoke(tar, "extract verified base archive")?;
    let actual = inventory(base)?;
    ensure!(
        expected.len() == actual.len() && expected.iter().all(|p| actual.contains(p)),
        "archive does not contain exactly the base revision's expected files"
    );
    let hashes = hash_files(base, &expected, &run.join("base-files.txt"))?;
    ensure!(
        wanted.iter().copied().eq(hashes.iter().map(String::as_str)),
        "archive contents differ from the selected Git blobs"
    );
    let cargo = base.join("Cargo.toml");
    let original = fs_guard::read_small(&cargo, 2 * 1024 * 1024)?;
    let rebased = manifest::rebase_manifest(&original, siblings).map_err(|e| anyhow!(e))?;
    write_manifest(&cargo, &original, &rebased)
}

/// Bind the working source bytes (including new nonignored source files).
/// No checkout or modification of the index is needed.
pub(super) struct WorkingSource {
    pub(super) digest: [u8; 32],
    paths: Vec<String>,
    hashes: Vec<String>,
}

impl WorkingSource {
    /// Copy the exact working source into a fresh private directory and
    /// verify the bytes before relocating the base of its path dependencies.
    pub(super) fn mirror(
        &self,
        source: &Path,
        mirror: &Path,
        siblings: &Path,
        proof: &Path,
    ) -> Result<ManifestProof> {
        fs_guard::plain(mirror, true)?;
        ensure!(fs::read_dir(mirror)?.next().is_none(), "work mirror must start empty");
        for name in &self.paths {
            let from = source.join(name);
            fs_guard::plain(&from, false)?;
            let into = mirror.join(name);
            let dir = into.parent().ok_or_else(|| anyhow!("working input has no output parent"))?;
            fs::create_dir_all(dir)?;
            fs_guard::plain(dir, true)?;
            let mut out = OpenOptions::new().write(true).create_new(true).open(into)?;
            io::copy(&mut File::open(from)?, &mut out)?;
        }
        ensure!(
            hash_files(mirror, &self.paths, proof)? == self.hashes,
            "working-source mirror bytes differ from the selected snapshot"
        );
        let cargo = mirror.join("Cargo.toml");
        let text = fs_guard::read_small(&cargo, 2 * 1024 * 1024)?;
        let relocated =
            manifest::rebase_working_manifest(&text, siblings).map_err(|e| anyhow!(e))?;
        write_manifest(&cargo, &text, &relocated)
    }
}

pub(super) fn freeze(source: &Path, paths_log: &Path) -> Result<WorkingSource> {
    let incomplete = run_git(source, &["ls-files", "--unmerged", "-z"], "inspect current index")?;
    ensure!(incomplete.is_empty(), "current checkout has unmerged source");
    let args = ["ls-files", "--cached", "-z", "--"];
    let raw = run_git(source, &args, "enumerate tracked current build inputs")?;
    let mut names = named_paths(&raw)?;
    ensure!(!names.is_empty(), "working tree has no tracked build inputs");
    let mut on_disk = BTreeSet::new();
    for &input in INPUTS {
        let path = source.join(input);
        match fs::symlink_metadata(&path) {
            Ok(m) if fs_guard::is_redirect(&m) => {
                return Err(anyhow!("redirected source input: {}", path.display()));
            }
            Ok(m) if m.is_dir() => {
                let found = inventory(&path)?;
                for relative in found {
                    on_disk.insert(relative_name(&Path::new(input).join(relative))?);
                }
            }
            Ok(m) => {
                ensure!(m.is_file(), "not a regular working input: {}", path.display());
                on_disk.insert(input.to_owned());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("inspect {}", path.display())),
        }
    }
    // Git's untracked-file walker can follow directory junctions on Windows.
    // Instead it sees only already checked, explicit candidate names.
    let untracked: BTreeSet<_> = on_disk.difference(&names).cloned().collect();
    let ignored = ignored_files(source, &untracked, &paths_log.with_extension("candidates"))?;
    names.extend(untracked.difference(&ignored).cloned());
    let mut present = Vec::new();
    let mut absent = Vec::new();
    for relative in names {
        match fs_guard::plain(&source.join(&relative), false) {
            Ok(()) => present.push(relative),
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
                }) =>
            {
                absent.push(relative)
            }
            Err(error) => return Err(error),
        }
    }
    let ids = hash_files(source, &present, paths_log)?;
    let mut digest = Sha256::new();
    for (name, oid) in present.iter().zip(ids.iter()) {
        digest.update([1]);
        digest.update((name.len() as u64).to_le_bytes());
        digest.update(name);
        digest.update(oid);
    }
    for name in absent {
        digest.update([0]);
        digest.update((name.len() as u64).to_le_bytes());
        digest.update(name);
    }
    Ok(WorkingSource { digest: digest.finalize().into(), paths: present, hashes: ids })
}

fn named_paths(raw: &[u8]) -> Result<BTreeSet<String>> {
    if raw.is_empty() {
        return Ok(BTreeSet::new());
    }
    let names = std::str::from_utf8(raw)?
        .strip_suffix('\0')
        .ok_or_else(|| anyhow!("truncated Git path list"))?;
    names.split('\0').map(|s| relative_name(Path::new(s))).collect()
}

fn ignored_files(
    source: &Path,
    candidates: &BTreeSet<String>,
    list_path: &Path,
) -> Result<BTreeSet<String>> {
    if candidates.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut list = OpenOptions::new().write(true).create_new(true).open(list_path)?;
    for item in candidates {
        list.write_all(item.as_bytes())?;
        list.write_all(&[0])?;
    }
    drop(list);
    let mut command = git(source);
    let output = command
        .args(["check-ignore", "--no-index", "-z", "--stdin"])
        .stdin(Stdio::from(File::open(list_path)?))
        .output()
        .context("inspect ignore rules for checked candidates")?;
    let ignored = if output.status.code() == Some(1) {
        ensure!(output.stdout.is_empty(), "unexpected Git ignore-list stdout");
        BTreeSet::new()
    } else {
        named_paths(&result(output, "inspect ignore rules")?)?
    };
    ensure!(ignored.is_subset(candidates), "Git returned an unknown ignored path");
    Ok(ignored)
}

#[cfg(test)]
mod tests;
