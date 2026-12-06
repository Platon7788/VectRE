//! DIFF-1 provenance for an already selected, ordinary local Git worktree.
//! Digests bind file names and current bytes, not Git blob contents or mtimes.
use std::path::Path;

pub(super) fn fingerprint(root: &Path) -> Result<[u8; 32], String> {
    implementation(root, None)
}

pub(super) fn fingerprint_subtree(root: &Path, relative: &Path) -> Result<[u8; 32], String> {
    implementation(root, Some(relative))
}

#[cfg(not(windows))]
fn implementation(_root: &Path, _relative: Option<&Path>) -> Result<[u8; 32], String> {
    Err("dependency provenance local-disk checks are available on Windows only".into())
}

#[cfg(windows)]
use windows::implementation;

#[cfg(windows)]
pub(super) fn fixed_drive(letter: u8) -> bool {
    windows::is_fixed_local_drive(letter.to_ascii_uppercase())
}

#[cfg(windows)]
mod windows {
    use std::collections::BTreeSet;
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io::{self, Read as _, Write as _};
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::path::{Component, Path, PathBuf, Prefix};
    use std::process::{Command, Output, Stdio};

    use sha2::{Digest as _, Sha256};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ,
    };

    pub(super) fn implementation(root: &Path, relative: Option<&Path>) -> Result<[u8; 32], String> {
        let scope = relative.map(relative_name).transpose()?.unwrap_or_default();
        let (root, _root_guard) = bind_root(root)?;
        // Only this known local metadata directory is admitted. No worktree
        // .git file that can point to another directory or server.
        let admin = root.join(".git");
        let _admin_guard = require_directory(&admin)?;
        let _metadata_guards = git_input_guards(&root, &admin)?;
        let repo = Repo { root: &root };
        let tracked = repo.tracked(&scope)?;
        let mut tracked_dirs = BTreeSet::new();
        for path in &tracked {
            for (at, _) in path.match_indices('/') {
                tracked_dirs.insert(&path[..at]);
            }
        }
        let mut names = tracked.clone();
        let selected = if scope.is_empty() { root.clone() } else { root.join(&scope) };
        let _scope_guards =
            hold_below(&root, &scope, true)?.ok_or("provenance subtree does not exist")?;
        repo.collect(&scope, &selected, &tracked, &tracked_dirs, &mut names, 0)?;

        let mut digest = Sha256::new();
        digest.update(b"VectRE DIFF-1 working-tree provenance v1\0");
        frame(&mut digest, &scope);
        digest.update((names.len() as u64).to_le_bytes());
        for name in names {
            frame(&mut digest, &name);
            match hash_file(&root, &name)? {
                Some(content) => {
                    digest.update([1]);
                    digest.update(content);
                }
                // In the native index but absent in the worktree. Not
                // equivalent to an ordinary empty file or an ignored addition.
                None if tracked.contains(&name) => digest.update([0]),
                None => return Err("untracked input disappeared while fingerprinting".into()),
            }
        }
        Ok(digest.finalize().into())
    }

    struct Repo<'a> {
        root: &'a Path,
    }

    impl Repo<'_> {
        fn git(&self) -> Command {
            // Deliberately do not use the inspected checkout as the child
            // launch directory; bind it with a single absolute -C argument.
            let mut git = Command::new("git");
            for (name, _) in std::env::vars_os() {
                if name.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
                    git.env_remove(&name);
                }
            }
            git.env("LC_ALL", "C")
                .env("LANG", "C.UTF-8")
                .args(["--no-optional-locks", "-c", "core.fsmonitor=false"])
                .args(["-c", "core.untrackedCache=false", "-C"])
                .arg(self.root);
            git
        }

        fn tracked(&self, scope: &str) -> Result<BTreeSet<String>, String> {
            let verified = self
                .git()
                .args(["rev-parse", "--show-prefix", "--is-inside-work-tree"])
                .output()
                .map_err(|e| describe("launch Git root check", &e))?;
            if !verified.status.success()
                || !matches!(verified.stdout.as_slice(), b"\ntrue\n" | b"\r\ntrue\r\n")
            {
                return Err("Git did not bind the selected worktree root".into());
            }
            let mut list = self.git();
            list.args(["--literal-pathspecs", "ls-files", "-c", "--stage", "-z", "--"]);
            if !scope.is_empty() {
                list.arg(format!("{scope}/"));
            }
            let listed = list.output().map_err(|e| describe("launch Git index enumeration", &e))?;
            if !listed.status.success() {
                return Err(git_status("index enumeration", &listed));
            }
            let mut names = BTreeSet::new();
            for record in nul_fields(&listed.stdout)? {
                let (meta, name) = record.split_once('\t').ok_or("invalid Git index record")?;
                let mut part = meta.split(' ');
                let (Some("100644" | "100755"), Some(_), Some("0"), None) =
                    (part.next(), part.next(), part.next(), part.next())
                else {
                    return Err(
                        "Git index holds a link, gitlink, non-file or unmerged entry".into()
                    );
                };
                validate_parts(name, false)?;
                if !scope.is_empty()
                    && !name.strip_prefix(scope).is_some_and(|s| s.starts_with('/'))
                {
                    return Err("Git index returned an entry outside the literal subtree".into());
                }
                if !names.insert(name.to_owned()) {
                    return Err("duplicate Git index entry".into());
                }
            }
            Ok(names)
        }

        // Git for Windows can follow directory junctions during `ls-files -o`.
        // Instead present only preflighted literal names to Git's ordinary
        // ignore rules, and walk accepted ordinary directories ourselves.
        fn collect(
            &self,
            prefix: &str,
            dir: &Path,
            tracked: &BTreeSet<String>,
            tracked_dirs: &BTreeSet<&str>,
            output: &mut BTreeSet<String>,
            depth: usize,
        ) -> Result<(), String> {
            if depth >= 128 {
                return Err("provenance directory nesting exceeds the checked limit".into());
            }
            let _guard = require_directory(dir)?;
            let listed =
                fs::read_dir(dir).map_err(|e| describe("enumerate worktree directory", &e))?;
            let mut entries = Vec::new();
            let mut candidates = BTreeSet::new();
            for entry in listed {
                let entry = entry.map_err(|e| describe("enumerate worktree entry", &e))?;
                let name = entry.file_name();
                let name = name.to_str().ok_or("non-UTF-8 worktree name")?;
                if prefix.is_empty() && name == ".git" {
                    continue;
                }
                if !ordinary_name(name) {
                    return Err("invalid or nested Git worktree name".into());
                }
                let meta = fs::symlink_metadata(entry.path())
                    .map_err(|e| describe("check worktree file type", &e))?;
                ordinary(&meta)?;
                if !meta.is_dir() && !meta.is_file() {
                    return Err("worktree entry is neither a directory nor a regular file".into());
                }
                let rel =
                    if prefix.is_empty() { name.to_owned() } else { format!("{prefix}/{name}") };
                let spec = if meta.is_dir() { format!("{rel}/") } else { rel.clone() };
                let indexed = tracked.contains(&rel);
                let required_subdir = tracked_dirs.contains(rel.as_str());
                if (indexed && meta.is_dir()) || (required_subdir && !meta.is_dir()) {
                    return Err("indexed file or directory was replaced by a different kind".into());
                }
                if !indexed && !required_subdir {
                    candidates.insert(spec.clone());
                }
                entries.push((rel, spec, meta.is_dir()));
            }
            let ignored = self.ignored(&candidates)?;
            for (rel, spec, is_dir) in entries {
                if ignored.contains(&spec) {
                    continue;
                }
                if is_dir {
                    self.collect(
                        &rel,
                        &self.root.join(&rel),
                        tracked,
                        tracked_dirs,
                        output,
                        depth + 1,
                    )?;
                } else {
                    output.insert(rel);
                }
            }
            Ok(())
        }

        fn ignored(&self, candidates: &BTreeSet<String>) -> Result<BTreeSet<String>, String> {
            if candidates.is_empty() {
                return Ok(BTreeSet::new());
            }
            let mut child = self
                .git()
                .args(["check-ignore", "--no-index", "-z", "--stdin"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| describe("launch Git ignore rules", &e))?;
            let mut stdin = child.stdin.take().ok_or("Git ignore rules stdin unavailable")?;
            let (listed, written) = std::thread::scope(|s| {
                let writer = s.spawn(move || -> io::Result<()> {
                    for spec in candidates {
                        stdin.write_all(spec.as_bytes())?;
                        stdin.write_all(&[0])?;
                    }
                    Ok(())
                });
                (child.wait_with_output(), writer.join())
            });
            let listed = listed.map_err(|e| describe("wait for Git ignore rules", &e))?;
            if !matches!(listed.status.code(), Some(0 | 1)) {
                return Err(git_status("ignore rules", &listed));
            }
            written
                .map_err(|_| "Git ignore input writer panicked")?
                .map_err(|e| describe("write Git ignore input", &e))?;
            let mut ignored = BTreeSet::new();
            for entry in nul_fields(&listed.stdout)? {
                if !candidates.contains(entry) || !ignored.insert(entry.to_owned()) {
                    return Err("Git ignore rules returned an unexpected name".into());
                }
            }
            Ok(ignored)
        }
    }

    fn git_status(step: &str, result: &Output) -> String {
        // Local paths and native diagnostics can contain private text.
        format!("Git provenance {step} failed ({})", result.status)
    }

    fn nul_fields(bytes: &[u8]) -> Result<Vec<&str>, String> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "Git returned a non-UTF-8 path")?;
        let records = text.strip_suffix('\0').ok_or("Git output is missing a NUL terminator")?;
        let fields: Vec<_> = records.split('\0').collect();
        if fields.contains(&"") {
            return Err("Git returned an empty path record".into());
        }
        Ok(fields)
    }

    fn frame(hash: &mut Sha256, name: &str) {
        hash.update((name.len() as u64).to_le_bytes());
        hash.update(name.as_bytes());
    }

    fn relative_name(path: &Path) -> Result<String, String> {
        let name = path.to_str().ok_or("non-UTF-8 provenance subtree")?;
        validate_parts(name, true)?;
        Ok(name.replace('\\', "/"))
    }

    fn validate_parts(name: &str, native_separators: bool) -> Result<(), String> {
        if name.split(|c| c == '/' || (native_separators && c == '\\')).all(ordinary_name) {
            Ok(())
        } else {
            Err("invalid or non-local provenance path".into())
        }
    }

    fn ordinary_name(name: &str) -> bool {
        if name.is_empty()
            || name.ends_with(['.', ' '])
            || name.eq_ignore_ascii_case(".git")
            || name.chars().any(|c| c.is_control() || r#"<>:"/\|?*"#.contains(c))
        {
            return false;
        }
        let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
        if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str()) {
            return false;
        }
        let unit = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"));
        !unit.is_some_and(|n| {
            let mut chars = n.chars();
            matches!((chars.next(), chars.next()), (Some('0'..='9' | '¹' | '²' | '³'), None))
        })
    }

    fn describe(operation: &str, error: &io::Error) -> String {
        format!("cannot {operation}: {:?} (OS {:?})", error.kind(), error.raw_os_error())
    }

    fn ordinary(meta: &Metadata) -> Result<(), String> {
        if meta.file_type().is_symlink()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            Err("dependency provenance refuses a reparse point".into())
        } else {
            Ok(())
        }
    }

    fn open_nofollow(path: &Path, directory: bool) -> Result<Option<File>, String> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(describe("check dependency input", &e)),
        };
        ordinary(&meta)?;
        if (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
            return Err("dependency input is not the expected ordinary file kind".into());
        }
        let mut options = OpenOptions::new();
        let flags =
            FILE_FLAG_OPEN_REPARSE_POINT | if directory { FILE_FLAG_BACKUP_SEMANTICS } else { 0 };
        let file = options
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(flags)
            .open(path)
            .map_err(|e| describe("open ordinary dependency input", &e))?;
        let handle_meta = file.metadata().map_err(|e| describe("check dependency handle", &e))?;
        ordinary(&handle_meta)?;
        if (directory && !handle_meta.is_dir()) || (!directory && !handle_meta.is_file()) {
            return Err("opened dependency input is not the expected ordinary file kind".into());
        }
        Ok(Some(file))
    }

    fn require_directory(path: &Path) -> Result<File, String> {
        open_nofollow(path, true)?
            .ok_or_else(|| "ordinary dependency directory does not exist".into())
    }

    fn bind_root(path: &Path) -> Result<(PathBuf, Vec<File>), String> {
        let mut components = path.components();
        let drive = match (components.next(), components.next()) {
            (Some(Component::Prefix(p)), Some(Component::RootDir)) => match p.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
                _ => return Err("provenance root must be an ordinary local drive path".into()),
            },
            _ => return Err("provenance root must be an absolute local drive path".into()),
        };
        if !is_fixed_local_drive(drive) {
            return Err("provenance root is not on a local fixed drive".into());
        }
        let mut root = PathBuf::from(format!("{}:\\", char::from(drive)));
        let mut guard = Vec::new();
        for comp in components {
            let Component::Normal(name) = comp else {
                return Err("non-canonical component in provenance root".into());
            };
            if !name.to_str().is_some_and(ordinary_name) {
                return Err("invalid component in provenance root".into());
            }
            root.push(name);
            guard.push(require_directory(&root)?);
        }
        if guard.is_empty() {
            return Err("whole-drive provenance roots are not supported".into());
        }
        Ok((root, guard))
    }

    fn hold_below(
        root: &Path,
        relative: &str,
        leaf_is_dir: bool,
    ) -> Result<Option<Vec<File>>, String> {
        let mut path = root.to_path_buf();
        let mut held = Vec::new();
        let mut parts = relative.split('/').filter(|s| !s.is_empty()).peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_none() && !leaf_is_dir {
                break;
            }
            path.push(part);
            let Some(file) = open_nofollow(&path, true)? else { return Ok(None) };
            held.push(file);
        }
        Ok(Some(held))
    }

    fn git_input_guards(root: &Path, admin: &Path) -> Result<Vec<File>, String> {
        let mut held = Vec::new();
        for path in
            [root.join(".gitignore"), admin.join("HEAD"), admin.join("config"), admin.join("index")]
        {
            held.extend(open_nofollow(&path, false)?);
        }
        let info = admin.join("info");
        if let Some(directory) = open_nofollow(&info, true)? {
            held.push(directory);
            held.extend(open_nofollow(&info.join("exclude"), false)?);
        }
        Ok(held)
    }

    fn hash_file(root: &Path, name: &str) -> Result<Option<[u8; 32]>, String> {
        let Some(_parent_guards) = hold_below(root, name, false)? else { return Ok(None) };
        let Some(mut file) = open_nofollow(&root.join(name), false)? else { return Ok(None) };
        let mut digest = Sha256::new();
        let mut buf = [0; 32 * 1024];
        loop {
            let len = file.read(&mut buf).map_err(|e| describe("read dependency bytes", &e))?;
            if len == 0 {
                return Ok(Some(digest.finalize().into()));
            }
            digest.update(&buf[..len]);
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn is_fixed_local_drive(drive: u8) -> bool {
        use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, QueryDosDeviceW};
        const FIXED: u32 = 3;
        let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
        let name = [u16::from(drive), u16::from(b':'), 0];
        let mut device = [0u16; 512];
        // SAFETY: paths are terminated UTF-16 drive spellings; the output
        // buffer has its declared length. Neither call follows a file path.
        let (kind, written) = unsafe {
            (
                GetDriveTypeW(root.as_ptr()),
                QueryDosDeviceW(name.as_ptr(), device.as_mut_ptr(), device.len() as u32),
            )
        };
        kind == FIXED
            && written != 0
            && device[..written as usize].split(|&c| c == 0).next().is_some_and(|target| {
                String::from_utf16_lossy(target).starts_with(r"\Device\HarddiskVolume")
            })
    }
}

#[cfg(all(test, windows))]
mod tests;
