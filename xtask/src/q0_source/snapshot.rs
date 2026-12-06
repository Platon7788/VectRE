//! Portable source witness for Q0: sorted direct function shapes and raw source identities.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Metadata};
use std::io::Write;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::TargetShapes;

pub(super) type Inputs = BTreeMap<String, String>;
type Functions = BTreeMap<String, [usize; 9]>;
type Sources = BTreeMap<String, Functions>;

#[derive(Serialize)]
struct Snapshot {
    version: u8,
    inputs: Inputs,
    targets: BTreeMap<String, Sources>,
}

pub(super) fn write(
    mut out: impl Write,
    inputs: Inputs,
    rows: Vec<TargetShapes>,
) -> anyhow::Result<()> {
    let mut targets = BTreeMap::new();
    for row in rows {
        let mut sources = BTreeMap::new();
        for source in row.sources {
            ensure!(
                inputs.contains_key(&format!("corpus/src/{}", source.source)),
                "{}/{} is not in the source inventory",
                row.target,
                source.source
            );
            let mut functions = BTreeMap::new();
            for f in source.functions {
                let counters = [
                    f.logical_and,
                    f.logical_or,
                    f.ternary,
                    f.for_loops,
                    f.while_loops,
                    f.do_loops,
                    f.if_depth,
                    f.gotos,
                    f.parentheses,
                ];
                ensure!(
                    !functions.contains_key(&f.name),
                    "duplicate function {}/{}/{}",
                    row.target,
                    source.source,
                    f.name
                );
                functions.insert(f.name, counters);
            }
            ensure!(
                !sources.contains_key(&source.source),
                "duplicate source {}/{}",
                row.target,
                source.source
            );
            sources.insert(source.source, functions);
        }
        ensure!(!targets.contains_key(&row.target), "duplicate target {}", row.target);
        targets.insert(row.target, sources);
    }
    serde_json::to_writer(&mut out, &Snapshot { version: 1, inputs, targets })?;
    writeln!(out)?;
    Ok(())
}

/// Bind all tracked .c/.h files, including uncompiled luac, to raw worktree bytes.
/// Refuse actual additions/removals before MSVC so an untracked C file cannot
/// become another target or a silently unbound project header.
pub(super) fn inputs(root: &Path) -> anyhow::Result<Inputs> {
    let src = root.join("corpus/src");
    ensure!(src.is_absolute(), "expected an absolute repository root");
    #[cfg(windows)]
    ensure!(
        matches!(src.components().next(), Some(std::path::Component::Prefix(prefix))
            if matches!(prefix.kind(), std::path::Prefix::Disk(b'D' | b'd' | b'E' | b'e'))),
        "Q0 source inventory requires a plain local D:/E: path"
    );
    for ancestor in src.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let meta = plain_metadata(ancestor)?;
        ensure!(meta.is_dir(), "not a Q0 source directory: {}", ancestor.display());
    }

    let index = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "core.fsmonitor=false", "ls-files", "--stage", "-z", "--", "corpus/src"])
        .env_remove("GIT_DIR")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .env("LANG", "C.UTF-8")
        .output()
        .context("read tracked corpus source names")?;
    ensure!(
        index.status.success(),
        "git ls-files for the Q0 source inventory failed: {}",
        String::from_utf8_lossy(&index.stderr)
    );
    let tracked = parse_index(std::str::from_utf8(&index.stdout)?)?;
    ensure!(!tracked.is_empty(), "no tracked Q0 C/header files");

    let mut pending = vec![src];
    let mut actual = BTreeMap::new();
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).with_context(|| format!("list {}", dir.display()))? {
            let path = entry?.path();
            let meta = plain_metadata(&path)?;
            if meta.is_dir() {
                pending.push(path);
            } else if is_input(&path) {
                ensure!(meta.is_file(), "not a regular Q0 input: {}", path.display());
                let relative = path.strip_prefix(root)?.to_str().context("non-UTF-8 Q0 path")?;
                actual.insert(relative.replace('\\', "/"), path);
            }
        }
    }
    let extra: Vec<_> = actual.keys().filter(|name| !tracked.contains(*name)).collect();
    let missing: Vec<_> = tracked.iter().filter(|name| !actual.contains_key(*name)).collect();
    ensure!(
        extra.is_empty() && missing.is_empty(),
        "Q0 source inventory drift: untracked {extra:?}; missing {missing:?}"
    );
    actual
        .into_iter()
        .map(|(name, path)| {
            let bytes = fs::read(&path).with_context(|| format!("read Q0 input {name}"))?;
            let digest = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
            Ok((name, digest))
        })
        .collect()
}

fn parse_index(listing: &str) -> anyhow::Result<BTreeSet<String>> {
    let mut tracked = BTreeSet::new();
    for entry in listing.split_terminator('\0') {
        let (fields, name) = entry.split_once('\t').context("malformed Q0 git index entry")?;
        if !is_input(Path::new(name)) {
            continue;
        }
        ensure!(
            name.strip_prefix("corpus/src/").is_some_and(|tail| tail.split('/').all(|segment| {
                !matches!(segment, "" | "." | "..")
                    && !segment.contains(['\\', ':'])
                    && !segment.chars().any(char::is_control)
            })),
            "nonportable Q0 source name: {name:?}"
        );
        let mut fields = fields.split_ascii_whitespace();
        ensure!(
            matches!(fields.next(), Some("100644" | "100755"))
                && fields.next().is_some()
                && fields.next() == Some("0")
                && fields.next().is_none(),
            "Q0 source is not a regular, merged git entry: {name}"
        );
        ensure!(tracked.insert(name.to_owned()), "duplicate Q0 git index entry: {name}");
    }
    Ok(tracked)
}

fn is_input(path: &Path) -> bool {
    matches!(path.extension().and_then(std::ffi::OsStr::to_str), Some("c" | "h"))
}

fn plain_metadata(path: &Path) -> anyhow::Result<Metadata> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))?;
    ensure!(!meta.is_symlink(), "Q0 does not follow links: {}", path.display());
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Q0 does not follow reparse points: {}",
            path.display()
        );
    }
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::q0_source::{FunctionShape, SourceShapes};

    fn target(name: &str, source: &str, functions: &[&str]) -> TargetShapes {
        let functions = functions
            .iter()
            .map(|&name| FunctionShape {
                name: name.into(),
                logical_and: 1,
                logical_or: 2,
                ternary: 3,
                for_loops: 4,
                while_loops: 5,
                do_loops: 6,
                if_depth: 7,
                gotos: 8,
                parentheses: 9,
            })
            .collect();
        TargetShapes {
            target: name.into(),
            sources: vec![SourceShapes { source: source.into(), functions }],
        }
    }

    #[test]
    fn snapshot_is_sorted_compact_and_preserves_every_source_counter() {
        let inputs = Inputs::from([
            ("corpus/src/lua/lua.h".into(), "a".repeat(64)),
            ("corpus/src/cond.c".into(), "b".repeat(64)),
        ]);
        let rows = vec![
            target("cond-x86-O2", "cond.c", &["z", "both_or_neither"]),
            target("cond-x64-Od", "cond.c", &["both_or_neither"]),
        ];
        let mut out = Vec::new();
        write(&mut out, inputs, rows).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "{{\"version\":1,\"inputs\":{{\"corpus/src/cond.c\":\"{}\",\"corpus/src/lua/lua.h\":\"{}\"}},\"targets\":{{\"cond-x64-Od\":{{\"cond.c\":{{\"both_or_neither\":[1,2,3,4,5,6,7,8,9]}}}},\"cond-x86-O2\":{{\"cond.c\":{{\"both_or_neither\":[1,2,3,4,5,6,7,8,9],\"z\":[1,2,3,4,5,6,7,8,9]}}}}}}}}\n",
                "b".repeat(64),
                "a".repeat(64),
            )
        );
    }

    #[test]
    fn rejects_missing_input_and_duplicate_direct_function() {
        let inputs = Inputs::from([("corpus/src/cond.c".into(), "a".repeat(64))]);
        for (row, error) in [
            (target("one", "other.c", &["same"]), "not in the source inventory"),
            (target("one", "cond.c", &["same", "same"]), "duplicate function"),
        ] {
            let error_text = write(Vec::new(), inputs.clone(), vec![row]).unwrap_err().to_string();
            assert!(error_text.contains(error), "{error_text}");
        }
    }

    #[test]
    fn inventory_accepts_runtime_and_luac_inputs_but_not_index_links_or_conflicts() {
        let files = parse_index(concat!(
            "100644 digest 0\tcorpus/src/cond.c\0",
            "100644 digest 0\tcorpus/src/lua-5.4.7/src/luac.c\0",
            "100644 digest 0\tcorpus/src/lua-5.4.7/src/lua.h\0",
            "100644 digest 0\tcorpus/src/lua-5.4.7/src/lua.hpp\0",
        ))
        .unwrap();
        assert_eq!(files.len(), 3);
        assert!(files.contains("corpus/src/lua-5.4.7/src/luac.c"));
        for entry in [
            "120000 digest 0\tcorpus/src/link.c\0",
            "100644 digest 1\tcorpus/src/merge.c\0",
            "100644 digest 0\tcorpus/src/../sibling.c\0",
        ] {
            assert!(parse_index(entry).is_err(), "{entry:?}");
        }
    }
}
