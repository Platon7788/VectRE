//! Bind the owned on-disk fixture bytes and require both independent export channels.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Metadata, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{counts, render::ImageDump, snapshot::parse_export};

const MAX_ENTRIES: usize = 4096;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_EXPORT_BYTES: usize = 512 * 1024 * 1024;
const MAX_EXPORT_LINES: usize = 4_000_000;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Fixture {
    pub(super) pe_sha256: [u8; 32],
    pub(super) pdb_sha256: [u8; 32],
}

/// The selected fixtures are plain exact-name pairs immediately in corpus/build.
/// No PDB internal path, subdirectory, or unselected build artifact is opened.
pub(super) fn fixtures(source: &Path) -> Result<BTreeMap<String, Fixture>, String> {
    let build = source.join("corpus/build");
    plain_directory(&build)?;
    let mut pe = BTreeMap::new();
    let mut pdb = BTreeMap::new();
    for path in directory_entries(&build)? {
        let Some(ext) = path.extension().and_then(|ext| ext.to_str()) else { continue };
        let map = match ext {
            "exe" => &mut pe,
            "pdb" => &mut pdb,
            _ if ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("pdb") => {
                return Err(format!("noncanonical fixture extension: {}", path.display()));
            }
            _ => continue,
        };
        let key = stem(&path)?;
        let meta = plain_metadata(&path)?;
        if !meta.is_file() {
            return Err(format!("not a regular file: {}", path.display()));
        }
        if map.insert(key.clone(), path).is_some() {
            return Err(format!("duplicate fixture {key}"));
        }
    }
    if pe.is_empty() && pdb.is_empty() {
        return Err("no owned PE/PDB pairs in corpus/build".to_owned());
    }
    same_keys("unpaired PE/PDB fixtures", &pe, &pdb)?;
    let mut folded = BTreeSet::new();
    let mut out = BTreeMap::new();
    for (name, exe) in pe {
        if !folded.insert(name.to_ascii_lowercase()) {
            return Err(format!("case-insensitive fixture name collision: {name}"));
        }
        let pe_sha256 = Sha256::digest(read_bounded(&exe, MAX_FILE_BYTES)?).into();
        let pdb_sha256 = Sha256::digest(read_bounded(&pdb[&name], MAX_FILE_BYTES)?).into();
        out.insert(name, Fixture { pe_sha256, pdb_sha256 });
    }
    Ok(out)
}

pub(super) fn read_capture(
    fixtures: &BTreeMap<String, Fixture>,
    text_dir: &Path,
    stdout: &str,
) -> Result<BTreeMap<String, ImageDump>, String> {
    if fixtures.is_empty() {
        return Err("no expected C honesty fixtures".to_owned());
    }
    let reported = counts::read_report(stdout)?;
    same_keys("C honesty report", fixtures, &reported)?;
    plain_directory(text_dir)?;
    let mut exports = BTreeMap::new();
    for path in directory_entries(text_dir)? {
        if path.extension().and_then(|ext| ext.to_str()) != Some("c") {
            return Err(format!("unexpected capture entry: {}", path.display()));
        }
        let name = stem(&path)?;
        if exports.insert(name.clone(), path).is_some() {
            return Err(format!("duplicate capture file for {name}"));
        }
    }
    same_keys("C honesty files", fixtures, &exports)?;

    let mut bytes_remaining = MAX_EXPORT_BYTES;
    let mut lines_remaining = MAX_EXPORT_LINES;
    let mut captured = BTreeMap::new();
    for (name, fixture) in fixtures {
        let bytes = read_bounded(&exports[name], MAX_FILE_BYTES.min(bytes_remaining as u64))?;
        bytes_remaining -= bytes.len();
        let lines = bytes.iter().filter(|&&b| b == b'\n').count();
        lines_remaining = lines_remaining
            .checked_sub(lines)
            .ok_or_else(|| format!("C honesty export total line budget exceeded at {name}"))?;
        let text = std::str::from_utf8(&bytes).map_err(|error| format!("{name}: {error}"))?;
        let rows = parse_export(text).map_err(|error| format!("{name}: {error}"))?;
        counts::confirm(name, reported[name], &rows)?;
        captured.insert(
            name.clone(),
            ImageDump { pe_sha256: fixture.pe_sha256, pdb_sha256: fixture.pdb_sha256, rows },
        );
    }
    Ok(captured)
}

fn same_keys<T, U>(
    what: &str,
    expect: &BTreeMap<String, T>,
    found: &BTreeMap<String, U>,
) -> Result<(), String> {
    if expect.keys().eq(found.keys()) {
        return Ok(());
    }
    let missing: Vec<_> = expect.keys().filter(|key| !found.contains_key(*key)).collect();
    let extra: Vec<_> = found.keys().filter(|key| !expect.contains_key(*key)).collect();
    Err(format!("{what}: missing {missing:?}; extra {extra:?}"))
}

fn stem(path: &Path) -> Result<String, String> {
    let name = path.file_stem().and_then(|name| name.to_str()).unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    let device = matches!(lower.as_str(), "aux" | "con" | "nul" | "prn")
        || lower
            .strip_prefix("com")
            .or_else(|| lower.strip_prefix("lpt"))
            .is_some_and(|tail| tail.len() == 1 && tail.as_bytes()[0].is_ascii_digit());
    if name.is_empty()
        || device
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return Err(format!("unexpected fixture stem: {}", path.display()));
    }
    Ok(name.to_owned())
}

fn directory_entries(path: &Path) -> Result<Vec<PathBuf>, String> {
    let entries =
        fs::read_dir(path).map_err(|error| format!("list {}: {error}", path.display()))?;
    let mut out = Vec::new();
    for entry in entries {
        if out.len() == MAX_ENTRIES {
            return Err(format!("too many directory entries: {}", path.display()));
        }
        out.push(entry.map_err(|error| format!("entry in {}: {error}", path.display()))?.path());
    }
    out.sort_unstable();
    Ok(out)
}

fn plain_directory(path: &Path) -> Result<(), String> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("expected a plain absolute directory: {}", path.display()));
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        if !matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(b'D' | b'd' | b'E' | b'e')
                | Prefix::VerbatimDisk(b'D' | b'd' | b'E' | b'e')))
        {
            return Err(format!("expected a local D:/E: directory: {}", path.display()));
        }
    }
    for dir in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        if !plain_metadata(dir)?.is_dir() {
            return Err(format!("not a directory: {}", dir.display()));
        }
    }
    Ok(())
}

fn reject_links(meta: &Metadata, path: &Path) -> Result<(), String> {
    if meta.is_symlink() {
        return Err(format!("refuse symbolic link: {}", path.display()));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!("refuse reparse point: {}", path.display()));
        }
    }
    Ok(())
}

fn plain_metadata(path: &Path) -> Result<Metadata, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|error| format!("inspect {}: {error}", path.display()))?;
    reject_links(&meta, path)?;
    Ok(meta)
}

fn checked_len(meta: &Metadata, path: &Path, cap: u64) -> Result<u64, String> {
    if !meta.is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    let len = meta.len();
    if len == 0 || len > cap {
        return Err(format!("invalid file size for {}: {len}, limit {cap}", path.display()));
    }
    Ok(len)
}

/// Final path opened without following a reparse point on Windows and checked
/// again by handle. Parent directories were already checked by the scoped
/// caller; the input tree must remain static across observation and capture.
fn read_bounded(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let before = checked_len(&plain_metadata(path)?, path, cap)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(|error| format!("open {}: {error}", path.display()))?;
    let opened = file.metadata().map_err(|error| format!("stat {}: {error}", path.display()))?;
    reject_links(&opened, path)?;
    let len = checked_len(&opened, path, cap)?;
    if len != before {
        return Err(format!("file size changed before opening {}", path.display()));
    }
    let limit = len.checked_add(1).ok_or_else(|| format!("file size limit: {}", path.display()))?;
    let mut content = Vec::new();
    file.take(limit)
        .read_to_end(&mut content)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    if content.len() as u64 != len {
        return Err(format!("file size changed during read of {}", path.display()));
    }
    Ok(content)
}

#[cfg(test)]
mod tests;
