//! Validate the selected local Git tree before materializing it for a corpus comparison.

use std::{collections::BTreeMap, path::PathBuf};

/// Resolve only a single revision argument, never a Git option or pathspec.
pub(super) fn rev_arg(rev: &str) -> Result<String, String> {
    if rev.is_empty()
        || rev.starts_with('-')
        || rev.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("expected one Git revision after --base".into());
    }
    Ok(format!("{rev}^{{commit}}"))
}

/// Do not pass incomplete or non-object Git stdout on to archive.
pub(super) fn parse_oid(raw: &[u8]) -> Result<String, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "Git object id was not UTF-8")?;
    let oid = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text);
    if !valid_oid(oid) {
        return Err("Git did not return one full object id".into());
    }
    Ok(oid.into())
}

fn valid_oid(id: &str) -> bool {
    matches!(id.len(), 40 | 64)
        && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Directory,
}

/// Parse `git ls-tree -r -z --full-tree`; only ordinary checked-in files may be extracted.
///
/// Refuse all Windows aliases that can't be proved portable. The owned
/// repository tree is ASCII, so rejecting non-ASCII names avoids assuming that
/// Unicode lowercasing matches the selected volume's case table.
pub(super) fn tree_paths(bytes: &[u8]) -> Result<Vec<PathBuf>, String> {
    let bytes = bytes.strip_suffix(&[0]).ok_or("incomplete Git tree inventory")?;
    let mut names: BTreeMap<String, (String, Kind)> = BTreeMap::new();
    let mut files = Vec::new();
    for row in bytes.split(|&byte| byte == 0) {
        let row = std::str::from_utf8(row).map_err(|_| "non-UTF-8 Git tree entry")?;
        let (header, raw_path) = row.split_once('\t').ok_or("malformed Git tree entry")?;
        let mut fields = header.split(' ');
        let mode = fields.next().unwrap_or_default();
        if !matches!(mode, "100644" | "100755")
            || fields.next() != Some("blob")
            || !fields.next().is_some_and(valid_oid)
            || fields.next().is_some()
        {
            return Err(format!(
                "refusing non-file or malformed Git tree entry {raw_path:?}: {header:?}"
            ));
        }
        let mut prefix = String::new();
        let mut parts = raw_path.split('/').peekable();
        while let Some(part) = parts.next() {
            if !portable_component(part) {
                return Err(format!("refusing non-portable Git path {raw_path:?}"));
            }
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            let kind = if parts.peek().is_none() { Kind::File } else { Kind::Directory };
            match names.entry(prefix.to_ascii_lowercase()) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert((prefix.clone(), kind));
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    let (previous, previous_kind) = slot.get();
                    if kind == Kind::File || *previous_kind == Kind::File || previous != &prefix {
                        return Err(format!("aliased Git paths {previous:?} and {prefix:?}"));
                    }
                }
            }
        }
        files.push(PathBuf::from(raw_path));
    }
    Ok(files)
}

pub(super) fn portable_component(part: &str) -> bool {
    if part.is_empty()
        || part.len() > 255
        || part.ends_with(['.', ' '])
        || part.eq_ignore_ascii_case(".git")
        || !part.bytes().all(|b| (0x20..=0x7e).contains(&b) && !b"<>:\"\\|?*~".contains(&b))
    {
        return false;
    }
    let head = part.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    let numbered_device = head.len() == 4
        && (head.starts_with("COM") || head.starts_with("LPT"))
        && head.as_bytes()[3].is_ascii_digit();
    !numbered_device
        && !matches!(head.as_str(), "AUX" | "CON" | "NUL" | "PRN" | "CLOCK$" | "CONIN$" | "CONOUT$")
}

#[cfg(test)]
mod tests;
