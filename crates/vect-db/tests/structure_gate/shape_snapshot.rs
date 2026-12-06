//! Portable MSVC source witness; no recorded paths or external programs.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use super::fixtures;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(super) type SourceCounts = [usize; 9];
type Tu = BTreeMap<String, SourceCounts>;
pub(super) type Target = BTreeMap<String, Tu>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    version: u64,
    inputs: BTreeMap<String, String>,
    pub(super) targets: BTreeMap<String, Target>,
}

impl Snapshot {
    pub(super) fn read(repo: &Path) -> Result<Self, String> {
        let fixture = repo.join("crates/vect-db/tests/shape_source.json");
        let bytes = fixtures::read(&fixture).map_err(|e| format!("{}: {e}", fixture.display()))?;
        let snapshot: Self = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if snapshot.version != 1 {
            return Err(format!("unsupported Q0 source schema {}", snapshot.version));
        }
        let mut canonical = serde_json::to_vec(&snapshot).map_err(|e| e.to_string())?;
        canonical.push(b'\n');
        if canonical != bytes {
            return Err(
                "non-canonical Q0 source snapshot (repeated keys or different layout)".into()
            );
        }
        let mut actual = BTreeMap::new();
        let src = repo.join("corpus/src");
        fixtures::check_dir(&src).map_err(|e| format!("corpus/src: {e}"))?;
        read_inputs(&src, "corpus/src", &mut actual)?;
        if actual != snapshot.inputs {
            let keys: BTreeSet<_> = actual.keys().chain(snapshot.inputs.keys()).collect();
            let changed: Vec<_> =
                keys.into_iter().filter(|p| actual.get(*p) != snapshot.inputs.get(*p)).collect();
            return Err(format!("Q0 source snapshot is stale: {changed:?}"));
        }
        Ok(snapshot)
    }

    pub(super) fn units(&self, image: &str) -> Result<BTreeMap<String, [u8; 32]>, String> {
        let target = &self.targets[image];
        let (stem, opt) = image.rsplit_once('-').ok_or("invalid Q0 image profile")?;
        let (name, arch) = stem.rsplit_once('-').ok_or("invalid Q0 image architecture")?;
        if !matches!(opt, "Od" | "O1" | "O2") || !matches!(arch, "x86" | "x64") {
            return Err(format!("unknown Q0 image profile {image}"));
        }
        let expected = if name == "lua" {
            if opt == "O1" {
                return Err("Lua has no Q0 /O1 profile".into());
            }
            self.inputs
                .keys()
                .filter_map(|path| {
                    let path = path.strip_prefix("corpus/src/")?;
                    (path.starts_with("lua-5.4.7/src/")
                        && path.ends_with(".c")
                        && !path.ends_with("/luac.c"))
                    .then_some(path.to_owned())
                })
                .collect::<BTreeSet<_>>()
        } else {
            BTreeSet::from([format!("{name}.c")])
        };
        if expected.is_empty() || expected.iter().ne(target.keys()) {
            return Err(format!("Q0 source unit inventory does not match {image}"));
        }
        target
            .iter()
            .map(|(tu, functions)| {
                if functions.keys().any(|name| !c_name(name)) {
                    return Err(format!("invalid C function name in {image}:{tu}"));
                }
                let rel = format!("corpus/src/{tu}");
                let raw =
                    self.inputs.get(&rel).ok_or_else(|| format!("no input SHA-256 for {rel}"))?;
                let digest =
                    decode_hash(raw).ok_or_else(|| format!("invalid input SHA-256 for {rel}"))?;
                Ok((tu.clone(), digest))
            })
            .collect()
    }
}

pub(super) fn c_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn decode_hash(text: &str) -> Option<[u8; 32]> {
    fn digit(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    if text.len() != 64 {
        return None;
    }
    let mut out = [0; 32];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (slot, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = digit(hi)? * 16 + digit(lo)?;
    }
    Some(out)
}

fn read_inputs(
    dir: &Path,
    relative: &str,
    found: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("{relative}: {e}"))? {
        let entry = entry.map_err(|e| format!("{relative}: {e}"))?;
        let leaf = entry.file_name();
        let leaf = leaf.to_str().ok_or("not a UTF-8 corpus input name")?;
        let p = format!("{relative}/{leaf}");
        let local = entry.path();
        // The list comes from the repository's own fixture directory, not
        // from the PDB or serialized snapshot. Do not follow links there.
        let info = fs::symlink_metadata(&local).map_err(|e| format!("{p}: {e}"))?;
        if fixtures::link(&info) {
            return Err(format!("link or reparse point in Q0 fixture directory: {p}"));
        }
        if info.is_dir() {
            read_inputs(&local, &p, found)?;
        } else if info.is_file() && (leaf.ends_with(".c") || leaf.ends_with(".h")) {
            let bytes =
                vect_perf::recorded_path::read_own(&local).map_err(|e| format!("{p}: {e}"))?;
            found.insert(p, sha256(&bytes));
        }
    }
    Ok(())
}

pub(super) fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}
