//! Refuse redirected paths before opening or creating comparison data.
use std::{
    fs::{self, File, Metadata},
    io::Read,
    path::{Component, Path},
};

use anyhow::{Context, Result, bail, ensure};

pub(super) fn allowed_drive(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::path::Prefix;
        matches!(path.components().next(), Some(Component::Prefix(p))
            if matches!(p.kind(), Prefix::Disk(d @ (b'D' | b'd' | b'E' | b'e'))
                if super::provenance::fixed_drive(d)))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

pub(super) fn is_redirect(m: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}

/// Walk from the local drive outward, checking each ancestor before touching
/// its child. A canonicalized name alone would already have followed it.
pub(super) fn plain(path: &Path, directory: bool) -> Result<()> {
    ensure!(
        path.is_absolute() && allowed_drive(path),
        "expected an absolute D: or E: path: {}",
        path.display()
    );
    let mut parts = path.components().peekable();
    let mut here = std::path::PathBuf::new();
    while let Some(c) = parts.next() {
        match c {
            Component::Prefix(_) | Component::RootDir => {
                here.push(c);
                if parts.peek().is_none() {
                    bail!("a drive root is not the selected object: {}", path.display());
                }
            }
            Component::Normal(_) => {
                here.push(c);
                let m = fs::symlink_metadata(&here)
                    .with_context(|| format!("inspect {}", here.display()))?;
                ensure!(!is_redirect(&m), "reparse point is not allowed: {}", here.display());
                if parts.peek().is_some() || directory {
                    ensure!(m.is_dir(), "expected directory: {}", here.display());
                } else {
                    ensure!(m.is_file(), "expected file: {}", here.display());
                }
            }
            Component::ParentDir | Component::CurDir => {
                bail!("non-normal selected path: {}", path.display())
            }
        }
    }
    Ok(())
}

pub(super) fn read_small(path: &Path, limit: u64) -> Result<String> {
    plain(path, false)?;
    let mut text = String::new();
    File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(limit + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("read UTF-8 {}", path.display()))?;
    ensure!((text.len() as u64) <= limit, "oversize file: {}", path.display());
    Ok(text)
}

pub(super) fn require_same_path(a: &Path, b: &Path) -> Result<()> {
    plain(a, true)?;
    plain(b, true)?;
    ensure!(
        fs::canonicalize(a)? == fs::canonicalize(b)?,
        "different physical directories: {} and {}",
        a.display(),
        b.display()
    );
    Ok(())
}

pub(super) fn create_dir(parent: &Path, name: &str) -> Result<std::path::PathBuf> {
    plain(parent, true)?;
    ensure!(
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "unsafe new directory name"
    );
    let child = parent.join(name);
    fs::create_dir(&child)
        .with_context(|| format!("create isolated directory {}", child.display()))?;
    plain(&child, true)?;
    Ok(child)
}
