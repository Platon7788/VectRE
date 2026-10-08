//! Bounded RSDS attachment metadata over the already parsed PE.
//! The rdex facts facade currently exposes the directory geometry but not
//! its debug reader. This adapter reads only CodeView linkage, never symbols.
//! Temporary: format parsing belongs to rdex — request R30 in
//! `docs/handoff/2026-09-23-remu64-requests.md`; when the fact lands this
//! module is replaced by it.
use crate::Image;

/// Linker's CodeView identity and recorded PDB filename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeView {
    /// GUID in RSDS file byte order (UUID little-endian fields).
    pub guid: [u8; 16],
    pub age: u32,
    pub filename: String,
}

/// RSDS metadata. Missing identity is distinct from malformed metadata.
pub fn codeview(image: &Image) -> Result<Option<CodeView>, String> {
    let Some(pe) = image.pe() else { return Ok(None) };
    let Some((rva, size)) = pe.data_directory(6) else { return Ok(None) };
    if rva == 0 && size == 0 {
        return Ok(None);
    }
    if rva == 0 || size == 0 || size % 28 != 0 || size / 28 > 4096 {
        return Err("invalid or over-budget PE debug directory".into());
    }
    let address =
        image.base().checked_add(u64::from(rva)).ok_or("PE debug directory address overflow")?;
    let records =
        image.bytes_at(address, size as usize).ok_or("PE debug directory outside mapped image")?;
    let mut found = None;
    for record in records.as_chunks::<28>().0 {
        let u32_at = |i| u32::from_le_bytes(record[i..i + 4].try_into().unwrap());
        if u32_at(12) != 2 {
            continue;
        }
        let len = u32_at(16);
        let rva = u32_at(20);
        if !(4..=65536).contains(&len) || rva == 0 {
            return Err("invalid or unsupported CodeView payload location/size".into());
        }
        let address =
            image.base().checked_add(u64::from(rva)).ok_or("CodeView address overflow")?;
        let bytes =
            image.bytes_at(address, len as usize).ok_or("CodeView payload outside mapped image")?;
        if &bytes[..4] != b"RSDS" {
            continue;
        }
        if bytes.len() < 25 {
            return Err("truncated RSDS identity".into());
        }
        let path = &bytes[24..];
        let end = path.iter().position(|&b| b == 0).ok_or("unterminated RSDS filename")?;
        if end == 0 || end > 4096 {
            return Err("invalid RSDS filename length".into());
        }
        let identity = CodeView {
            guid: bytes[4..20].try_into().unwrap(),
            age: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
            filename: String::from_utf8_lossy(&path[..end]).into_owned(),
        };
        if found.as_ref().is_some_and(|old| old != &identity) {
            return Err("ambiguous RSDS identities".into());
        }
        found = Some(identity);
    }
    Ok(found)
}

/// Only the basename may be searched next to an image. Build-machine paths
/// from RSDS never grant access to a share, device, parent, or alternate stream.
pub fn pdb_basename(recorded: &str) -> Option<&str> {
    let name = recorded.rsplit(['\\', '/']).next()?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.chars().any(|c| c.is_control() || ":*?\"<>|".contains(c))
        || name.ends_with([' ', '.'])
        || !name.to_ascii_lowercase().ends_with(".pdb")
    {
        return None;
    }
    let stem = name.split('.').next()?.trim_end().to_ascii_uppercase();
    if ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
        || stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")).is_some_and(|suffix| {
            matches!(suffix, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        })
    {
        return None;
    }
    Some(name)
}
