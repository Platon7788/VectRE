//! Lightweight sample probe: PE/MDMP headers + optional VERSION_INFO.
//!
//! Runs before function discovery so the open-sample modal can show primary
//! facts without waiting for the full functions list.

use std::path::{Path, PathBuf};

use vect_project::ImageKind;

/// VERSIONINFO strings when the PE resource is present and readable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionInfo {
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub company: Option<String>,
    pub description: Option<String>,
    pub original_filename: Option<String>,
}

/// Primary facts for the open-sample modal (pre-functions).
#[derive(Debug, Clone)]
pub struct SampleProbe {
    pub path: PathBuf,
    pub name: String,
    pub kind: ImageKind,
    pub bits: u32,
    pub base: u64,
    pub entry: Option<u64>,
    pub entry_rva: Option<u32>,
    pub size_of_image: u64,
    pub file_size: u64,
    /// COFF TimeDateStamp (seconds since 1970), when present.
    pub timestamp: Option<u32>,
    /// IMAGE_SUBSYSTEM_* value.
    pub subsystem: Option<u16>,
    pub sections: Vec<String>,
    pub pdb: Option<PathBuf>,
    pub version: VersionInfo,
    /// For minidumps: module count when cheap to know; else None.
    pub module_count: Option<usize>,
    pub captured_bytes: Option<u64>,
}

impl SampleProbe {
    pub fn probe(path: &Path) -> Result<Self, String> {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("sample")
            .to_string();
        let meta = std::fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        let file_size = meta.len();
        let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let pdb = {
            let p = path.with_extension("pdb");
            p.is_file().then_some(p)
        };
        if bytes.starts_with(b"MDMP") {
            return probe_minidump(path, name, file_size, &bytes, pdb);
        }
        if bytes.starts_with(b"MZ") {
            return probe_pe(path, name, file_size, &bytes, pdb);
        }
        Err(format!("not a PE or minidump: {}", path.display()))
    }
}

fn probe_minidump(
    path: &Path,
    name: String,
    file_size: u64,
    bytes: &[u8],
    pdb: Option<PathBuf>,
) -> Result<SampleProbe, String> {
    // Full open is acceptable here: dumps are already identified, and we need
    // bits/base/entry/modules without inventing a second minidump parser.
    let image = vect_image::Image::open(bytes).map_err(|e| e.to_string())?;
    let modules = image.modules();
    Ok(SampleProbe {
        path: path.to_path_buf(),
        name,
        kind: ImageKind::Minidump,
        bits: image.bits(),
        base: image.base(),
        entry: image.entry_point(),
        entry_rva: image
            .entry_point()
            .map(|e| e.saturating_sub(image.base()) as u32),
        size_of_image: image.end().saturating_sub(image.base()),
        file_size,
        timestamp: None,
        subsystem: None,
        sections: image
            .sections()
            .iter()
            .map(|s| s.name.clone())
            .take(32)
            .collect(),
        pdb,
        version: VersionInfo::default(),
        module_count: Some(modules.len()),
        captured_bytes: Some(file_size), // approximate until DumpImage exposes captured_len via Image
    })
}

fn probe_pe(
    path: &Path,
    name: String,
    file_size: u64,
    bytes: &[u8],
    pdb: Option<PathBuf>,
) -> Result<SampleProbe, String> {
    if bytes.len() < 0x40 {
        return Err("PE too small".into());
    }
    let e_lfanew = u32::from_le_bytes(bytes[0x3C..0x40].try_into().unwrap()) as usize;
    if e_lfanew + 24 > bytes.len() {
        return Err("invalid e_lfanew".into());
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err("missing PE signature".into());
    }
    let coff = e_lfanew + 4;
    let machine = u16::from_le_bytes(bytes[coff..coff + 2].try_into().unwrap());
    let n_sections = u16::from_le_bytes(bytes[coff + 2..coff + 4].try_into().unwrap()) as usize;
    let timestamp = u32::from_le_bytes(bytes[coff + 4..coff + 8].try_into().unwrap());
    let size_opt = u16::from_le_bytes(bytes[coff + 16..coff + 18].try_into().unwrap()) as usize;
    let opt = coff + 20;
    if opt + size_opt > bytes.len() {
        return Err("optional header truncated".into());
    }
    let magic = u16::from_le_bytes(bytes[opt..opt + 2].try_into().unwrap());
    let (bits, entry_rva, base, size_of_image, subsystem) = match magic {
        0x10B => {
            // PE32
            let entry = u32::from_le_bytes(bytes[opt + 16..opt + 20].try_into().unwrap());
            let base = u32::from_le_bytes(bytes[opt + 28..opt + 32].try_into().unwrap()) as u64;
            let soi = u32::from_le_bytes(bytes[opt + 56..opt + 60].try_into().unwrap()) as u64;
            let sub = u16::from_le_bytes(bytes[opt + 68..opt + 70].try_into().unwrap());
            (32u32, entry, base, soi, sub)
        }
        0x20B => {
            // PE32+
            let entry = u32::from_le_bytes(bytes[opt + 16..opt + 20].try_into().unwrap());
            let base = u64::from_le_bytes(bytes[opt + 24..opt + 32].try_into().unwrap());
            let soi = u32::from_le_bytes(bytes[opt + 56..opt + 60].try_into().unwrap()) as u64;
            let sub = u16::from_le_bytes(bytes[opt + 68..opt + 70].try_into().unwrap());
            (64u32, entry, base, soi, sub)
        }
        _ => {
            let bits = match machine {
                0x014C => 32,
                0x8664 => 64,
                _ => 0,
            };
            (bits, 0, 0, 0, 0)
        }
    };
    let bits = if bits == 0 {
        match machine {
            0x014C => 32,
            0x8664 => 64,
            _ => bits,
        }
    } else {
        bits
    };
    let sect_off = opt + size_opt;
    let mut sections = Vec::new();
    for i in 0..n_sections {
        let off = sect_off + i * 40;
        if off + 40 > bytes.len() {
            break;
        }
        let raw = &bytes[off..off + 8];
        let name = String::from_utf8_lossy(raw)
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if !name.is_empty() {
            sections.push(name);
        }
    }
    let entry = (entry_rva != 0).then_some(base.wrapping_add(u64::from(entry_rva)));
    let version = extract_version_info(bytes);
    Ok(SampleProbe {
        path: path.to_path_buf(),
        name,
        kind: ImageKind::Pe,
        bits,
        base,
        entry,
        entry_rva: (entry_rva != 0).then_some(entry_rva),
        size_of_image,
        file_size,
        timestamp: (timestamp != 0).then_some(timestamp),
        subsystem: (subsystem != 0).then_some(subsystem),
        sections,
        pdb,
        version,
        module_count: None,
        captured_bytes: None,
    })
}

/// Best-effort UTF-16LE StringFileInfo keys inside the file.
fn extract_version_info(bytes: &[u8]) -> VersionInfo {
    let mut info = VersionInfo::default();
    info.file_version = utf16_value_after(bytes, "FileVersion");
    info.product_version = utf16_value_after(bytes, "ProductVersion");
    info.company = utf16_value_after(bytes, "CompanyName");
    info.description = utf16_value_after(bytes, "FileDescription");
    info.original_filename = utf16_value_after(bytes, "OriginalFilename");
    info
}

fn utf16_value_after(hay: &[u8], key: &str) -> Option<String> {
    let mut pat = Vec::with_capacity(key.len() * 2 + 2);
    for c in key.encode_utf16() {
        pat.extend_from_slice(&c.to_le_bytes());
    }
    pat.extend_from_slice(&0u16.to_le_bytes());
    let mut i = 0usize;
    while let Some(rel) = find_slice(&hay[i..], &pat) {
        let start = i + rel + pat.len();
        // Align to 4 (VS_VERSION_INFO padding), then read UTF-16 string.
        let mut p = (start + 3) & !3;
        if p + 2 > hay.len() {
            return None;
        }
        // Sometimes an extra NUL word of padding.
        if p + 2 <= hay.len() && hay[p] == 0 && hay[p + 1] == 0 {
            p += 2;
        }
        let s = read_utf16z(hay, p)?;
        if !s.is_empty() {
            return Some(s);
        }
        i = start;
    }
    None
}

fn find_slice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn read_utf16z(bytes: &[u8], mut at: usize) -> Option<String> {
    let mut units = Vec::new();
    while at + 1 < bytes.len() {
        let u = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        at += 2;
        if u == 0 {
            break;
        }
        // Stop on clearly non-printable control-ish (except common ones)
        if units.len() > 256 {
            break;
        }
        units.push(u);
    }
    if units.is_empty() {
        return None;
    }
    String::from_utf16(&units).ok()
}

pub fn subsystem_label(sub: u16) -> &'static str {
    match sub {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows CUI",
        5 => "OS/2 CUI",
        7 => "POSIX CUI",
        9 => "Windows CE",
        10 => "EFI app",
        11 => "EFI boot",
        12 => "EFI runtime",
        13 => "EFI ROM",
        14 => "Xbox",
        16 => "Windows boot",
        _ => "Unknown",
    }
}

pub fn format_timestamp(ts: u32) -> String {
    // COFF TimeDateStamp is seconds since 1970-01-01 UTC.
    let secs = i64::from(ts);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

/// Howard Hinnant civil_from_days: z = days since Unix epoch → (Y, M, D).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64 + era * 400) as i32;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsystem_native_label() {
        assert_eq!(subsystem_label(1), "Native");
    }

    #[test]
    fn timestamp_epoch() {
        let s = format_timestamp(0);
        assert!(s.starts_with("1970-01-01"), "{s}");
    }

    #[test]
    fn probe_corpus_pe_headers() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/build/cond-x64-Od.exe");
        if !path.is_file() {
            return;
        }
        let p = SampleProbe::probe(&path).expect("probe");
        assert_eq!(p.kind, ImageKind::Pe);
        assert_eq!(p.bits, 64);
        assert!(p.base > 0, "base");
        assert!(p.entry.is_some(), "entry");
        assert!(p.entry_rva.is_some(), "entry_rva");
        assert!(p.file_size > 0);
        assert!(p.size_of_image > 0);
        assert!(p.timestamp.is_some(), "timestamp");
        assert!(p.subsystem.is_some(), "subsystem");
        assert!(!p.sections.is_empty(), "sections");
    }
}
