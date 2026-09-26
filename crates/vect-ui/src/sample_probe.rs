//! Lightweight sample probe: PE/MDMP headers + optional VERSION_INFO.
//!
//! Runs before function discovery so the open-sample modal can show primary
//! facts without waiting for the full functions list.

use std::path::{Path, PathBuf};

use rdex::facts::PeInspect;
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

/// One PE/minidump section for the left-stack table.
///
/// `executable` — из characteristic'ов секции PE (IMAGE_SCN_MEM_EXECUTE),
/// нужен для B9b «Make function here», чтобы отбросить P на data-адресе
/// без дорогой перепробы. Для минидампов, где `sections()` парсится
/// иначе, поле выставляется по эвристике: `.text*` — да, остальное — нет.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionInfo {
    pub name: String,
    /// Virtual address (preferred base + RVA).
    pub start: u64,
    pub end: u64,
    pub executable: bool,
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
    pub sections: Vec<SectionInfo>,
    pub pdb: Option<PathBuf>,
    pub version: VersionInfo,
    /// For minidumps: module count when cheap to know; else None.
    pub module_count: Option<usize>,
    pub captured_bytes: Option<u64>,
}

impl SampleProbe {
    pub fn probe(path: &Path) -> Result<Self, String> {
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("sample").to_string();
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
    _bytes: &[u8],
    pdb: Option<PathBuf>,
) -> Result<SampleProbe, String> {
    // Dumps go through the path-open path: rdex maps the file with mmap
    // instead of copying its bytes (a real minidump can be gigabytes).
    // `Image::open` on bytes deliberately refuses `MDMP` with
    // "opened by path", which used to surface here as
    // "not a usable minidump" for every real cdb-produced dump — the
    // reason Grok's 2026-09-22 minidump gap-list saw
    // `sample probe: not a usable minidump` on his sleeper.exe .dmp.
    // R8: с флагом отмены задания — закрытая вкладка останавливает разбор.
    let image = crate::worker::open_job_image(path).map_err(|e| e.to_string())?;
    let modules = image.modules();
    Ok(SampleProbe {
        path: path.to_path_buf(),
        name,
        kind: ImageKind::Minidump,
        bits: image.bits(),
        base: image.base(),
        entry: image.entry_point(),
        entry_rva: image.entry_point().map(|e| e.saturating_sub(image.base()) as u32),
        size_of_image: image.end().saturating_sub(image.base()),
        file_size,
        timestamp: None,
        subsystem: None,
        // D2-B2 (аудит 2026-09-23): без cap. Раньше стояло `.take(32)` —
        // packed DLL (VMProtect: `.vmp0..vmp7` + host-секции) имеют > 32
        // и все секции за 32-й индексом становились невидимыми для
        // навигатора и `ListingDoc` (chunks для них не запрашивались).
        // PE-спека ограничивает `.NumberOfSections` 16-битным полем, а на
        // практике сотни секций — редкость; полный список не создаёт
        // проблем.
        // Регионы модулей — по их таблице секций (`Image::listing_sections`):
        // навигатор и документ листинга видят те же куски, что воркер.
        sections: image
            .listing_sections()
            .iter()
            .map(|s| SectionInfo {
                name: s.name.clone(),
                start: s.start,
                end: s.end,
                executable: s.executable,
            })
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
    let info = PeInspect::from_bytes(bytes).map_err(|e| e.to_string())?;
    let bits = info.bits();
    let base = info.preferred_base;
    let entry_rva = info.entry_point_rva;
    let entry = info.entry_va();
    let version = extract_version_info(bytes);
    Ok(SampleProbe {
        path: path.to_path_buf(),
        name,
        kind: ImageKind::Pe,
        bits,
        base,
        entry,
        entry_rva: (entry_rva != 0).then_some(entry_rva),
        size_of_image: u64::from(info.size_of_image),
        file_size,
        timestamp: (info.time_date_stamp != 0).then_some(info.time_date_stamp),
        subsystem: (info.subsystem != 0).then_some(info.subsystem),
        // D2-B2: cap `.take(32)` снят — см. `probe_minidump`.
        sections: match vect_image::Image::open(bytes) {
            Ok(image) => image
                .sections()
                .iter()
                .map(|s| SectionInfo {
                    name: s.name.clone(),
                    start: s.start,
                    end: s.end,
                    executable: s.executable,
                })
                .collect(),
            Err(_) => info
                .section_names
                .into_iter()
                .map(|name| SectionInfo {
                    // Fallback без разбора образа: адресов у нас нет
                    // → `executable` роли не играет (B9b проверит по
                    // диапазону, а диапазон нулевой — не пройдёт).
                    executable: name.starts_with(".text"),
                    name,
                    start: 0,
                    end: 0,
                })
                .collect(),
        },
        pdb,
        version,
        module_count: None,
        captured_bytes: None,
    })
}

/// Best-effort UTF-16LE StringFileInfo keys inside the file.
fn extract_version_info(bytes: &[u8]) -> VersionInfo {
    VersionInfo {
        file_version: utf16_value_after(bytes, "FileVersion"),
        product_version: utf16_value_after(bytes, "ProductVersion"),
        company: utf16_value_after(bytes, "CompanyName"),
        description: utf16_value_after(bytes, "FileDescription"),
        original_filename: utf16_value_after(bytes, "OriginalFilename"),
    }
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
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/cond-x64-Od.exe");
        if !vect_image::test_input::present(&path) {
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
