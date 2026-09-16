//! Minidump как read-only [`Image`](crate::Image) через публичный загрузчик rdex.
//!
//! `MinidumpLoader` открывает файл. [`Image::open`](crate::Image::open)
//! принимает байты, поэтому дамп пишется во временный файл на время разбора,
//! захваченные диапазоны копируются, файл не переживает `open`. Страницы,
//! которых в дампе нет, в диапазонах отсутствуют: [`bytes_at`](crate::Image::bytes_at)
//! возвращает `None`, не выдумывает нули и не виснет.

use std::sync::atomic::{AtomicU64, Ordering};

use rdex::minidump_loader::MinidumpLoader;
use rdex::minidump_memory::MinidumpMemory;
use rdex::process_trait::{ProcessArchitecture, ProcessTrait};
use remu64::Permission;

use crate::pe::{ImageError, Module, Section};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Captured dump memory, sparse: one range per minidump memory descriptor.
pub(crate) struct DumpImage {
    ranges: Vec<MappedRange>,
    bits: u32,
    base: u64,
    end: u64,
    entry_point: Option<u64>,
}

struct MappedRange {
    start: u64,
    bytes: Vec<u8>,
}

impl MappedRange {
    fn end(&self) -> Option<u64> {
        self.start.checked_add(self.bytes.len() as u64)
    }
}

impl DumpImage {
    pub(crate) fn bits(&self) -> u32 {
        self.bits
    }

    pub(crate) fn base(&self) -> u64 {
        self.base
    }

    pub(crate) fn end(&self) -> u64 {
        self.end
    }

    pub(crate) fn entry_point(&self) -> Option<u64> {
        self.entry_point
    }

    pub(crate) fn captured_len(&self) -> usize {
        self.ranges.iter().map(|r| r.bytes.len()).sum()
    }

    pub(crate) fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let end = addr.checked_add(len as u64)?;
        let range = self.range_containing(addr)?;
        let range_end = range.end()?;
        if end > range_end {
            return None;
        }
        let off = usize::try_from(addr - range.start).ok()?;
        Some(&range.bytes[off..off + len])
    }

    fn range_containing(&self, addr: u64) -> Option<&MappedRange> {
        let i = self.ranges.partition_point(|r| r.start <= addr);
        let i = i.checked_sub(1)?;
        let range = self.ranges.get(i)?;
        let range_end = range.end()?;
        (addr < range_end).then_some(range)
    }
}

/// Parse a minidump through [`MinidumpLoader`], then copy mapped bytes out.
pub(crate) fn open(bytes: &[u8]) -> Result<(DumpImage, Vec<Section>, Vec<Module>), ImageError> {
    let path = write_temp(bytes)?;
    let loaded = (|| {
        let loader =
            MinidumpLoader::load(&path).map_err(|e| ImageError::NotAMinidump(e.to_string()))?;
        from_loader(&loader)
    })();
    let _ = std::fs::remove_file(&path);
    loaded
}

fn write_temp(bytes: &[u8]) -> Result<std::path::PathBuf, ImageError> {
    let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("vect-image-{}-{n}.dmp", std::process::id()));
    std::fs::write(&path, bytes).map_err(|e| ImageError::NotAMinidump(e.to_string()))?;
    Ok(path)
}

fn from_loader(
    loader: &MinidumpLoader<'static>,
) -> Result<(DumpImage, Vec<Section>, Vec<Module>), ImageError> {
    let bits = match loader.get_architecture() {
        ProcessArchitecture::X86 => 32,
        ProcessArchitecture::X64 => 64,
        ProcessArchitecture::Arm64 => {
            return Err(ImageError::NotAMinidump("ARM64 minidump is not an x86 image".into()));
        }
    };

    let modules: Vec<Module> = loader
        .list_modules()
        .into_iter()
        .map(|(name, base, size)| Module { name, base, size })
        .collect();

    let memory = MinidumpMemory::new(loader.get_dump());
    let mut ranges: Vec<MappedRange> = Vec::new();
    let mut sections: Vec<Section> = Vec::new();
    for region in memory.regions() {
        if region.data.is_empty() {
            continue;
        }
        let start = region.address;
        let end = start.checked_add(region.data.len() as u64).ok_or_else(|| {
            ImageError::NotAMinidump("captured range ends past the address space".into())
        })?;
        let executable = region.permissions.contains(Permission::EXEC);
        let name = modules
            .iter()
            .find(|m| m.size != 0 && start >= m.base && start < m.base.saturating_add(m.size))
            .map(|m| file_name_of(&m.name).to_string())
            .unwrap_or_default();
        sections.push(Section { name, start, end, executable });
        ranges.push(MappedRange { start, bytes: region.data.to_vec() });
    }
    ranges.sort_by_key(|r| r.start);
    sections.sort_by_key(|s| s.start);

    // Overlap would make `bytes_at` and the page map lie; refuse rather than
    // pick a winner. Adjacent ranges are fine — they stay separate.
    for pair in ranges.windows(2) {
        let Some(first_end) = pair[0].end() else {
            return Err(ImageError::NotAMinidump(
                "captured range ends past the address space".into(),
            ));
        };
        if pair[1].start < first_end {
            return Err(ImageError::NotAMinidump("captured ranges overlap".into()));
        }
    }

    let base =
        modules.first().map(|m| m.base).or_else(|| ranges.first().map(|r| r.start)).unwrap_or(0);
    let end = ranges.iter().filter_map(MappedRange::end).max().unwrap_or(base);

    let mut dump = DumpImage { ranges, bits, base, end, entry_point: None };
    dump.entry_point = modules.first().and_then(|m| dump.mapped_entry_point(m.base));
    Ok((dump, sections, modules))
}

fn file_name_of(path: &str) -> &str {
    path.rsplit_once(['/', '\\']).map(|(_, name)| name).unwrap_or(path)
}

impl DumpImage {
    fn mapped_entry_point(&self, base: u64) -> Option<u64> {
        let headers = self.mapped_headers(base)?;
        (headers.entry_rva != 0).then(|| base.checked_add(u64::from(headers.entry_rva)))?
    }

    pub(crate) fn mapped_pe_bits(&self, base: u64) -> Option<u32> {
        Some(self.mapped_headers(base)?.bits)
    }

    pub(crate) fn mapped_data_directory(&self, base: u64, index: usize) -> Option<(u32, u32)> {
        let headers = self.mapped_headers(base)?;
        if index >= headers.n_dirs as usize {
            return None;
        }
        let at = headers.dir_at.checked_add((index as u64).checked_mul(8)?)?;
        let raw = self.bytes_at(at, 8)?;
        let rva = u32::from_le_bytes(raw.get(0..4)?.try_into().ok()?);
        let size = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?);
        (rva != 0 || size != 0).then_some((rva, size))
    }

    fn mapped_headers(&self, base: u64) -> Option<MappedHeaders> {
        let dos = self.bytes_at(base, 0x40)?;
        if dos[0] != b'M' || dos[1] != b'Z' {
            return None;
        }
        let e_lfanew = u32::from_le_bytes(dos[0x3C..0x40].try_into().ok()?);
        let nt_at = base.checked_add(u64::from(e_lfanew))?;
        let sig = self.bytes_at(nt_at, 4)?;
        if sig != b"PE\0\0" {
            return None;
        }
        let opt_at = nt_at.checked_add(24)?;
        let magic_raw = self.bytes_at(opt_at, 2)?;
        let magic = u16::from_le_bytes(magic_raw.try_into().ok()?);
        let (bits, n_dirs_off, dirs_off) = match magic {
            0x010B => (32, 0x5C, 0x60),
            0x020B => (64, 0x6C, 0x70),
            _ => return None,
        };
        let entry_raw = self.bytes_at(opt_at.checked_add(0x10)?, 4)?;
        let entry_rva = u32::from_le_bytes(entry_raw.try_into().ok()?);
        let n_raw = self.bytes_at(opt_at.checked_add(n_dirs_off)?, 4)?;
        let n_dirs = u32::from_le_bytes(n_raw.try_into().ok()?);
        let dir_at = opt_at.checked_add(dirs_off)?;
        Some(MappedHeaders { bits, entry_rva, n_dirs, dir_at })
    }
}

struct MappedHeaders {
    bits: u32,
    entry_rva: u32,
    n_dirs: u32,
    dir_at: u64,
}
