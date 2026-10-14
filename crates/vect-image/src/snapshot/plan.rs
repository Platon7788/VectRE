//! Манифест → куски памяти, модули, секции и находки. Порядок: модули (их
//! байты главнее), затем регионы в незанятых адресах.

use std::path::{Component, Path, PathBuf};

use rdex::facts::{MemoryTrait, PeInspect, Permission, mapped_headers};

use super::diag::{Code, Diags, refusal};
use super::manifest::{self, DumpManifest, ModuleEntry, RegionEntry, RegionsManifest};
use super::memory::SnapshotMemory;
use super::{MANIFEST_NAME, Opened, SnapshotInfo, SnapshotModule};
use crate::cancel::Cancel;
use crate::minidump::{DumpImage, DumpMeta, file_name_of};
use crate::pe::{ImageError, Module, Section};

mod modules;
mod regions;

/// Сколько байт заголовка модуля читается для `PeInspect` и таблицы секций.
pub(super) const HEAD_BYTES: u64 = 64 << 10;

/// Имя файла регионов, если манифест v1 его не назвал.
const REGIONS_NAME: &str = "regions_manifest.json";

/// Модуль, принятый к отображению.
pub(super) struct ModuleCand {
    pub name: String,
    pub file: String,
    pub path: PathBuf,
    pub base: u64,
    /// Размер по манифесту (или длина файла).
    pub size: u64,
    /// Сколько байт отображать (≤ длины файла).
    pub len: u64,
    pub base_from_manifest: bool,
    pub is_main: bool,
    /// Первые байты файла: заголовки и таблица секций.
    pub head: Vec<u8>,
}

fn refuse(code: Code, detail: impl std::fmt::Display) -> ImageError {
    ImageError::NotASnapshot(refusal(code, detail))
}

/// Путь файла `name` в папке `folder` — только относительный и вниз:
/// абсолютный, с диском, `..` или пустой — `None`.
pub(super) fn inside(folder: &Path, name: &str) -> Option<PathBuf> {
    let rel = Path::new(name);
    let mut parts = rel.components().peekable();
    parts.peek()?;
    rel.components().all(|c| matches!(c, Component::Normal(_))).then(|| folder.join(rel))
}

/// Предел адресов процесса: 2^32 у 32-битного, 2^64 у 64-битного.
pub(super) fn space_end(bits: u32) -> u128 {
    1u128 << bits
}

/// Права по строке дампера: `R`, `RW`, `RX`, `RWX`, `WC` (копия при
/// записи), `WCX`, `X`, `NA`. Неизвестная — `None`.
pub(super) fn protection(s: &str) -> Option<Permission> {
    let t = s.trim().to_ascii_uppercase();
    let mut p = Permission::NONE;
    match t.as_str() {
        "NA" | "NOACCESS" | "-" => return Some(p),
        "" => return None,
        _ => {}
    }
    let mut rest = t.as_str();
    if let Some(r) = rest.strip_prefix("WC") {
        p |= Permission::READ | Permission::WRITE;
        rest = r;
    }
    for c in rest.chars() {
        p |= match c {
            'R' => Permission::READ,
            'W' => Permission::WRITE | Permission::READ,
            'X' => Permission::EXEC,
            _ => return None,
        };
    }
    Some(p)
}

pub(super) fn open(folder: &Path, cancel: &Cancel) -> Result<Opened, ImageError> {
    let mut diags = Diags::default();
    let dm: DumpManifest =
        manifest::read(&folder.join(MANIFEST_NAME)).map_err(|(c, why)| refuse(c, why))?;
    let schema = dm.schema_version.ok_or_else(|| refuse(Code::Schema, "no schema_version"))?;
    if schema > 2 {
        diags.push(
            Code::Schema,
            format!("version {schema} is newer than 2: only the fields of 2 are read"),
        );
    }
    if let Some(status) = dm.dump_status.as_deref().filter(|s| *s != "ok") {
        diags.push(Code::DumpStatus, status);
    }
    if dm.dumper.as_ref().and_then(|d| d.process_suspended) == Some(false) {
        diags.push(Code::NotSuspended, "dumper.process_suspended = false");
    }
    let regions_entries = regions_of(folder, &dm, &mut diags)?;
    let declared_bits = dm.process.as_ref().and_then(|p| p.bitness).or(regions_entries.1);
    let entries = module_entries(&dm);
    let main_base = manifest::address(dm.image_base_main.as_ref()).and_then(Result::ok);
    let mut mods = modules::collect(folder, &entries, main_base, cancel, &mut diags)?;
    let bits = match declared_bits {
        Some(b @ (32 | 64)) => b as u32,
        _ => match mods.iter().find(|m| m.is_main).or(mods.first()) {
            Some(m) => modules::head_bits(&m.head)
                .ok_or_else(|| refuse(Code::NoBitness, "process.bitness"))?,
            None => return Err(refuse(Code::NoBitness, "no process.bitness and no module")),
        },
    };
    modules::check(&mut mods, bits, &mut diags);
    let (mut pieces, mut sections, mut read_only) = modules::pieces(&mods);
    let claimed: Vec<(u64, u64)> = mods.iter().map(|m| (m.base, m.base + m.len)).collect();
    let region_info = regions::place(
        folder,
        &regions_entries.0,
        bits,
        &claimed,
        &mut pieces,
        &mut sections,
        &mut read_only,
        &mut diags,
    );
    if pieces.is_empty() {
        return Err(refuse(Code::NothingMapped, folder.display()));
    }
    let memory = SnapshotMemory::new(pieces);
    let end = memory.pieces().iter().map(|p| p.end()).max().unwrap_or(0);
    let main = mods.iter().find(|m| m.is_main);
    let base = main.map(|m| m.base).or(main_base).unwrap_or_else(|| memory.pieces()[0].start);
    let entry = main.and_then(|m| {
        let h = mapped_headers(&memory, m.base).ok()?;
        (h.entry_rva != 0).then(|| m.base.checked_add(u64::from(h.entry_rva)))?
    });
    // Модули — главный первым (точка входа образа — его), дальше по базе.
    mods.sort_by_key(|m| (!m.is_main, m.base));
    let modules: Vec<Module> =
        mods.iter().map(|m| Module { name: m.name.clone(), base: m.base, size: m.len }).collect();
    let mut info = SnapshotInfo {
        folder: folder.to_path_buf(),
        schema_version: schema,
        process_name: dm.process.as_ref().and_then(|p| p.name.clone()),
        pid: dm.process.as_ref().and_then(|p| p.pid),
        bitness: bits,
        wow64: dm.process.as_ref().and_then(|p| p.wow64),
        dump_status: dm.dump_status.clone(),
        dumper: dm.dumper.as_ref().and_then(|d| {
            let name = d.name.clone()?;
            Some(match &d.version {
                Some(v) => format!("{name} {v}"),
                None => name,
            })
        }),
        captured_utc: dm.dumper.as_ref().and_then(|d| d.captured_utc.clone()),
        process_suspended: dm.dumper.as_ref().and_then(|d| d.process_suspended),
        modules: mods
            .iter()
            .map(|m| SnapshotModule {
                name: m.name.clone(),
                file: m.file.clone(),
                base: m.base,
                size: m.size,
                mapped: m.len,
                base_from_manifest: m.base_from_manifest,
            })
            .collect(),
        skipped_modules: modules::skipped(&entries),
        regions: region_info,
    };
    info.modules.sort_by_key(|m| m.base);
    let mut named: Vec<Section> = Vec::new();
    let mut anon: Vec<Section> = Vec::new();
    for s in sections {
        if s.name.is_empty() { anon.push(s) } else { named.push(s) }
    }
    named.sort_by_key(|s| s.start);
    anon.sort_by_key(|s| s.start);
    named.append(&mut anon);
    read_only.sort_unstable();
    let dump = DumpImage::from_snapshot(memory, bits, base, end, entry, read_only);
    let meta = DumpMeta { snapshot: Some(Box::new(info)), ..DumpMeta::default() };
    Ok(Opened { dump, sections: named, modules, meta, diagnostics: diags.lines() })
}

/// Модули манифеста: v2 `modules[]`, иначе `main` + `sidecars[]`.
/// Второй элемент — главный ли.
fn module_entries(dm: &DumpManifest) -> Vec<(&ModuleEntry, bool)> {
    if let Some(list) = &dm.modules {
        let main_name = dm.process.as_ref().and_then(|p| p.name.as_deref());
        let main_base = manifest::address(dm.image_base_main.as_ref()).and_then(Result::ok);
        let is_main = |m: &ModuleEntry| {
            let by_base = main_base.is_some()
                && manifest::address(m.base.as_ref()).and_then(Result::ok) == main_base;
            by_base
                || (main_base.is_none()
                    && m.name.as_deref().is_some()
                    && m.name.as_deref() == main_name)
        };
        let mut seen_main = false;
        return list
            .iter()
            .map(|m| {
                let main = !seen_main && is_main(m);
                seen_main |= main;
                (m, main)
            })
            .collect();
    }
    dm.main.iter().map(|m| (m, true)).chain(dm.sidecars.iter().map(|m| (m, false))).collect()
}

/// Регионы: v2 в главном манифесте, иначе файл регионов (назван
/// `loose_regions_manifest` или лежит под обычным именем). Второй элемент —
/// разрядность из файла регионов.
fn regions_of(
    folder: &Path,
    dm: &DumpManifest,
    diags: &mut Diags,
) -> Result<(Vec<RegionEntry>, Option<u64>), ImageError> {
    if dm.regions.is_some() && dm.loose_regions_manifest.is_none() {
        return Ok((dm.regions.clone().unwrap_or_default(), None));
    }
    let named = dm.loose_regions_manifest.as_deref();
    let name = named.unwrap_or(REGIONS_NAME);
    let Some(path) = inside(folder, name) else {
        diags.push(Code::UnsafePath, name);
        return Ok((Vec::new(), None));
    };
    if !path.is_file() {
        if named.is_some() {
            diags.push(Code::NoRegionsFile, name);
        }
        return Ok((Vec::new(), None));
    }
    let rm: RegionsManifest = match manifest::read(&path) {
        Ok(rm) => rm,
        Err((code, why)) => {
            diags.push(code, why);
            return Ok((Vec::new(), None));
        }
    };
    let mut list = rm.regions;
    list.extend(dm.regions.iter().flatten().cloned());
    Ok((list, rm.bitness))
}

/// Имя для строк диагностики: имя файла пути.
pub(super) fn shown(path: &str) -> &str {
    file_name_of(path)
}

/// Память только с заголовком модуля по его базе — для таблицы секций до
/// того, как собрана память всей папки.
pub(super) struct HeadMemory<'a> {
    pub base: u64,
    pub bytes: &'a [u8],
}

impl MemoryTrait for HeadMemory<'_> {
    fn find_region(&self, addr: u64) -> Option<rdex::facts::MemoryRegionRef<'_>> {
        let off = addr.checked_sub(self.base)?;
        (off < self.bytes.len() as u64).then_some(rdex::facts::MemoryRegionRef {
            address: self.base,
            data: self.bytes,
            permissions: Permission::READ,
        })
    }
    fn find_region_mut(&mut self, _addr: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.find_region(addr).map(|r| r.permissions).ok_or(remu64::EmulatorError::UnmappedMemory {
            address: addr,
            size: 1,
            kind: remu64::AccessKind::Read,
        })
    }
    fn map(&mut self, _: u64, _: usize, _: Permission) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument("read-only".into()))
    }
    fn unmap(&mut self, _: u64, _: usize) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument("read-only".into()))
    }
    fn protect(&mut self, _: u64, _: usize, _: Permission) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument("read-only".into()))
    }
}

/// Заголовок файла модуля через rdex: `None` — не PE.
pub(super) fn inspect(head: &[u8]) -> Option<PeInspect> {
    PeInspect::from_bytes(head).ok()
}

/// `bitness` файла регионов папки (RGN-3: разрядность региона по имени),
/// находки чтения — мимо.
pub(super) fn regions_bitness(folder: &Path, dm: &DumpManifest) -> Option<u64> {
    regions_of(folder, dm, &mut Diags::default()).ok()?.1
}
