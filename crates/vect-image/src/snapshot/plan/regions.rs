//! Регионы папки: файл, права, дыры (v2), пересечения с модулями и друг с
//! другом; куски памяти — в незанятых адресах.

use std::path::Path;

use rdex::facts::Permission;

use super::super::SnapshotRegion;
use super::super::diag::{Code, Diags};
use super::super::manifest::{self, RegionEntry};
use super::super::memory::Piece;
use super::{inside, protection, shown, space_end};
use crate::pe::Section;

/// Регион — отображённая секция файла: v2 `type: mapped`, v1 — подсказка
/// дампера `MappedSection` (тип v2 сильнее подсказки).
fn is_mapped_section(r: &RegionEntry) -> bool {
    match r.kind.as_deref() {
        Some(kind) => kind.eq_ignore_ascii_case("mapped"),
        None => r.category.as_deref().is_some_and(|c| c.eq_ignore_ascii_case("MappedSection")),
    }
}

/// `[s, e)` без занятых `claimed` (по возрастанию, не пересекаются).
fn uncovered(claimed: &[(u64, u64)], s: u64, e: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut at = s;
    let first = claimed.partition_point(|c| c.1 <= s);
    for &(cs, ce) in &claimed[first..] {
        if cs >= e {
            break;
        }
        if cs > at {
            out.push((at, cs));
        }
        at = at.max(ce);
    }
    if at < e {
        out.push((at, e));
    }
    out
}

/// Отобразить регионы в адреса, не занятые модулями (`modules`, по
/// возрастанию) и уже принятыми регионами. Возвращает паспорт регионов.
#[allow(clippy::too_many_arguments)]
pub(super) fn place(
    folder: &Path,
    entries: &[RegionEntry],
    bits: u32,
    modules: &[(u64, u64)],
    pieces: &mut Vec<Piece>,
    sections: &mut Vec<Section>,
    read_only: &mut Vec<(u64, u64)>,
    diags: &mut Diags,
) -> Vec<SnapshotRegion> {
    let mut list: Vec<(u64, &RegionEntry)> = Vec::with_capacity(entries.len());
    for r in entries {
        match manifest::address(r.base.as_ref()) {
            Some(Ok(b)) => list.push((b, r)),
            Some(Err(bad)) => diags.push(Code::BadAddress, format!("region base {bad}")),
            None => diags.push(Code::BadAddress, format!("region without base: {:?}", r.file)),
        }
    }
    list.sort_by_key(|(b, _)| *b);
    let mut info = Vec::with_capacity(list.len());
    // Конец последнего принятого региона: регионы идут по базе, и
    // пересечься с принятым может только он.
    let mut floor = 0u64;
    for (base, r) in list {
        let size = r.size.unwrap_or(0);
        let mut region = SnapshotRegion {
            base,
            size,
            protection: r.protection.clone().unwrap_or_default(),
            category: r.category.clone(),
            kind: r.kind.clone(),
            hints: r.hints.clone(),
            file: r.file.clone(),
            non_resident_bytes: r.non_resident_bytes.unwrap_or(0),
            holes: r.holes.iter().map(|h| (h.offset, h.size)).collect(),
            mapped: 0,
        };
        let label = r.file.as_deref().map_or_else(|| format!("{base:#x}"), |f| shown(f).to_owned());
        place_one(
            folder,
            r,
            base,
            size,
            bits,
            &label,
            modules,
            &mut floor,
            &mut region,
            pieces,
            sections,
            read_only,
            diags,
        );
        info.push(region);
    }
    info
}

#[allow(clippy::too_many_arguments)]
fn place_one(
    folder: &Path,
    r: &RegionEntry,
    base: u64,
    size: u64,
    bits: u32,
    label: &str,
    modules: &[(u64, u64)],
    floor: &mut u64,
    region: &mut SnapshotRegion,
    pieces: &mut Vec<Piece>,
    sections: &mut Vec<Section>,
    read_only: &mut Vec<(u64, u64)>,
    diags: &mut Diags,
) {
    let Some(file) = r.file.as_deref() else {
        let why = r.skip_reason.as_deref().unwrap_or("no file");
        diags.push(Code::RegionNotDumped, format!("{base:#x}+{size:#x}: {why}"));
        return;
    };
    let Some(path) = inside(folder, file) else {
        diags.push(Code::UnsafePath, format!("{file:?}"));
        return;
    };
    let len = match std::fs::metadata(&path) {
        Ok(m) if m.is_file() => m.len(),
        Ok(_) => {
            diags.push(Code::FileMissing, format!("{label}: not a file"));
            return;
        }
        Err(e) => {
            diags.push(Code::FileMissing, format!("{label}: {e}"));
            return;
        }
    };
    if size == 0 || len != size {
        diags.push(Code::SizeMismatch, format!("{label}: file {len}, manifest {size}"));
    }
    let len = len.min(size);
    if len == 0 {
        return;
    }
    if u128::from(base) + u128::from(len) > space_end(bits) {
        diags.push(Code::OutOfSpace, format!("{label} at {base:#x}+{len:#x}"));
        return;
    }
    let shown_prot = r.protection.as_deref().unwrap_or("");
    let perms = protection(shown_prot).unwrap_or_else(|| {
        diags.push(Code::UnknownProtection, format!("{label}: {shown_prot:?}"));
        Permission::READ
    });
    if region.non_resident_bytes > 0 && region.holes.is_empty() {
        diags.push(Code::NonResident, format!("{label}: {} bytes", region.non_resident_bytes));
    }
    // Куски файла: без дыр (v2), без занятого модулями, без занятого
    // предыдущим регионом.
    let mut keep: Vec<(u64, u64)> = vec![(base, base + len)];
    let mut holes: Vec<(u64, u64)> = Vec::new();
    for &(off, n) in &region.holes {
        match off.checked_add(n).filter(|&e| e <= size) {
            Some(e) if n > 0 => holes.push((base + off, base + e)),
            _ => diags.push(Code::BadHole, format!("{label}: +{off:#x} size {n:#x}")),
        }
    }
    holes.sort_unstable();
    keep = keep.into_iter().flat_map(|(s, e)| uncovered(&holes, s, e)).collect();
    let before: u64 = keep.iter().map(|(s, e)| e - s).sum();
    keep = keep.into_iter().flat_map(|(s, e)| uncovered(modules, s, e)).collect();
    let after_modules: u64 = keep.iter().map(|(s, e)| e - s).sum();
    if after_modules < before {
        diags.push(Code::RegionOverlapsModule, label.to_owned());
    }
    if base < *floor {
        let prev = [(0, *floor)];
        keep = keep.into_iter().flat_map(|(s, e)| uncovered(&prev, s, e)).collect();
        diags.push(Code::RegionOverlap, label.to_owned());
    }
    *floor = (*floor).max(base + len);
    // RGN-2: исполняемый регион — код (`RX` / `RWX`, у дампера —
    // `UnpackedCodeCandidate`), кроме отображённой секции файла: она по
    // умолчанию не разбирается (строка `RGN0038`; прочитать её кодом —
    // открыть файл региона отдельно, RGN-3).
    let code = perms.contains(Permission::EXEC) && !is_mapped_section(r);
    if perms.contains(Permission::EXEC) && !code {
        diags.push(Code::MappedExecutable, format!("{label} ({len:#x} bytes)"));
    }
    for (s, e) in keep {
        pieces.push(Piece::new(s, e - s, path.clone(), s - base, perms));
        sections.push(Section { name: String::new(), start: s, end: e, executable: code });
        if !perms.contains(Permission::WRITE) {
            read_only.push((s, e));
        }
        region.mapped += e - s;
    }
}
