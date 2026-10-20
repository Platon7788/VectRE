//! Паспорт папки для баннера, списков модулей и регионов и MCP — наша
//! модель поверх `snap.folder_passport()` rdex (F24): что сказал дампер и
//! что из этого отображено.

use std::path::{Path, PathBuf};

use rdex::facts::{FolderPassport, FolderRegionKind, ProcessSnapshot, ProcessWorlds};

use crate::pe::Module;

/// Что о снимке сказал манифест и что из него вышло.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Папка дампа.
    pub folder: PathBuf,
    /// `schema_version` манифеста (1, 2).
    pub schema_version: u64,
    pub process_name: Option<String>,
    pub pid: Option<u64>,
    /// 32 или 64.
    pub bitness: u32,
    /// 32-битный процесс на 64-битной ОС (по мирам снимка).
    pub wow64: Option<bool>,
    pub dump_status: Option<String>,
    /// v2: `dumper.name` и `dumper.version`.
    pub dumper: Option<String>,
    pub captured_utc: Option<String>,
    /// v2: были ли потоки остановлены на время снятия.
    pub process_suspended: Option<bool>,
    /// Отображённые модули, по возрастанию базы.
    pub modules: Vec<SnapshotModule>,
    /// Модули, пропущенные дампером, — с причиной.
    pub skipped_modules: Vec<SkippedModule>,
    /// Все регионы паспорта, по возрастанию базы, — и те, что не
    /// отображены (`mapped == 0`).
    pub regions: Vec<SnapshotRegion>,
}

/// Модуль снимка.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotModule {
    pub name: String,
    /// Файл захваченных байтов модуля в папке.
    pub file: String,
    pub base: u64,
    /// Исходный `SizeOfImage`.
    pub size: u64,
    /// Сколько байт модуля отображено (захвачено).
    pub mapped: u64,
    /// База из манифеста (v2), а не из заголовка (v1).
    pub base_from_manifest: bool,
}

/// Модуль, пропущенный дампером.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedModule {
    pub name: String,
    pub reason: String,
}

/// Регион снимка: факты дампера (база, размер, права) и его подсказки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRegion {
    pub base: u64,
    pub size: u64,
    /// `protection` как записал дампер (`RW`, `RX`, …; у v2 без написания —
    /// сырое `protect` в hex).
    pub protection: String,
    /// Подсказка дампера: `DataMemoryWritable`, `MappedSection`, …
    pub category: Option<String>,
    /// Что за память: `image` / `mapped` / `private` (или как написал дампер).
    pub kind: Option<String>,
    /// Подсказки дампера — не факты.
    pub hints: Vec<String>,
    /// Файл региона; `None` — регион перечислен, но не записан.
    pub file: Option<String>,
    /// Дыры `(смещение, размер)` — байтов там нет.
    pub holes: Vec<(u64, u64)>,
    /// Сколько байт региона отображено.
    pub mapped: u64,
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned())
}

fn kind_text(kind: &FolderRegionKind) -> String {
    match kind {
        FolderRegionKind::Image => "image".into(),
        FolderRegionKind::Mapped => "mapped".into(),
        FolderRegionKind::Private => "private".into(),
        FolderRegionKind::Other(raw) => raw.clone(),
        _ => "?".into(),
    }
}

/// Сколько байт `[base, base + size)` захвачено (`captured` — по
/// возрастанию, слиты).
fn captured_in(captured: &[(u64, u64)], base: u64, size: u64) -> u64 {
    let end = base.saturating_add(size);
    let first = captured.partition_point(|r| r.1 <= base);
    captured[first..]
        .iter()
        .take_while(|r| r.0 < end)
        .map(|&(s, e)| e.min(end) - s.max(base))
        .sum()
}

/// Паспорт образа: модули — те, что образ показывает (`shown`).
pub(super) fn of(
    snap: &ProcessSnapshot,
    p: &FolderPassport,
    shown: &[Module],
    two_worlds: bool,
) -> SnapshotInfo {
    let captured = snap.captured_ranges();
    let mut modules: Vec<SnapshotModule> = p
        .modules
        .iter()
        .filter(|m| m.in_snapshot && shown.iter().any(|s| s.base == m.base))
        .map(|m| SnapshotModule {
            name: m.name.clone(),
            file: m.captured_file.as_deref().map(file_name).unwrap_or_default(),
            base: m.base,
            size: m.size,
            mapped: captured_in(captured, m.base, m.size),
            base_from_manifest: p.schema_version >= 2,
        })
        .collect();
    modules.sort_by_key(|m| m.base);
    let dumper = p.dumper.as_ref();
    SnapshotInfo {
        folder: p.folder.clone(),
        schema_version: u64::from(p.schema_version),
        process_name: p.process.name.clone(),
        pid: p.process.pid.map(u64::from),
        bitness: p.process.bitness,
        wow64: Some(two_worlds || matches!(snap.worlds(), ProcessWorlds::Wow64GuestOnly)),
        dump_status: p.dump_status.clone(),
        dumper: dumper.and_then(|d| {
            let name = d.name.clone()?;
            Some(match &d.version {
                Some(v) => format!("{name} {v}"),
                None => name,
            })
        }),
        captured_utc: dumper.and_then(|d| d.captured_utc.clone()),
        process_suspended: dumper.and_then(|d| d.process_suspended),
        modules,
        skipped_modules: p
            .skipped_modules
            .iter()
            .map(|m| SkippedModule {
                name: m.name.clone(),
                reason: m.reason.clone().unwrap_or_else(|| "skipped by the dumper".into()),
            })
            .collect(),
        regions: p
            .regions
            .iter()
            .map(|r| SnapshotRegion {
                base: r.base,
                size: r.size,
                protection: r.protection.clone().unwrap_or_default(),
                category: r.category.clone(),
                kind: r.kind.as_ref().map(kind_text),
                hints: r.hints.clone(),
                file: r.file.as_deref().map(file_name),
                holes: r.holes.clone(),
                mapped: r.mapped,
            })
            .collect(),
    }
}
