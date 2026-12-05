//! Секции образа папки дампа — обходом памяти снимка: каждый непрерывный
//! кусок с одними правами, разрезанный по границам модулей. Секции модулей
//! — с именем файла модуля, первыми (по адресу), регионы — без имени, за
//! ними, как у минидампа (`minidump::from_loader`).
//!
//! Политика VectRE (`RGN0038`, не rdex — HANDOFF §1.6): исполняемая
//! отображённая секция файла (регион `kind = Mapped`: v2 `type: mapped`,
//! v1 подсказка `MappedSection`) по умолчанию не код — прочитать её кодом
//! значит открыть файл региона отдельно (RGN-3).

use std::collections::BTreeSet;

use rdex::facts::{FolderRegion, FolderRegionKind, MemoryTrait, Permission, Stretch};

use super::diag::{Code, Diags};
use crate::cancel::Cancel;
use crate::minidump::file_name_of;
use crate::pe::{ImageError, Module, Section};
use crate::section_table;

/// Шаг обхода куска, который снимок не одалживает (файл на сетевом томе:
/// rdex читает его окнами): права спрашиваются постранично.
const PAGE: u64 = 0x1000;

/// Что обход памяти дал образу.
pub(super) struct Built {
    /// Секции модулей (по адресу), затем регионов (по адресу).
    pub sections: Vec<Section>,
    /// Куски без права записи, по возрастанию.
    pub read_only: Vec<(u64, u64)>,
    /// Конец последнего отображённого байта.
    pub end: u64,
    /// Строки `RGN0038`.
    pub mapped_executable: Vec<String>,
}

/// Кусок `[at, …)` с одними правами: до конца одолженного региона или, где
/// снимок не одалживает, постранично, пока права те же. Не дальше `end`.
pub(super) fn run_at(memory: &dyn MemoryTrait, at: u64, end: u64) -> Option<(u64, Permission)> {
    if let Some(region) = memory.find_region(at) {
        let stop = region.address.saturating_add(region.data.len() as u64).min(end);
        return (stop > at).then_some((stop, region.permissions));
    }
    let perms = memory.permissions(at).ok()?;
    let mut stop = ((at | (PAGE - 1)).saturating_add(1)).min(end);
    while stop < end && memory.permissions(stop).ok().is_some_and(|p| p.bits() == perms.bits()) {
        stop = stop.saturating_add(PAGE).min(end);
    }
    Some((stop, perms))
}

/// Регион паспорта, в котором лежит `addr` (`regions` — по возрастанию базы).
fn region_of(regions: &[FolderRegion], addr: u64) -> Option<&FolderRegion> {
    let i = regions.partition_point(|r| r.base <= addr).checked_sub(1)?;
    let r = &regions[i];
    (addr < r.base.saturating_add(r.size)).then_some(r)
}

/// Секции, куски «только чтение» и конец образа по памяти `memory`.
/// Проба `cancel` — между кусками.
pub(super) fn build(
    memory: &dyn MemoryTrait,
    modules: &[Module],
    foreign: &[u64],
    regions: &[FolderRegion],
    cancel: &Cancel,
) -> Result<Built, ImageError> {
    let mut by_base: Vec<&Module> = modules.iter().collect();
    by_base.sort_by_key(|m| m.base);
    // Границы секций модулей по их таблицам: сегменты модуля режутся по
    // ним, как до F24 (и где права у соседних секций одинаковы).
    let tables: Vec<section_table::SectionRange> = by_base
        .iter()
        .flat_map(|m| section_table::sections(memory, m.base).unwrap_or_default())
        .collect();
    let mut cuts: Vec<u64> = tables.iter().flat_map(|r| [r.start, r.end]).collect();
    // Секции, исполняемые по таблице, — по возрастанию начала.
    let mut by_table: Vec<(u64, u64)> = tables
        .iter()
        .filter(|r| r.permission.contains(rdex::facts::Permission::EXEC))
        .map(|r| (r.start, r.end))
        .collect();
    by_table.sort_unstable();
    let exec_by_table = |s: u64| {
        let i = by_table.partition_point(|r| r.0 <= s);
        i.checked_sub(1).is_some_and(|i| s < by_table[i].1)
    };
    let mut rw_code: BTreeSet<String> = BTreeSet::new();
    cuts.sort_unstable();
    cuts.dedup();
    let next_cut =
        |s: u64| cuts.get(cuts.partition_point(|&c| c <= s)).copied().unwrap_or(u64::MAX);
    let mut named: Vec<Section> = Vec::new();
    let mut named_writable: Vec<bool> = Vec::new();
    let mut anon: Vec<Section> = Vec::new();
    let mut read_only: Vec<(u64, u64)> = Vec::new();
    let mut diags = Diags::default();
    let mut mapped_exec: BTreeSet<u64> = BTreeSet::new();
    let mut end_of_image = 0u64;
    let mut at = 0u64;
    loop {
        let held_end = match memory.stretch_at(at) {
            Stretch::Held { end } if end > at => end,
            Stretch::Held { .. } => break,
            Stretch::Absent { end } | Stretch::Zero { end } => {
                if end <= at || end == u64::MAX {
                    break;
                }
                at = end;
                continue;
            }
            _ => break,
        };
        cancel.check()?;
        while at < held_end {
            let Some((stop, perms)) = run_at(memory, at, held_end) else {
                at = (at | (PAGE - 1)).saturating_add(1).min(held_end);
                continue;
            };
            let mut s = at;
            while s < stop {
                let i = by_base.partition_point(|m| m.base <= s);
                let inside = i.checked_sub(1).map(|i| by_base[i]).filter(|m| s < m.base + m.size);
                let next = by_base.get(i).map_or(u64::MAX, |m| m.base);
                let (e, name) = match inside {
                    Some(m) => (
                        stop.min(m.base + m.size).min(next_cut(s)),
                        file_name_of(&m.name).to_owned(),
                    ),
                    None => (stop.min(next), String::new()),
                };
                let exec = perms.contains(Permission::EXEC);
                let section = if name.is_empty() {
                    let mapped = region_of(regions, s)
                        .filter(|r| matches!(r.kind, Some(FolderRegionKind::Mapped)));
                    if let Some(r) = mapped.filter(|_| exec)
                        && mapped_exec.insert(r.base)
                    {
                        let label = r.file.as_deref().and_then(|f| f.file_name()).map_or_else(
                            || format!("{:#x}", r.base),
                            |f| f.to_string_lossy().into_owned(),
                        );
                        diags
                            .push(Code::MappedExecutable, format!("{label} ({:#x} bytes)", r.size));
                    }
                    Section { name, start: s, end: e, executable: exec && mapped.is_none() }
                } else if foreign.contains(&inside.map_or(0, |m| m.base)) {
                    // 64-битный модуль в 32-битном виде WOW64: его байты и
                    // имена есть, но 32-битным кодом он не разбирается.
                    Section { name, start: s, end: e, executable: false }
                } else {
                    // Код по таблице секций, а страницы на момент снятия без
                    // исполнения (протектор, распаковщик ставят RW): код —
                    // таблица свидетель, права страниц — тоже; строка RGN0039.
                    let by_table = !exec && perms.contains(Permission::READ) && exec_by_table(s);
                    if by_table {
                        rw_code.insert(name.clone());
                    }
                    Section { name, start: s, end: e, executable: exec || by_table }
                };
                let writable = perms.contains(Permission::WRITE);
                if !writable {
                    read_only.push((s, e));
                }
                if section.name.is_empty() {
                    anon.push(section);
                } else {
                    // Кусок модуля встык к предыдущему с теми же правами
                    // (восстановленное поле заголовка, соседний кусок одной
                    // секции) — та же секция.
                    match (named.last_mut(), named_writable.last()) {
                        (Some(last), Some(&w))
                            if last.end == s
                                && cuts.binary_search(&s).is_err()
                                && last.name == section.name
                                && last.executable == section.executable
                                && w == writable =>
                        {
                            last.end = e;
                        }
                        _ => {
                            named.push(section);
                            named_writable.push(writable);
                        }
                    }
                }
                s = e;
            }
            end_of_image = end_of_image.max(stop);
            at = stop;
        }
    }
    named.append(&mut anon);
    for m in &rw_code {
        diags.push(Code::ExecutableByTable, m.clone());
    }
    for m in by_base.iter().filter(|m| foreign.contains(&m.base)) {
        diags.push(Code::ForeignWorld, file_name_of(&m.name).to_owned());
    }
    Ok(Built { sections: named, read_only, end: end_of_image, mapped_executable: diags.lines() })
}
