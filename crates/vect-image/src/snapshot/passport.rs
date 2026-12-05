//! Затравки из паспорта дампера: точки входа модулей по записи загрузчика
//! ОС и адреса старта потоков — из снимка rdex (`SnapshotModule::entry_point`
//! — `module_observations[].entry_point` v2 или `LDR_DATA_TABLE_ENTRY`,
//! никогда `AddressOfEntryPoint` заголовка; `SnapshotThread::start_address`).
//!
//! Зачем: протектор затирает `AddressOfEntryPoint` в памяти процесса
//! (антидамп), и у 32-битного exe без `.pdata` и экспортов обнаружению
//! функций тогда не от чего начать — ноль функций. Загрузчик свою запись
//! хранит, потоки стартуют с настоящих процедур: это факты ОС, не
//! эвристика, и сеются они как доверенные ([`SeedKind::LoaderEntry`],
//! [`SeedKind::ThreadStart`]).
//!
//! Два входа: папка дампа целиком ([`seeds`], при открытии) и один PE из
//! папки ([`of_module_file`]: `analysis_file` или захваченный файл модуля с
//! тем же именем и той же базой) — тем же открытием и его соседи.

use std::path::Path;

use rdex::facts::{ProcessSnapshot, SnapshotModule};

use super::has_manifest;
use crate::cancel::Cancel;
use crate::seeds::{SeedEntry, SeedKind};

/// Затравки паспорта и строка-объяснение.
pub(crate) struct Passport {
    pub seeds: Vec<SeedEntry>,
    pub note: String,
}

/// Затравки снимка по модулям `modules` (мир образа) и всем потокам, без
/// фильтра по адресу; по возрастанию, без дублей (вход загрузчика сильнее
/// старта потока).
pub(super) fn seeds(snap: &ProcessSnapshot, modules: &[&SnapshotModule]) -> Vec<SeedEntry> {
    let mut seeds: Vec<SeedEntry> = modules
        .iter()
        .filter_map(|m| m.entry_point)
        .filter(|&a| a != 0)
        .map(|addr| SeedEntry { addr, kind: SeedKind::LoaderEntry })
        .collect();
    seeds.extend(
        snap.threads()
            .iter()
            .filter_map(|t| t.start_address)
            .filter(|&a| a != 0)
            .map(|addr| SeedEntry { addr, kind: SeedKind::ThreadStart }),
    );
    // Устойчивая сортировка: при равном адресе первым остаётся вход.
    seeds.sort_by_key(|s| s.addr);
    seeds.dedup_by_key(|s| s.addr);
    seeds
}

/// Затравки `seeds`, которые `keep` оставляет, и строка о них; `None` —
/// не осталось ни одной.
pub(crate) fn collect(
    seeds: Vec<SeedEntry>,
    keep: &dyn Fn(u64) -> bool,
    what: &str,
) -> Option<Passport> {
    let seeds: Vec<SeedEntry> = seeds.into_iter().filter(|s| keep(s.addr)).collect();
    if seeds.is_empty() {
        return None;
    }
    let loader = seeds.iter().filter(|s| s.kind == SeedKind::LoaderEntry).count();
    let threads = seeds.len() - loader;
    let note = format!(
        "dump passport ({what}): {loader} loader entry point(s) and {threads} thread start \
         address(es) seeded as function starts"
    );
    Some(Passport { seeds, note })
}

/// Что одно открытие папки дампа даёт PE-файлу из неё: затравки паспорта и
/// соседние модули ([`super::neighbours`]). Снимок папки после чтения
/// отпускается: он держит тысячи дескрипторов.
#[derive(Default)]
pub(crate) struct FolderRead {
    pub passport: Option<Passport>,
    pub neighbours: super::neighbours::Neighbours,
}

/// Паспорт и соседи PE-файла `path` из папки дампа: рядом лежит манифест,
/// папку открывает rdex, и среди её модулей есть модуль с этим именем файла
/// (`analysis_file` или захваченный файл) и базой `base`. Пусто — файл не
/// из папки дампа, папка не открылась, модуль не найден или база другая
/// (файл переложили или перебазировали); `passport: None` — и затравок нет.
pub(crate) fn of_module_file(path: &Path, base: u64, size: u64, bits: u32) -> FolderRead {
    read_module_folder(path, base, size, bits).unwrap_or_default()
}

fn read_module_folder(path: &Path, base: u64, size: u64, bits: u32) -> Option<FolderRead> {
    let name = path.file_name()?;
    let folder = path.parent()?;
    if !has_manifest(folder) {
        return None;
    }
    let (snap, _) = super::load(folder, &Cancel::none()).ok()?;
    let same_name = |f: &Option<std::path::PathBuf>| {
        f.as_deref().and_then(Path::file_name).is_some_and(|f| f.eq_ignore_ascii_case(name))
    };
    let listed =
        snap.folder_passport()?.modules.iter().any(|m| {
            m.base == base && (same_name(&m.analysis_file) || same_name(&m.captured_file))
        });
    if !listed {
        return None;
    }
    let modules: Vec<&SnapshotModule> = snap.modules().iter().collect();
    let hi = base.saturating_add(size);
    let passport =
        collect(seeds(&snap, &modules), &|a| base <= a && a < hi, &name.to_string_lossy());
    let world = super::world_of(&snap, bits);
    let neighbours = super::neighbours::of_snapshot(&snap, world, bits, (base, size));
    Some(FolderRead { passport, neighbours })
}
