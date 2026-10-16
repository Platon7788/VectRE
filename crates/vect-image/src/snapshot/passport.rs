//! Затравки из паспорта дампера (`dump_manifest.json` v2): точки входа
//! модулей по записи загрузчика ОС (`module_observations[].entry_point`) и
//! адреса старта потоков (`threads[].start_address`).
//!
//! Зачем: протектор затирает `AddressOfEntryPoint` в памяти процесса
//! (антидамп), и у 32-битного exe без `.pdata` и экспортов обнаружению
//! функций тогда не от чего начать — ноль функций. Загрузчик свою запись
//! хранит, потоки стартуют с настоящих процедур: это факты ОС, не
//! эвристика, и сеются они как доверенные ([`SeedKind::LoaderEntry`],
//! [`SeedKind::ThreadStart`]).
//!
//! Два входа: папка дампа целиком (адресное пространство — все модули) и
//! один PE из папки (`modules[].analysis_file` или `file` с тем же именем
//! и той же базой).

use std::path::Path;

use super::manifest::{self, DumpManifest};
use super::{MANIFEST_NAME, snapshot_folder};
use crate::seeds::{SeedEntry, SeedKind};

/// Затравки паспорта для адресов `[lo, hi)` — по возрастанию адреса, без
/// дублей (вход загрузчика сильнее старта потока), и строка-объяснение.
pub(crate) struct Passport {
    pub seeds: Vec<SeedEntry>,
    pub note: String,
}

/// Паспорт папки дампа, к которой относится `path` (сама папка или её
/// манифест), — адреса, которые образ отображает как код (`mapped`):
/// модуль, который дампер пропустил (64-битный `ntdll` WOW64-процесса), не
/// сеется. `None` — не папка дампа или затравок нет.
pub(crate) fn of_folder(path: &Path, mapped: &dyn Fn(u64) -> bool) -> Option<Passport> {
    let folder = snapshot_folder(path)?;
    let dm: DumpManifest = manifest::read(&folder.join(MANIFEST_NAME)).ok()?;
    collect(&dm, mapped, "dump folder")
}

/// Паспорт PE-файла `path` из папки дампа: рядом лежит манифест, и в
/// `modules[]` есть модуль с этим именем файла (`analysis_file` или
/// `file`) и базой `base`. `None` — файл не из папки дампа, модуль не
/// найден, база другая (файл переложили или перебазировали) или затравок
/// нет.
pub(crate) fn of_module_file(path: &Path, base: u64, size: u64) -> Option<Passport> {
    let name = path.file_name()?.to_str()?;
    let main = path.parent()?.join(MANIFEST_NAME);
    if !main.is_file() {
        return None;
    }
    let dm: DumpManifest = manifest::read(&main).ok()?;
    let same_name = |f: &Option<String>| {
        f.as_deref()
            .and_then(|f| f.rsplit(['/', '\\']).next())
            .is_some_and(|f| f.eq_ignore_ascii_case(name))
    };
    let listed = dm.modules.iter().flatten().any(|m| {
        (same_name(&m.analysis_file) || same_name(&m.file))
            && manifest::address(m.base.as_ref()).and_then(Result::ok) == Some(base)
    });
    if !listed {
        return None;
    }
    let hi = base.saturating_add(size);
    collect(&dm, &|a| base <= a && a < hi, name)
}

fn collect(dm: &DumpManifest, keep: &dyn Fn(u64) -> bool, what: &str) -> Option<Passport> {
    let inside = |a: u64| a != 0 && keep(a);
    let addr = |v: &Option<serde_json::Value>| manifest::address(v.as_ref()).and_then(Result::ok);
    let mut seeds: Vec<SeedEntry> = dm
        .module_observations
        .iter()
        .filter_map(|o| addr(&o.entry_point))
        .filter(|&a| inside(a))
        .map(|addr| SeedEntry { addr, kind: SeedKind::LoaderEntry })
        .collect();
    seeds.extend(
        dm.threads
            .iter()
            .filter_map(|t| addr(&t.start_address))
            .filter(|&a| inside(a))
            .map(|addr| SeedEntry { addr, kind: SeedKind::ThreadStart }),
    );
    // Устойчивая сортировка: при равном адресе первым остаётся вход.
    seeds.sort_by_key(|s| s.addr);
    seeds.dedup_by_key(|s| s.addr);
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
