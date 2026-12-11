//! Папка дампа регионов как один образ — «снимок процесса» (RGN-1, F24).
//!
//! Дампер (vex0r) пишет папку `<процесс>_dump_<дата>/`: `dump_manifest.json`
//! (процесс, модули; v2 — и карта памяти), у v1 — `regions_manifest.json`,
//! модули — PE в раскладке памяти, регионы — `region_<BASE16>_<SIZE8>_<PROT>.bin`.
//!
//! **Папку читает rdex** (решение владельца 2026-10-19, ARCH-AUDIT-2a2,
//! FACTS 24): `DumpFolder::load(path)` — манифест(ы), страница заголовков и
//! отладочная запись каждого модуля, приложения дампера; `into_snapshot` —
//! снимок процесса, куски файлов отображены, не прочитаны. Мы передаём путь,
//! не разобранные манифесты; паспорт для UI — наша модель
//! ([`SnapshotInfo`]) поверх `snap.folder_passport()`. Все находки rdex
//! (`PE0280`…`PE0289`; таблица RGN → PE — в `../remu64/docs/VECTRE-HANDOFF.md`
//! §1.6) идут строками в диагностику образа как есть.
//!
//! Здесь — то, что остаётся за VectRE: какие байты снимка видит анализ
//! (набор происхождений [`ANALYSED`]), секции образа, политика `RGN0038`
//! (исполняемая отображённая секция файла — не код по умолчанию) и ключ
//! образа ([`snapshot_identity`]).

use std::fs::OpenOptions;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use rdex::facts::{
    DiskImageOptions, DumpFolder, DumpFolderRefusal, MAX_DUMP_MANIFEST_BYTES, OriginClass,
    OriginSet, ProcessSnapshot, ProcessWorlds, TebWidth,
};
use vect_perf::recorded_path::{is_own_file, open_own};

use crate::cancel::Cancel;
use crate::minidump::{DumpImage, DumpMeta};
use crate::pe::{ImageError, Module, Section};
use crate::seeds::SeedEntry;

mod appendix;
pub(crate) mod diag;
mod info;
mod keys;
pub(crate) mod neighbour_names;
pub(crate) mod neighbour_noreturn;
pub(crate) mod neighbour_stubs;
pub(crate) mod neighbours;
pub(crate) mod passport;
mod sections;
mod size;
#[cfg(test)]
mod tests;

pub use info::{SkippedModule, SnapshotInfo, SnapshotModule, SnapshotRegion};
pub use keys::snapshot_identity;

/// Имя главного манифеста папки.
pub const MANIFEST_NAME: &str = "dump_manifest.json";

/// Имя манифеста регионов v1 (по умолчанию).
const REGIONS_NAME: &str = "regions_manifest.json";

/// Какие байты снимка видит анализ: захваченные процессом, правки дампера
/// как он их записал (`ProducerEdit`: таблица импорта, `CheckSum`, …) и
/// восстановленные по уликам папки поля заголовка v1 (`Restored`:
/// `SizeOfImage`, `NumberOfSections`). Байтов с диска (`FileInitial`,
/// `FileInferred`) нет: образ — то, что дампер снял, как и до F24.
pub(crate) const ANALYSED: OriginSet =
    OriginSet::CURRENT.with(OriginClass::ProducerEdit).with(OriginClass::Restored);

/// Папка дампа по пути, если это она: каталог с [`MANIFEST_NAME`] или один
/// из её манифестов по имени (`dump_manifest.json`, `regions_manifest.json`
/// рядом с главным) — то же правило, что у двери rdex. `None` — не папка.
#[must_use]
pub fn snapshot_folder(path: &Path) -> Option<PathBuf> {
    if path.is_dir() {
        return has_manifest(path).then(|| path.to_path_buf());
    }
    let name = path.file_name()?.to_str()?;
    let parent = path.parent()?;
    let named = name.eq_ignore_ascii_case(MANIFEST_NAME) || name.eq_ignore_ascii_case(REGIONS_NAME);
    (named && is_own_file(path) && has_manifest(parent)).then(|| parent.to_path_buf())
}

/// В папке лежит манифест дампа — файл, а не ссылка за пределы этой машины.
pub(crate) fn has_manifest(folder: &Path) -> bool {
    is_own_file(&folder.join(MANIFEST_NAME))
}

/// Открытая папка — всё, из чего `Image` собирает образ дампа.
pub(crate) struct Opened {
    pub dump: DumpImage,
    pub sections: Vec<Section>,
    pub modules: Vec<Module>,
    pub meta: DumpMeta,
    pub diagnostics: Vec<String>,
    /// Затравки паспорта (вход загрузчика модуля, старт потока) — без
    /// фильтра: образ оставит те, что лежат в его коде.
    pub seeds: Vec<SeedEntry>,
}

/// Отказ двери rdex как ошибка образа: отмена — отмена, прочее — текстом
/// rdex с его кодом.
fn refused(refusal: DumpFolderRefusal) -> ImageError {
    match refusal {
        DumpFolderRefusal::Cancelled(_) => ImageError::Cancelled,
        other => ImageError::NotASnapshot(other.to_string()),
    }
}

/// Дверь rdex для папки `folder`. Ссылок в ней нет: rdex отказывает такой папке
/// (`PE0280`), не пройдя по ним.
fn door(folder: &Path, cancel: &Cancel) -> Result<DumpFolder, ImageError> {
    size::check(folder, cancel)?;
    DumpFolder::load(folder, &cancel.read_options()).map_err(refused)
}

/// Снимок папки `folder` через дверь rdex и сколько байт прочитало открытие.
/// Файлы модулей на диске не ищутся: их байтов анализ не видит ([`ANALYSED`]).
pub(crate) fn load(folder: &Path, cancel: &Cancel) -> Result<(ProcessSnapshot, u64), ImageError> {
    let loaded = door(folder, cancel)?;
    let read = loaded.bytes_read_for_oracle();
    Ok((loaded.into_snapshot(&DiskImageOptions::new()).map_err(refused)?, read))
}

/// Мир, который образ показывает: у снимка с обоими мирами WOW64 — 32-битный
/// (старый вид: модули и память ниже 4 ГиБ), иначе — свой.
pub(crate) fn world_of(snap: &ProcessSnapshot, bits: u32) -> Option<TebWidth> {
    matches!(snap.worlds(), ProcessWorlds::Wow64Both).then_some(if bits == 32 {
        TebWidth::Bits32
    } else {
        TebWidth::Bits64
    })
}

/// Открыть папку `folder` ([`snapshot_folder`]).
pub(crate) fn open(folder: &Path, cancel: &Cancel) -> Result<Opened, ImageError> {
    let (snap, bytes_read) = load(folder, cancel)?;
    cancel.check()?;
    let Some(passport) = snap.folder_passport() else {
        return Err(ImageError::NotASnapshot(format!("{}: no passport", folder.display())));
    };
    let bits = passport.process.bitness;
    let world = world_of(&snap, bits);
    let memory = match world {
        Some(w) => snap.memory_in(w, ANALYSED),
        None => snap.memory(ANALYSED),
    };
    // У 32-битного вида WOW64 — и 64-битные модули ниже 4 ГиБ
    // (`wow64cpu.dll`, `wow64*.dll`): их байты в этом виде есть, имена,
    // экспорты и импорты показываются, кодом они не разбираются (`RGN0040`).
    let mut foreign: Vec<u64> = Vec::new();
    let snap_modules: Vec<&rdex::facts::SnapshotModule> = match world {
        Some(TebWidth::Bits32) => snap
            .modules()
            .iter()
            .filter(|m| match m.world {
                Some(TebWidth::Bits32) => true,
                Some(TebWidth::Bits64) if m.base.saturating_add(m.size) <= 1 << 32 => {
                    foreign.push(m.base);
                    true
                }
                _ => false,
            })
            .collect(),
        Some(w) => snap.modules_in(w).collect(),
        None => snap.modules().iter().collect(),
    };
    let main_base = passport.main_base;
    let mut modules: Vec<Module> = snap_modules
        .iter()
        .map(|m| Module { name: m.name.clone(), base: m.base, size: m.size })
        .collect();
    // Главный первым (точка входа образа — его), дальше по базе.
    modules.sort_by_key(|m| (Some(m.base) != main_base, m.base));
    let built = sections::build(&memory, &modules, &foreign, &passport.regions, cancel)?;
    // Находки rdex как есть, с предметом (файл, модуль, строка карты).
    let mut diagnostics: Vec<String> = snap
        .diagnostics()
        .iter()
        .map(|d| match d.subject.as_str() {
            "" => d.to_string(),
            subject => format!("{}: {subject}: {}", d.code, d.message),
        })
        .collect();
    diagnostics.extend(built.mapped_executable);
    let import_views = match appendix::import_views(&snap, passport, &snap_modules, world) {
        Some((views, line)) => {
            diagnostics.push(line);
            views
        }
        None => Vec::new(),
    };
    let info = info::of(&snap, passport, &modules, world.is_some());
    let seeds = passport::seeds(&snap, &snap_modules);
    let base = modules
        .first()
        .map(|m| m.base)
        .or(main_base)
        .or_else(|| built.sections.iter().map(|s| s.start).min())
        .unwrap_or(0);
    let entry = modules.first().filter(|m| Some(m.base) == main_base).and_then(|m| {
        let h = rdex::facts::mapped_headers(&memory, m.base).ok()?;
        (h.entry_rva != 0).then(|| m.base.checked_add(u64::from(h.entry_rva)))?
    });
    let dump = DumpImage::from_pieces(
        std::sync::Arc::new(memory),
        bits,
        base,
        built.end,
        entry,
        built.read_only,
        bytes_read,
    )
    .with_import_views(import_views);
    let _ = dump.process.set(snap.clone());
    let meta = DumpMeta { snapshot: Some(Box::new(info)), ..DumpMeta::default() };
    Ok(Opened { dump, sections: built.sections, modules, meta, diagnostics, seeds })
}

/// Вход `Image::open_path`: `None` — путь не папка дампа (и не каталог);
/// каталог без манифеста — отказ двери rdex (`PE0280`), а не «не PE».
pub(crate) fn open_path(path: &Path, cancel: &Cancel) -> Option<Result<Opened, ImageError>> {
    match snapshot_folder(path) {
        Some(folder) => Some(open(&folder, cancel)),
        None if path.is_dir() => Some(Err(match door(path, cancel) {
            Err(refusal) => refusal,
            Ok(_) => ImageError::NotASnapshot(format!("{} has no {MANIFEST_NAME}", path.display())),
        })),
        None => None,
    }
}

/// Разрядность процесса из манифеста папки `folder` (RGN-3: разрядность региона
/// по имени). Открывается ли папка, неважно: регион читается и без неё.
pub(crate) fn folder_bitness(folder: &Path) -> Option<u32> {
    #[derive(serde::Deserialize)]
    struct Manifest {
        process: Process,
    }
    #[derive(serde::Deserialize)]
    struct Process {
        bitness: u32,
    }
    let file = open_own(&folder.join(MANIFEST_NAME), OpenOptions::new().read(true)).ok()?;
    if file.metadata().ok()?.len() > MAX_DUMP_MANIFEST_BYTES {
        return None;
    }
    let manifest: Manifest = serde_json::from_reader(BufReader::new(file)).ok()?;
    Some(manifest.process.bitness).filter(|bits| matches!(bits, 32 | 64))
}
