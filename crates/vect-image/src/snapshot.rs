//! Папка дампа регионов как один образ — «снимок процесса» (RGN-1).
//!
//! Дампер (vex0r) пишет папку `<процесс>_dump_<дата>/`: `dump_manifest.json`
//! (процесс, модули), `regions_manifest.json` (регионы памяти), модули —
//! PE в раскладке памяти, регионы — `region_<BASE16>_<SIZE8>_<PROT>.bin`.
//! Здесь папка становится адресным пространством: модули по своим базам
//! (манифест v2, иначе `ImageBase` заголовка, который дампер переписал на
//! адрес загрузки), регионы по своим, между ними — ничего. Образ — тот же
//! `Image` дампа, что у минидампа: модули дампа, их экспорты, импорты и
//! `.pdata` читает rdex по памяти ([`crate::Image::modules`],
//! [`crate::Image::is_dump`]); регионы — секции без имени модуля.
//!
//! Что чьё: разбор PE — rdex (`PeInspect` заголовка модуля, `mapped_headers`
//! и все читатели директорий по памяти); разбор манифестов и память из
//! кусков — здесь, швом до двери rdex «снимок процесса из кусков»
//! (просьба R37, `docs/handoff/2026-09-23-remu64-requests.md`). Байты читаются
//! по требованию ([`memory`]).
//!
//! `category` и `hints` дампера — подсказки, не факты: они лежат в
//! [`SnapshotRegion`] и показываются как подсказки; права региона — факт
//! дампера (`protection`). Код в регионах (RX / RWX) анализ пока не
//! разбирает — секции регионов не исполняемые до RGN-2.

use std::path::{Path, PathBuf};

use crate::cancel::Cancel;
use crate::minidump::{DumpImage, DumpMeta};
use crate::pe::{ImageError, Module, Section};

pub(crate) mod diag;
mod identity;
mod manifest;
pub(crate) mod memory;
pub(crate) mod passport;
mod plan;
#[cfg(test)]
mod tests;

pub use identity::snapshot_identity;
pub(crate) use memory::SnapshotMemory;

/// Имя главного манифеста папки.
pub const MANIFEST_NAME: &str = "dump_manifest.json";

/// Что о снимке сказал манифест и что из него вышло: паспорт для баннера,
/// списков модулей и регионов и MCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Папка дампа.
    pub folder: PathBuf,
    /// `schema_version` манифеста (1, 2, …).
    pub schema_version: u64,
    pub process_name: Option<String>,
    pub pid: Option<u64>,
    /// 32 или 64.
    pub bitness: u32,
    /// v2: 32-битный процесс на 64-битной ОС.
    pub wow64: Option<bool>,
    pub dump_status: Option<String>,
    /// v2: `dumper.name` и `dumper.version`.
    pub dumper: Option<String>,
    pub captured_utc: Option<String>,
    /// v2: были ли потоки остановлены на время снятия.
    pub process_suspended: Option<bool>,
    /// Отображённые модули, по возрастанию базы.
    pub modules: Vec<SnapshotModule>,
    /// Модули, которых в адресном пространстве нет, — с причиной.
    pub skipped_modules: Vec<SkippedModule>,
    /// Все регионы манифеста, по возрастанию базы, — и те, что не
    /// отображены (`mapped == 0`).
    pub regions: Vec<SnapshotRegion>,
}

/// Модуль снимка.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotModule {
    pub name: String,
    /// Файл модуля в папке.
    pub file: String,
    pub base: u64,
    /// Размер в манифесте (v2 `size`), иначе длина файла.
    pub size: u64,
    /// Сколько байт отображено (меньше `size`, если файл короче или
    /// заходит на следующий модуль).
    pub mapped: u64,
    /// Откуда база: манифест (v2) или заголовок модуля (v1).
    pub base_from_manifest: bool,
}

/// Модуль, пропущенный дампером или при открытии.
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
    /// `protection` как записал дампер (`RW`, `RX`, `RWX`, `R`, `WC`, …).
    pub protection: String,
    /// Подсказка дампера: `DataMemoryWritable`, `MappedSection`,
    /// `UnpackedCodeCandidate`, …
    pub category: Option<String>,
    /// v2 `type`: `image` / `mapped` / `private`.
    pub kind: Option<String>,
    /// Подсказки дампера (`may contain unpacked code`, …) — не факты.
    pub hints: Vec<String>,
    /// Файл региона; `None` — регион перечислен, но не записан.
    pub file: Option<String>,
    /// v1: сколько байт региона нерезидентны (где — не сказано).
    pub non_resident_bytes: u64,
    /// v2: дыры `(смещение, размер)` — байтов там нет.
    pub holes: Vec<(u64, u64)>,
    /// Сколько байт региона отображено (за вычетом дыр, пересечений и
    /// недописанного файла).
    pub mapped: u64,
}

/// Папка дампа по пути, если это она: каталог с [`MANIFEST_NAME`]; сам
/// манифест (по имени или по содержимому — JSON-объект с версией схемы и
/// модулями); `regions_manifest.json` (по содержимому), рядом с которым
/// лежит главный манифест. `None` — не папка дампа.
#[must_use]
pub fn snapshot_folder(path: &Path) -> Option<PathBuf> {
    if path.is_dir() {
        return path.join(MANIFEST_NAME).is_file().then(|| path.to_path_buf());
    }
    let parent = path.parent()?.to_path_buf();
    if path.file_name().is_some_and(|n| n.eq_ignore_ascii_case(MANIFEST_NAME)) {
        return Some(parent);
    }
    let v = sniff_json(path)?;
    if manifest::looks_like_dump_manifest(&v)
        || (manifest::looks_like_regions_manifest(&v) && parent.join(MANIFEST_NAME).is_file())
    {
        return Some(parent);
    }
    None
}

/// Небольшой JSON-файл как значение: только если первый значащий байт —
/// `{` и файл не больше потолка манифеста.
fn sniff_json(path: &Path) -> Option<serde_json::Value> {
    let len = std::fs::metadata(path).ok()?.len();
    if len > manifest::MAX_MANIFEST_BYTES {
        return None;
    }
    let mut head = [0u8; 64];
    let n = {
        use std::io::Read as _;
        std::fs::File::open(path).ok()?.read(&mut head).ok()?
    };
    let head = head[..n].strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&head[..n]);
    if head.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let text = std::fs::read(path).ok()?;
    serde_json::from_slice(text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&text)).ok()
}

/// Открытая папка — всё, из чего `Image` собирает образ дампа.
pub(crate) struct Opened {
    pub dump: DumpImage,
    pub sections: Vec<Section>,
    pub modules: Vec<Module>,
    pub meta: DumpMeta,
    pub diagnostics: Vec<String>,
}

/// Открыть папку `folder` ([`snapshot_folder`]). Проба `cancel` — между
/// модулями (каждый — чтение заголовка).
pub(crate) fn open(folder: &Path, cancel: &Cancel) -> Result<Opened, ImageError> {
    plan::open(folder, cancel)
}

/// Вход `Image::open_path`: `None` — путь не папка дампа (и не каталог);
/// каталог без манифеста — отказ `RGN0001`, а не «не PE».
pub(crate) fn open_path(path: &Path, cancel: &Cancel) -> Option<Result<Opened, ImageError>> {
    match snapshot_folder(path) {
        Some(folder) => Some(open(&folder, cancel)),
        None if path.is_dir() => Some(Err(ImageError::NotASnapshot(diag::refusal(
            diag::Code::NoManifest,
            format!("{} has no {MANIFEST_NAME}", path.display()),
        )))),
        None => None,
    }
}

/// Права по строке дампера (`RX`, `RW`, `WC`, …); неизвестная — `None`.
pub(crate) fn permission_of(s: &str) -> Option<rdex::facts::Permission> {
    plan::protection(s)
}

/// Разрядность процесса по манифестам папки `folder`: `process.bitness`
/// главного, иначе `bitness` файла регионов. Нет манифеста или числа нет —
/// `None` (заголовки модулей здесь не читаются).
pub(crate) fn folder_bitness(folder: &Path) -> Option<u32> {
    let main = folder.join(MANIFEST_NAME);
    if !main.is_file() {
        return None;
    }
    let dm: manifest::DumpManifest = manifest::read(&main).ok()?;
    let declared = match dm.process.as_ref().and_then(|p| p.bitness) {
        Some(b) => Some(b),
        None => plan::regions_bitness(folder, &dm),
    };
    match declared {
        Some(b @ (32 | 64)) => Some(b as u32),
        _ => None,
    }
}
