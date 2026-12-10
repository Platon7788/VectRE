//! Сводка файла PE для разбора образца (W1, FACTS 54): хэши для поиска и
//! группировки (SHA-256 файла, imphash, Rich hash, authentihash), Rich
//! header, .NET, overlay, контрольная сумма, защиты и находки rdex
//! (`PeInspect::anomalies`: упаковщик, W+X, энтропия, точка входа…).
//!
//! **Файл, а не открытый образ.** `Image` не хранит байты файла, а хэши и
//! энтропия идут по всему файлу (на 180 МБ — 118 мс, половина открытия), так
//! что сводка — по запросу: файл читается заново и сверяется с открытым
//! образом (машина, база, точка входа, `SizeOfImage`, `TimeDateStamp`).
//! Другой файл по тому же пути — отказ [`Refusal::Changed`]. Патчи образа
//! (`patch`) в сводку не попадают: она о файле на диске.
//!
//! Строки из файла (имена секций в находках) проходят [`GuestText`].
//! Каждое поле со своим отказом — [`Field`]: отказ одного читателя rdex не
//! роняет сводку.

pub mod rows;
#[cfg(test)]
mod tests;

use std::path::Path;

use rdex::facts::{DigestAlgorithm, PeInspect, RichToolKind, SecurityFeatures};
use sha2::{Digest as _, Sha256};

use crate::{GuestText, Image};

/// Значение поля сводки или причина, по которой rdex его не прочёл.
pub type Field<T> = Result<T, String>;

/// Почему сводки нет вовсе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Дамп, регион или снимок: файла PE за вкладкой нет.
    NotAFile,
    /// Файл не прочитался.
    Read(String),
    /// Байты — не PE, который rdex может описать.
    NotPe(String),
    /// По пути лежит не тот файл, что открыт: названо первое различие.
    Changed(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAFile => {
                f.write_str("no PE file behind this image (dump, region or snapshot)")
            }
            Self::Read(e) => write!(f, "the file could not be read: {e}"),
            Self::NotPe(e) => write!(f, "not a PE rdex can describe: {e}"),
            Self::Changed(what) => write!(f, "the file on disk is not the one opened: {what}"),
        }
    }
}

impl std::error::Error for Refusal {}

/// Сводка файла.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Triage {
    pub hashes: Hashes,
    pub header: Header,
    pub rich: Option<Rich>,
    pub clr: Field<Option<Clr>>,
    pub overlay: Field<Option<Overlay>>,
    pub checksum: Field<Checksum>,
    pub security: Field<SecurityFeatures>,
    /// Записей в таблице динамических релокаций; `None` — таблицы нет.
    pub dvrt: Field<Option<usize>>,
    /// Находки rdex в его порядке.
    pub anomalies: Vec<Finding>,
}

/// Хэши: искать образец и группировать родню.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashes {
    /// Длина файла в байтах.
    pub file_len: u64,
    /// SHA-256 всего файла.
    pub sha256: [u8; 32],
    /// Authenticode SHA-256: дайджест подписи, не хэш файла.
    pub authentihash_sha256: Field<Vec<u8>>,
    /// MD5 импортов (`pefile`); `None` — импортов нет.
    pub imphash: Field<Option<[u8; 16]>>,
    /// MD5 Rich header в открытом виде; `None` — его нет.
    pub rich_hash: Option<[u8; 16]>,
}

/// Поля заголовков, по которым образец узнают.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub machine: u16,
    pub bits: u32,
    /// `TimeDateStamp` (секунды с 1970-01-01 UTC; 0 — не задан).
    pub time_date_stamp: u32,
    pub subsystem: u16,
    pub dll: bool,
}

/// Rich header: чем собран образ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rich {
    /// Ключ сходится с контрольной суммой; `false` — стёрт или подделан.
    pub checksum_ok: bool,
    /// Компоновщик, если запись одна: `MSVC 14.44 (19.44.35230)` или его
    /// сборка, когда rdex не знает тулсет по номеру.
    pub linker: Option<String>,
    pub entries: Vec<RichRow>,
}

/// Запись Rich header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichRow {
    /// Вид инструмента: `linker`, `c_compiler`, … `unknown`.
    pub kind: &'static str,
    pub tool_id: u16,
    pub build: u16,
    pub count: u32,
}

/// Образ .NET.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clr {
    pub runtime: (u16, u16),
    pub flags: u32,
}

/// Байты после последней секции.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overlay {
    pub offset: u64,
    pub len: u64,
}

/// Контрольная сумма PE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checksum {
    /// Как её считает `imagehlp`.
    pub computed: u32,
    /// Совпадает ли с полем заголовка; `None` — поле нулевое.
    pub matches: Option<bool>,
}

/// Находка rdex: код реестра (`PE0021`) и описание.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub code: &'static str,
    pub text: GuestText,
}

/// Сводка файла по `path`, сверенного с открытым `image`.
///
/// # Errors
/// [`Refusal`]: не PE-файл за вкладкой, файл не читается, не PE, другой файл.
pub fn of_file(image: &Image, path: &Path) -> Result<Triage, Refusal> {
    if image.pe().is_none() {
        return Err(Refusal::NotAFile);
    }
    let file = std::fs::read(path).map_err(|e| Refusal::Read(e.to_string()))?;
    of_bytes(image, &file)
}

/// Сводка `file`, сверенного с открытым `image` ([`of_file`] без чтения).
///
/// # Errors
/// [`Refusal`], кроме `Read`.
pub fn of_bytes(image: &Image, file: &[u8]) -> Result<Triage, Refusal> {
    let pe = image.pe().ok_or(Refusal::NotAFile)?;
    let inspect = PeInspect::from_bytes(file).map_err(|e| Refusal::NotPe(e.to_string()))?;
    same_file(pe, &inspect)?;
    let rich = inspect.rich_header(file).map(|h| Rich {
        checksum_ok: h.checksum_ok,
        linker: h.linker().map(|l| {
            l.msvc_version().map_or_else(
                || format!("link build {} (toolset not named by rdex)", l.build),
                |b| b.to_string(),
            )
        }),
        entries: h
            .entries
            .iter()
            .map(|e| RichRow {
                kind: kind_name(e.kind()),
                tool_id: e.tool_id,
                build: e.build,
                count: e.count,
            })
            .collect(),
    });
    Ok(Triage {
        hashes: Hashes {
            file_len: file.len() as u64,
            sha256: Sha256::digest(file).into(),
            authentihash_sha256: text(inspect.authentihash(file, DigestAlgorithm::Sha256)),
            imphash: text(inspect.imphash(pe)),
            rich_hash: inspect.rich_hash(file),
        },
        header: Header {
            machine: inspect.machine,
            bits: inspect.bits(),
            time_date_stamp: inspect.time_date_stamp,
            subsystem: inspect.subsystem,
            dll: pe.is_dll(),
        },
        rich,
        clr: text(inspect.clr_header(file))
            .map(|c| c.map(|c| Clr { runtime: c.runtime_version, flags: c.flags })),
        overlay: text(inspect.overlay(file))
            .map(|o| o.map(|(offset, len)| Overlay { offset, len })),
        checksum: text(inspect.checksum(file)).and_then(|computed| {
            text(inspect.checksum_matches(file)).map(|matches| Checksum { computed, matches })
        }),
        security: text(inspect.security_features(file)),
        dvrt: text(inspect.dvrt(file)).map(|t| t.map(|t| t.relocations.len())),
        anomalies: inspect
            .anomalies(file)
            .iter()
            .map(|a| Finding { code: a.code(), text: GuestText::line(&a.to_string()) })
            .collect(),
    })
}

/// Тот ли это файл: заголовки, по которым образ отображён.
fn same_file(pe: &rdex::facts::PeImage, now: &PeInspect) -> Result<(), Refusal> {
    let pairs: [(&str, u64, u64); 5] = [
        ("machine", u64::from(pe.machine()), u64::from(now.machine)),
        ("preferred base", pe.preferred_base(), now.preferred_base),
        (
            "entry point",
            u64::from(pe.entry_point_rva().unwrap_or(0)),
            u64::from(now.entry_point_rva),
        ),
        ("SizeOfImage", pe.size_of_image(), u64::from(now.size_of_image)),
        ("TimeDateStamp", u64::from(pe.time_date_stamp()), u64::from(now.time_date_stamp)),
    ];
    match pairs.iter().find(|(_, opened, disk)| opened != disk) {
        Some((what, opened, disk)) => {
            Err(Refusal::Changed(format!("{what} {opened:#x} opened, {disk:#x} on disk")))
        }
        None => Ok(()),
    }
}

/// Отказ читателя rdex — его текстом (с `{:#}` — цепочка причин целиком).
fn text<T, E: std::fmt::Display>(r: Result<T, E>) -> Field<T> {
    r.map_err(|e| format!("{e:#}"))
}

fn kind_name(k: RichToolKind) -> &'static str {
    match k {
        RichToolKind::ImportedFunctions => "imported_functions",
        RichToolKind::ImportLibrary => "import_library",
        RichToolKind::Linker => "linker",
        RichToolKind::Masm => "masm",
        RichToolKind::CCompiler => "c_compiler",
        RichToolKind::CppCompiler => "cpp_compiler",
        RichToolKind::ResourceConverter => "resource_converter",
        RichToolKind::Unknown => "unknown",
        // Вид, которого эта сборка VectRE ещё не знает (enum расширяемый).
        _ => "unrecognised",
    }
}
