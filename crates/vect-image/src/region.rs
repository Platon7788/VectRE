//! Один файл региона памяти отдельно — сырые байты по базе (RGN-3).
//!
//! Дампер (vex0r) пишет регионы процесса файлами
//! `region_<BASE16>_<SIZE8>_<PROT>.bin`; бывает, что у аналитика есть только
//! такой «обрывок» без папки. Файл без заголовка PE — образ из одного куска:
//! база, размер и права — из имени ([`parse_region_name`]), иначе — из
//! ответа ([`RegionParams`]: база, разрядность, код или данные), который
//! хост запомнил для пути ([`remember_region`]): GUI — после модалки «база и
//! разрядность», CLI — из `--base`/`--bits`, MCP — из аргументов `open`.
//! Без имени и без ответа — отказ `RGN0030` с названием нужных аргументов.
//!
//! **Почему ответ — по пути, в процессе.** Образ открывают по пути десятки
//! мест (вкладка, задания пула, проба, MCP, CLI, проект); протаскивать
//! параметры через каждое значило бы сменить тип пути во всех. Ответ — то,
//! что процесс знает о файле, как ОС знает его длину: один на путь, и
//! [`crate::Image::open_path`] его спрашивает. Два разных ответа одному пути
//! в одном процессе не держатся: хост, у которого файл уже открыт с другим
//! ответом, отказывает (MCP) или переоткрывает вкладку (GUI).
//!
//! Образ — тот же образ дампа, что у папки RGN-1: память из одного куска
//! файла (`PieceMemory` rdex: отображение файла), без модулей, импортов
//! и экспортов. Код (`X` в правах или выбор «код») — исполняемая секция и
//! точка входа в начале региона: обнаружение функций идёт от неё обычным
//! путём; данные — секция без исполнения (hex, строки).
//!
//! Ключ образа — [`region_identity`]: SHA-256 файла, база, разрядность и
//! «код/данные». Те же байты по другой базе — другой образец.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use sha2::{Digest, Sha256};

mod name;
mod open;
#[cfg(test)]
mod tests;

pub use name::{RegionName, parse_region_name};
pub(crate) use open::open;

/// Ответ «база и разрядность» для сырого региона.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RegionParams {
    /// Адрес первого байта файла.
    pub base: u64,
    /// 32 или 64.
    pub bits: u32,
    /// Код (`true`: исполняемая секция, обнаружение функций от начала) или
    /// данные.
    pub code: bool,
}

impl RegionParams {
    /// Запись ответа одной строкой: `0x6cd0000:32:code` (проект хранит её
    /// в виде записи образа, хранилище ответов — в файле).
    #[must_use]
    pub fn to_text(&self) -> String {
        let kind = if self.code { "code" } else { "data" };
        format!("{:#x}:{}:{kind}", self.base, self.bits)
    }

    /// Обратное [`Self::to_text`]; `None` — не та форма.
    #[must_use]
    pub fn parse_text(s: &str) -> Option<Self> {
        let mut parts = s.trim().split(':');
        let base = parse_hex(parts.next()?)?;
        let bits = parts.next()?.parse().ok().filter(|b| matches!(b, 32 | 64))?;
        let code = match parts.next()? {
            "code" => true,
            "data" => false,
            _ => return None,
        };
        parts.next().is_none().then_some(Self { base, bits, code })
    }
}

/// Шестнадцатеричное число с `0x` или без.
#[must_use]
pub fn parse_hex(s: &str) -> Option<u64> {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    let t: String = t.chars().filter(|c| *c != '_' && *c != '`').collect();
    if t.is_empty() {
        return None;
    }
    u64::from_str_radix(&t, 16).ok()
}

/// Откуда разрядность региона.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitsFrom {
    /// Ответ (модалка, `--bits`, аргумент MCP).
    Answer,
    /// `dump_manifest.json` папки, в которой лежит файл.
    Manifest,
    /// Регион кончается выше 4 ГиБ — только 64 бита.
    AboveFourGiB,
    /// Не известна: принято 32 (строка `RGN0035`).
    Assumed,
}

/// Паспорт открытого региона (`DumpMeta::region`): баннер, проба, MCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionInfo {
    /// Файл региона.
    pub file: PathBuf,
    pub params: RegionParams,
    /// Параметры — из имени файла (`false` — ответ).
    pub from_name: bool,
    pub bits_from: BitsFrom,
    /// Права из имени (`RX`, `RW`, …); `None` — имени нет.
    pub protection: Option<String>,
    /// Размер из имени; `None` — имени нет.
    pub named_size: Option<u64>,
    /// Длина файла.
    pub file_len: u64,
    /// Сколько байт отображено (длина файла, не больше размера из имени).
    pub mapped: u64,
    /// Папка дампа, в которой лежит файл (рядом `dump_manifest.json`):
    /// её можно открыть целиком.
    pub dump_folder: Option<PathBuf>,
}

/// Что за файл по пути — для открытия ([`crate::Image::open_path`]) и ключа
/// (`vect_project::prepare_image`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawRegion {
    /// PE, минидамп, папка дампа, файл, которого нет, или не `.bin` без
    /// ответа — не сырой регион.
    NotRaw,
    /// Сырой регион с известными параметрами.
    Region(RegionSpec),
    /// Сырой файл без разбираемого имени и без ответа: нужны база и
    /// разрядность (отказ `RGN0030` у открытия).
    NeedsAnswer,
}

/// Параметры сырого региона и откуда они.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionSpec {
    pub params: RegionParams,
    /// Имя файла разобрано (даже если параметры — из ответа: размер и
    /// права имени сверяются).
    pub name: Option<RegionName>,
    /// Параметры — ответ, а не имя.
    pub answered: bool,
    pub bits_from: BitsFrom,
}

/// Ответы процесса: канонический путь → параметры.
static ANSWERS: Mutex<Option<HashMap<PathBuf, RegionParams>>> = Mutex::new(None);

/// Ключ ответа: канонический путь (тот же файл под разными написаниями —
/// один ответ), иначе путь как дан.
pub(crate) fn answer_key(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Запомнить ответ для файла `path` в этом процессе: следующие открытия пути
/// (вкладка, задания, MCP, CLI) берут его, пока его не сменят или не
/// забудут. Ответ сильнее имени файла.
pub fn remember_region(path: &Path, params: RegionParams) {
    let key = answer_key(path);
    ANSWERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_default()
        .insert(key, params);
}

/// Ответы записей (проекта, хранилища): путь по тексту → параметры.
static RECORDED: Mutex<Option<HashMap<PathBuf, RegionParams>>> = Mutex::new(None);

/// Путь по тексту: полный, без `.` / `..` и без `\\?\` у диска. Диск и сеть
/// не трогаются.
fn text_key(path: &Path) -> PathBuf {
    let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let disk = full.to_str().and_then(|s| s.strip_prefix(r"\\?\"));
    match disk.filter(|rest| rest.as_bytes().get(1) == Some(&b':')) {
        Some(rest) => PathBuf::from(rest),
        None => full,
    }
}

/// Запомнить ответ записи (проекта, хранилища), если у записи того же пути
/// ответа ещё нет; явный ответ этого процесса ([`remember_region`]) сильнее.
/// Путь записи — недоверенные данные, и зовут это с открытым проектом, поэтому
/// сам путь **не трогается**: отключённый диск — десятки секунд ожидания,
/// `\\host\share` — SMB-сессия с ответом NTLM.
pub fn remember_recorded_region(path: &Path, params: RegionParams) {
    let mut recorded = RECORDED.lock().unwrap_or_else(PoisonError::into_inner);
    recorded.get_or_insert_default().entry(text_key(path)).or_insert(params);
}

/// Забыть ответы для `path`.
pub fn forget_region(path: &Path) {
    let key = answer_key(path);
    if let Some(map) = ANSWERS.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
        map.remove(&key);
    }
    if let Some(map) = RECORDED.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
        map.remove(&text_key(path));
        map.remove(&text_key(&key));
    }
}

/// Ответ, запомненный для `path`: явный, иначе — записи.
#[must_use]
pub fn region_answer(path: &Path) -> Option<RegionParams> {
    let key = answer_key(path);
    let answers = ANSWERS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(&params) = answers.as_ref().and_then(|map| map.get(&key)) {
        return Some(params);
    }
    drop(answers);
    let recorded = RECORDED.lock().unwrap_or_else(PoisonError::into_inner);
    let map = recorded.as_ref()?;
    map.get(&text_key(path)).or_else(|| map.get(&text_key(&key))).copied()
}

/// Что за файл по пути: папка дампа, минидамп и файл, который не
/// открывается, — [`RawRegion::NotRaw`]; ответ для пути — регион с ответом
/// (любой файл: ответ — явная воля); имя `region_…` — регион по имени (даже
/// с `MZ` в начале: это PE в раскладке памяти, а не файл PE); PE — `NotRaw`;
/// прочий файл `.bin` — [`RawRegion::NeedsAnswer`]; прочий файл другого
/// расширения — `NotRaw` (текст или архив, брошенный в окно, — не повод
/// спрашивать базу). Файл не читается дальше первых четырёх байт.
#[must_use]
pub fn raw_region(path: &Path) -> RawRegion {
    if path.is_dir() || crate::snapshot_folder(path).is_some() {
        return RawRegion::NotRaw;
    }
    let mut magic = [0u8; 4];
    let read = std::fs::File::open(path).and_then(|mut f| {
        use std::io::Read as _;
        f.read(&mut magic)
    });
    let Ok(n) = read else {
        return RawRegion::NotRaw;
    };
    if n == 4 && &magic == b"MDMP" {
        return RawRegion::NotRaw;
    }
    let name = path.file_name().and_then(|n| n.to_str()).and_then(parse_region_name);
    if let Some(params) = region_answer(path) {
        return RawRegion::Region(RegionSpec {
            params,
            name,
            answered: true,
            bits_from: BitsFrom::Answer,
        });
    }
    if let Some(name) = name {
        let (bits, bits_from) = named_bits(path, &name);
        let params = RegionParams { base: name.base, bits, code: name.executable() };
        return RawRegion::Region(RegionSpec {
            params,
            name: Some(name),
            answered: false,
            bits_from,
        });
    }
    if n >= 2 && magic.starts_with(b"MZ") {
        return RawRegion::NotRaw;
    }
    let bin = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("bin"));
    if bin { RawRegion::NeedsAnswer } else { RawRegion::NotRaw }
}

/// Разрядность региона по имени: из `dump_manifest.json` рядом, иначе 64,
/// если регион кончается выше 4 ГиБ, иначе 32 (догадка — строка `RGN0035`).
fn named_bits(path: &Path, name: &RegionName) -> (u32, BitsFrom) {
    if let Some(bits) = path.parent().and_then(crate::snapshot::folder_bitness) {
        return (bits, BitsFrom::Manifest);
    }
    if u128::from(name.base) + u128::from(name.size) > 1u128 << 32 {
        return (64, BitsFrom::AboveFourGiB);
    }
    (32, BitsFrom::Assumed)
}

/// Папка дампа, в которой лежит файл региона: рядом `dump_manifest.json`.
#[must_use]
pub fn region_dump_folder(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    crate::snapshot::has_manifest(parent).then(|| parent.to_path_buf())
}

/// Префикс хешируемого текста ключа: смена правила — новая версия.
const KEY_VERSION: &[u8] = b"vectre raw region key v1\n";

/// Ключ образа сырого региона: SHA-256 над SHA-256 файла `file_sha256`,
/// базой, разрядностью и «код/данные» (образ — другой: секция
/// исполняемая или нет, и кэши функций не должны путать одно с другим).
#[must_use]
pub fn region_identity(file_sha256: &[u8; 32], params: RegionParams) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(KEY_VERSION);
    h.update(file_sha256);
    h.update(params.base.to_le_bytes());
    h.update(params.bits.to_le_bytes());
    h.update([u8::from(params.code)]);
    h.finalize().into()
}
