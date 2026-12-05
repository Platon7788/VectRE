//! Проект VectRE — файл `*.vectre` на redb, только входы.
//!
//! Salsa сюда не пишется: CFG/SSA пересчитываются из байтов. Здесь —
//! [`Project::create`] / [`Project::open`], список образов (`add_image`),
//! overlay имён (`rename_function` / `name_of`) и undo по журналу `ops`.
//!
//! Все таблицы, кроме `meta`, `images` и `ops`, ключуются `(image_id, rva)`
//! или `image_id`: удаление образа ([`Project::remove_image`]) чистит их
//! каскадом в одной транзакции, а новый образ получает id из монотонного
//! счётчика `meta.next_image_id` — чужие комментарии, seed'ы и кэш функций
//! удалённого образа по наследству не переходят.
//!
//! **Хранилище образца** ([`samples`], SCR-1): тот же формат с одной
//! записью `images` — знания пользователя об образце без проекта,
//! `<каталог артефактов>/samples/<sha256[0..2]>/<sha256>.vectre`.
//!
//! **Чтение и запись.** [`Project::open_read`] — только чтение: общий
//! замок redb, файл не меняется (ни записи, ни заголовка при закрытии).
//! [`Project::open`] — запись. Схема одна — [`SCHEMA_VERSION`]: файл
//! другой (старше или новее) не открывается и не меняется ([`check_format`]);
//! старый проект пересоздают, старое хранилище образца очищают.
//!
//! **Исключение — файл, не закрытый чисто** (убитый писатель): любое
//! открытие, и [`Project::open_read`], и [`check_format`], сначала даёт redb
//! восстановить его на месте (значения таблиц те же), и только потом
//! читает схему — так и файл другой схемы меняется этим восстановлением
//! (см. `format.rs`, `docs/files.md`).
//!
//! **Долгое — вне замка.** Пока `Project` жив, файл заперт для всех
//! остальных (UI, `vectre-mcp`). Хеш образа ([`prepare_image`],
//! [`IndexCandidate::check_file`]) считается без открытого проекта;
//! [`Project::add_image`] и [`Project::function_index`] — удобные
//! сочетания для CLI и тестов, где держать файл некому мешать.

// `unsafe` — только Win32 в `file_id` (своя таблица `[lints]` в манифесте).
#![deny(unsafe_code)]

mod annotations;
mod file_id;
mod format;
mod images;
mod import;
mod index;
mod knowledge;
mod marks;
pub mod origin;
mod paths;
mod region_policy;
pub mod samples;
mod sharing;
mod test_support;

pub use file_id::{FileId, FileMeta};
pub use format::check_format;
use format::{check_schema, open_error};
pub use images::{ImageBundle, PreparedImage, hash_file, prepare_image};
pub use import::ImportReport;
pub use index::{CheckedIndex, FunctionIndex, FunctionIndexRow, IndexCandidate, IndexSource};
pub use marks::{ListingBookmark, ListingMark, ListingMarks};
pub use origin::{Edit, ItemKind, Owner, Refusal, UndoReport};
pub use paths::{
    annotation_key, annotation_va, canonical_path, input_annotation_key, same_image_path,
    strip_verbatim_disk,
};
pub use sharing::{
    Held, PEER_WAIT, WAIT_FRESH, WAIT_POLL, WaitNotice, open_patiently, someone_waits,
    wait_marker_path,
};
pub use test_support::set_schema_for_tests;

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use redb::{
    Database, DatabaseError, ReadOnlyDatabase, ReadTransaction, ReadableDatabase, ReadableTable,
    TableDefinition, WriteTransaction,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
/// id → (path, kind pe|minidump, optional pdb, sha256 bytes).
type ImageRow = (&'static str, &'static str, Option<&'static str>, &'static [u8]);
const IMAGES: TableDefinition<u64, ImageRow> = TableDefinition::new("images");
/// (image_id, rva) → user name. Overlay поверх export/PDB/`sub_*`; salsa не видит.
const OVERLAY: TableDefinition<(u64, u64), &str> = TableDefinition::new("overlay");
/// (image_id, rva) → пользовательский комментарий к строке листинга (B9a).
/// `text = ""` в OPS-журнале означает удаление (в самой таблице удалённых
/// записей нет: `remove` очищает ключ).
const COMMENTS: TableDefinition<(u64, u64), &str> = TableDefinition::new("comments");
/// (image_id, rva) → () — пользовательский seed «Make function here» (B9b,
/// P в IDA). Значение — единица без смысла (redb не любит `()`),
/// присутствие ключа = «этот адрес пользователь пометил началом функции».
/// Undo восстанавливает предыдущее наличие: `new = "1"` — seed добавлен,
/// `new = "0"` — снят; `old` в такой же кодировке.
const USER_FUNCTIONS: TableDefinition<(u64, u64), u8> = TableDefinition::new("user_functions");
/// seq → (kind, image_id, rva, old, new). Append-only журнал; undo берёт last.
type OpRow = (&'static str, u64, u64, Option<&'static str>, &'static str);
const OPS: TableDefinition<u64, OpRow> = TableDefinition::new("ops");
/// image_id → JSON `{stamp:{…}, index:{bits,base,entry,rows:[{rva,addr,name}]}}` —
/// индекс функций (не CFG) со штампом того, из чего он посчитан
/// (см. `index::IndexStamp`).
const FUNCTION_INDEX: TableDefinition<u64, &str> = TableDefinition::new("function_index");
/// Схема файла — единственная, которую знают чтение и запись.
///
/// Схема 7 (REDB5, 2026-11-25): строки в родных типах redb 5 (`Option<&str>`
/// с нишей `&str`); все таблицы заведены явно (`create_tables`); строк
/// образа, которого нет в `images`, не бывает (запись требует образа —
/// `require_image`, удаление чистит каскадом). Файл схемы старше
/// ([`Error::OldFormat`]) или новее ([`Error::NewerFormat`]) не
/// открывается и не меняется: миграции нет, старый проект пересоздают,
/// старое хранилище образца очищают.
pub const SCHEMA_VERSION: u64 = 7;
const KEY_SCHEMA: &str = "schema_version";
const KEY_CREATED: &str = "created";
/// Следующий id образа. Только растёт: id удалённого образа не переиспользуется.
const KEY_NEXT_IMAGE_ID: &str = "next_image_id";
/// Ревизия содержимого: +1 в каждой записи ([`Project::revision`]).
/// Аддитивный ключ — сборки без него его просто не читают.
const KEY_REVISION: &str = "revision";
/// `1` — файл — хранилище образца ([`samples`]), не проект.
const KEY_SAMPLE_STORE: &str = "sample_store";
const KIND_PE: &str = "pe";
const KIND_MINIDUMP: &str = "minidump";
/// RGN-1: папка дампа регионов (`dump_manifest.json` и файлы рядом).
const KIND_SNAPSHOT: &str = "snapshot";
/// RGN-3: один файл сырого региона; в записи — `region:<ответ>`
/// (`vect_image::RegionParams::to_text`): база, разрядность, код/данные.
const KIND_REGION: &str = "region";
const KIND_RENAME: &str = "rename";
const KIND_COMMENT: &str = "comment";
/// OPS-kind для «Make function» / «Remove user function» (B9b).
/// `new = "1"` — добавлено, `new = "0"` — снято; `old` в той же кодировке
/// (либо `None`, если seed раньше не отмечался).
const KIND_USER_FUNC: &str = "user_func";
const MINIDUMP_MAGIC: &[u8] = b"MDMP";
const PE_MAGIC: &[u8] = b"MZ";

/// Почему `.vectre` не открылся или не создался, образ не добавился, или undo пуст.
///
/// Битый или усечённый файл — ошибка, не паника. Нет пути на диске — ошибка,
/// не wipe списка образов. Пустой журнал — `NothingToUndo`, не паника.
/// Файл держит другой процесс — [`Error::Locked`] (повторить позже), а не
/// «битый файл».
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a usable .vectre: {0}")]
    NotAVectre(String),
    /// redb single-writer lock: файл уже открыт (другим процессом или другим
    /// `Project` этого же процесса). Временное состояние — повтор уместен.
    #[error(".vectre is locked by another open handle: {0}")]
    Locked(String),
    /// Ошибка ввода-вывода самого `.vectre` (нет файла, нет прав, диск).
    #[error("i/o error on .vectre: {0}")]
    Io(#[source] std::io::Error),
    #[error("image path missing: {0}")]
    MissingPath(String),
    #[error("not a PE or minidump: {0}")]
    NotAnImage(String),
    /// RGN-3: сырой файл без имени `region_…` и без ответа «база и
    /// разрядность» (`RGN0030`). `file_sha256` — хеш байтов файла: по нему
    /// хост ищет запомненный ответ, не читая файл второй раз.
    #[error("{why}")]
    RegionNeedsParams { why: String, file_sha256: [u8; 32] },
    /// NOMIGR-R2: проект уже держит ту же папку дампа с другим ключом
    /// (содержимое изменилось или `V1` до F24) — вторая запись не создаётся
    /// ([`PreparedImage::check_same_folder_key`]).
    #[error("{0}")]
    SameFolderOtherKey(String),
    /// Действие над проектом — над хранилищем образца ([`samples`]).
    #[error(
        "this file is a sample's saved analysis, not a project: the sample's own one is cleared from \
         the sample's menu in the hub, a copy of it can simply be deleted"
    )]
    SavedAnalysis,
    #[error("nothing to undo")]
    NothingToUndo,
    /// Запись в проект, открытый [`Project::open_read`].
    #[error(".vectre is open read-only")]
    ReadOnly,
    /// Последняя запись журнала неизвестного вида. Undo её **снял** (иначе
    /// журнал застрял бы на ней навсегда), но ничего не откатил.
    #[error("undo: dropped unrecognised journal entry #{seq} (kind {kind:?}); nothing reverted")]
    UnknownOp { seq: u64, kind: String },
    /// Правка не принята правилом происхождения (MCP-1, [`origin`]).
    #[error(transparent)]
    Refused(Refusal),
    /// Файл старого формата (`found` — `schema N` или формат файла redb):
    /// не открыт и не изменён. Проект пересоздают; хранилище образца
    /// (`store`, [`samples`]) очищают — «Очистить сохранённый анализ».
    #[error("{}", format::old_text(path, found, *store))]
    OldFormat { path: String, found: String, store: bool },
    /// Файл схемы новее этой сборки: не открыт и не изменён (`store` — как
    /// у [`Error::OldFormat`]).
    #[error("{}", format::newer_text(path, *schema, *store))]
    NewerFormat { path: String, schema: u64, store: bool },
}

impl Error {
    /// Временная ошибка: файл держит другой владелец — стоит повторить.
    pub fn is_locked(&self) -> bool {
        matches!(self, Self::Locked(_))
    }

    /// Пометка списков (проекты, образцы, хаб) для файла другого формата:
    /// проект — `old format — recreate`, хранилище образца — `old format —
    /// clear the saved analysis`, любой новее — `newer format — needs a
    /// newer VectRE`; прочие ошибки — `None`.
    #[must_use]
    pub fn format_note(&self) -> Option<&'static str> {
        match self {
            Self::OldFormat { store: false, .. } => Some("old format — recreate"),
            Self::OldFormat { store: true, .. } => Some("old format — clear the saved analysis"),
            Self::NewerFormat { .. } => Some("newer format — needs a newer VectRE"),
            _ => None,
        }
    }

    fn from_redb(err: impl Into<redb::Error>) -> Self {
        match err.into() {
            redb::Error::DatabaseAlreadyOpen => Self::Locked("database already open".into()),
            // Читатель на redb 4.3/4.4 держит файл: тоже временно.
            redb::Error::LockProtocolMismatch => {
                Self::Locked("held by a reader of an older redb".into())
            }
            redb::Error::Io(e) => Self::Io(e),
            other => Self::NotAVectre(other.to_string()),
        }
    }

    fn locked_at(self, path: &Path) -> Self {
        match self {
            Self::Locked(_) => Self::Locked(path.display().to_string()),
            other => other,
        }
    }
}

/// PE (`MZ`), minidump (`MDMP`) или папка дампа регионов (RGN-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Pe,
    Minidump,
    /// Папка дампа регионов — снимок процесса (`vect_image::snapshot_folder`):
    /// путь образа — каталог, sha256 — ключ папки
    /// (`vect_image::snapshot_identity`).
    Snapshot,
    /// Один файл сырого региона (RGN-3, `vect_image::raw_region`): sha256 —
    /// ключ региона (`vect_image::region_identity`: байты, база,
    /// разрядность, код/данные), параметры — в записи
    /// ([`ImageRecord::region`]).
    Region,
}

impl ImageKind {
    /// Вид открытого образа: папка дампа, minidump или PE.
    #[must_use]
    pub fn of(image: &vect_image::Image) -> Self {
        if image.is_region() {
            Self::Region
        } else if image.is_snapshot() {
            Self::Snapshot
        } else if image.is_dump() {
            Self::Minidump
        } else {
            Self::Pe
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pe => KIND_PE,
            Self::Minidump => KIND_MINIDUMP,
            Self::Snapshot => KIND_SNAPSHOT,
            Self::Region => KIND_REGION,
        }
    }

    /// Вид записи и ответ региона: `region:<ответ>` — регион с ответом.
    fn parse(s: &str) -> Result<(Self, Option<vect_image::RegionParams>), Error> {
        match s {
            KIND_PE => Ok((Self::Pe, None)),
            KIND_MINIDUMP => Ok((Self::Minidump, None)),
            KIND_SNAPSHOT => Ok((Self::Snapshot, None)),
            other => {
                let params = other
                    .strip_prefix(KIND_REGION)
                    .and_then(|rest| rest.strip_prefix(':'))
                    .and_then(vect_image::RegionParams::parse_text);
                match params {
                    Some(p) => Ok((Self::Region, Some(p))),
                    None => Err(Error::NotAVectre(format!("unknown image kind {other}"))),
                }
            }
        }
    }

    /// Строка вида в записи `images`: у региона — с ответом.
    fn record_text(self, region: Option<vect_image::RegionParams>) -> String {
        match (self, region) {
            (Self::Region, Some(p)) => format!("{KIND_REGION}:{}", p.to_text()),
            _ => self.as_str().to_owned(),
        }
    }
}

/// Строка таблицы `images`: путь, kind, sidecar PDB, sha256 байтов файла.
///
/// `path` / `pdb` — абсолютные: относительный путь в файле (ручная правка,
/// перенос проекта) разрешается от каталога `.vectre`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRecord {
    pub id: u64,
    /// Путь выбрал автор файла: до обращения к диску — `vect_perf::recorded_path`.
    pub path: PathBuf,
    pub kind: ImageKind,
    pub pdb: Option<PathBuf>,
    pub sha256: [u8; 32],
    /// RGN-3: ответ «база и разрядность» сырого региона (у прочих `None`).
    /// Чтение записи запоминает его для пути в процессе, если своего ответа
    /// у процесса нет (`vect_image::remember_recorded_region`): образ
    /// записи открывается по пути, как любой другой.
    pub region: Option<vect_image::RegionParams>,
}

enum Db {
    Write(Database),
    Read(ReadOnlyDatabase),
}

/// Открытый проект. На запись ([`Project::open`]) — эксклюзивный замок,
/// на чтение ([`Project::open_read`]) — общий, пока значение живо.
pub struct Project {
    db: Db,
    /// Каталог `.vectre` — база для относительных путей образов.
    dir: PathBuf,
}

fn next_seq(ops: &redb::Table<'_, u64, OpRow>) -> Result<u64, Error> {
    match ops.last().map_err(Error::from_redb)? {
        Some((k, _)) => {
            k.value().checked_add(1).ok_or_else(|| Error::NotAVectre("op seq overflow".into()))
        }
        None => Ok(1),
    }
}

/// Аннотация пишется только образу, который есть в `images` (RV-H H3,
/// находка 8): иначе строка — сирота, её не удалит ни один `remove_image`,
/// а образ, получивший этот id позже, её не заказывал. Проверка — в той же
/// транзакции записи, что и сама правка.
fn require_image(txn: &WriteTransaction, image_id: u64) -> Result<(), Error> {
    let table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
    if table.get(image_id).map_err(Error::from_redb)?.is_none() {
        return Err(Error::MissingPath(format!("image id {image_id}")));
    }
    Ok(())
}

/// Диапазон ключей `(image_id, *)` таблиц с кортежным ключом.
fn image_range(image_id: u64) -> std::ops::RangeInclusive<(u64, u64)> {
    (image_id, 0)..=(image_id, u64::MAX)
}

impl Project {
    /// Создать пустой `.vectre` по `path`. Файл уже есть — ошибка, не overwrite.
    pub fn create(path: &Path) -> Result<Self, Error> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| Error::NotAVectre(format!("{}: {e}", path.display())))?;
        match Self::init_empty(file, project_dir(path)) {
            Ok(project) => Ok(project),
            Err(e) => {
                let _ = std::fs::remove_file(path);
                Err(e)
            }
        }
    }

    /// Открыть существующий `.vectre` на запись. Усечённый или чужой файл —
    /// ошибка; файл держит другой владелец — [`Error::Locked`].
    ///
    /// Файл другой схемы ([`check_format`]) — отказ до открытия на запись:
    /// файл не меняется.
    pub fn open(path: &Path) -> Result<Self, Error> {
        check_format(path)?;
        let db = Database::open(path).map_err(|e| open_error(path, e))?;
        check_schema(&db, path)?;
        Ok(Self { db: Db::Write(db), dir: project_dir(path) })
    }

    /// Открыть `.vectre` только на чтение: общий замок (другие читатели не
    /// мешают, писатель ждёт), файл не меняется — ни записи, ни заголовка
    /// при закрытии. Запись — [`Error::ReadOnly`].
    ///
    /// Файл другой схемы — отказ, как у [`Self::open`]. Файл, не закрытый
    /// чисто (сбой писателя), сначала восстанавливает redb — на месте,
    /// таблиц не меняя, — и только потом читается его схема
    /// ([`check_format`]).
    pub fn open_read(path: &Path) -> Result<Self, Error> {
        let db = match ReadOnlyDatabase::open(path) {
            Ok(db) => db,
            Err(DatabaseError::RepairAborted) => format::repaired(path)?,
            Err(e) => return Err(open_error(path, e)),
        };
        check_schema(&db, path)?;
        Ok(Self { db: Db::Read(db), dir: project_dir(path) })
    }

    /// Открыт ли проект только на чтение.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        matches!(self.db, Db::Read(_))
    }

    /// Ревизия содержимого: растёт с каждой записью через `vect-project`
    /// (любым процессом). Файл до этого ключа — 0.
    ///
    /// # Errors
    /// Ошибка чтения redb.
    pub fn revision(&self) -> Result<u64, Error> {
        let txn = self.read()?;
        let meta = txn.open_table(META).map_err(Error::from_redb)?;
        Ok(meta.get(KEY_REVISION).map_err(Error::from_redb)?.map_or(0, |v| v.value()))
    }

    fn read(&self) -> Result<ReadTransaction, Error> {
        match &self.db {
            Db::Write(db) => db.begin_read(),
            Db::Read(db) => db.begin_read(),
        }
        .map_err(Error::from_redb)
    }

    /// Транзакция записи; ревизия содержимого поднимается в ней же.
    fn write(&self) -> Result<WriteTransaction, Error> {
        let Db::Write(db) = &self.db else {
            return Err(Error::ReadOnly);
        };
        let txn = db.begin_write().map_err(Error::from_redb)?;
        bump_revision(&txn)?;
        Ok(txn)
    }

    fn init_empty(file: std::fs::File, dir: PathBuf) -> Result<Self, Error> {
        let backend = redb::backends::FileBackend::new(file);
        let db = Database::builder().create_with_backend(backend).map_err(Error::from_redb)?;
        let created =
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let txn = db.begin_write().map_err(Error::from_redb)?;
        create_tables(&txn)?;
        {
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.insert(KEY_SCHEMA, SCHEMA_VERSION).map_err(Error::from_redb)?;
            meta.insert(KEY_CREATED, created).map_err(Error::from_redb)?;
            meta.insert(KEY_NEXT_IMAGE_ID, 1).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(Self { db: Db::Write(db), dir })
    }

    /// Абсолютный путь из хранимого: относительный — от каталога `.vectre`,
    /// `..` снимается по тексту. Путь выбрал автор файла: до обращения к диску
    /// — `vect_perf::recorded_path`.
    fn resolve(&self, stored: &str) -> PathBuf {
        let p = Path::new(stored);
        if p.is_absolute() || p.has_root() {
            p.to_path_buf()
        } else {
            paths::lexical(&self.dir.join(p))
        }
    }
}

/// Все таблицы схемы [`SCHEMA_VERSION`] — явно (создание файла):
/// читатель не гадает, «нет таблицы» это или «пусто», — нет таблицы значит
/// битый файл.
fn create_tables(txn: &WriteTransaction) -> Result<(), Error> {
    txn.open_table(META).map_err(Error::from_redb)?;
    txn.open_table(IMAGES).map_err(Error::from_redb)?;
    txn.open_table(OVERLAY).map_err(Error::from_redb)?;
    txn.open_table(COMMENTS).map_err(Error::from_redb)?;
    txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
    txn.open_table(OPS).map_err(Error::from_redb)?;
    txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
    knowledge::create_tables(txn)?;
    marks::create_tables(txn)
}

/// +1 к ревизии содержимого в транзакции записи.
fn bump_revision(txn: &WriteTransaction) -> Result<(), Error> {
    let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
    let now = meta.get(KEY_REVISION).map_err(Error::from_redb)?.map_or(0, |v| v.value());
    meta.insert(KEY_REVISION, now.wrapping_add(1)).map_err(Error::from_redb)?;
    Ok(())
}

/// Каталог `.vectre` — абсолютный, если удаётся.
fn project_dir(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    abs.parent().map(Path::to_path_buf).unwrap_or_default()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
