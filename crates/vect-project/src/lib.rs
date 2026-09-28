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
//! **Чтение и запись.** [`Project::open_read`] — только чтение: общий
//! замок redb, файл не меняется (ни миграции, ни заголовка при закрытии),
//! старая схема читается как есть. [`Project::open`] — запись: файл старой
//! схемы сначала копируется в `<файл>.v<N>.bak`, потом мигрирует.
//!
//! **Долгое — вне замка.** Пока `Project` жив, файл заперт для всех
//! остальных (UI, `vectre-mcp`). Хеш образа ([`prepare_image`],
//! [`IndexCandidate::check_file`]) считается без открытого проекта;
//! [`Project::add_image`] и [`Project::function_index`] — удобные
//! сочетания для CLI и тестов, где держать файл некому мешать.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use redb::{
    Database, DatabaseError, ReadOnlyDatabase, ReadTransaction, ReadableDatabase, ReadableTable,
    TableDefinition, TableError, TableHandle, WriteTransaction,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
/// id → (path, kind pe|minidump, optional pdb, sha256 bytes).
type ImageRow = (&'static str, &'static str, Option<&'static str>, &'static [u8]);
const IMAGES: TableDefinition<u64, ImageRow> = TableDefinition::new("images");
/// (image_id, rva) → user name. Overlay поверх export/PDB/`sub_*`; salsa не видит.
const OVERLAY: TableDefinition<(u64, u64), &str> = TableDefinition::new("overlay");
const OVERLAY_V1: TableDefinition<u64, &str> = TableDefinition::new("overlay");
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
type OpRowV1 = (&'static str, u64, Option<&'static str>, &'static str);
const OPS: TableDefinition<u64, OpRow> = TableDefinition::new("ops");
const OPS_V1: TableDefinition<u64, OpRowV1> = TableDefinition::new("ops");
/// image_id → JSON `{stamp:{…}, index:{bits,base,entry,rows:[{rva,addr,name}]}}` —
/// индекс функций (не CFG) со штампом того, из чего он посчитан
/// (см. [`IndexStamp`]).
const FUNCTION_INDEX: TableDefinition<u64, &str> = TableDefinition::new("function_index");
/// Schema 4: `comments` / `user_functions` / op kinds `comment` и
/// `user_func` (появились в 3 без поднятия версии), монотонный
/// `meta.next_image_id`, штампованный `function_index`.
const SCHEMA_VERSION: u64 = 4;
const SCHEMA_V3: u64 = 3;
const SCHEMA_V2: u64 = 2;
const SCHEMA_V1: u64 = 1;
const KEY_SCHEMA: &str = "schema_version";
const KEY_CREATED: &str = "created";
/// Следующий id образа. Только растёт: id удалённого образа не переиспользуется.
const KEY_NEXT_IMAGE_ID: &str = "next_image_id";
/// Ревизия содержимого: +1 в каждой записи ([`Project::revision`]).
/// Аддитивный ключ — сборки без него его просто не читают.
const KEY_REVISION: &str = "revision";
const KIND_PE: &str = "pe";
const KIND_MINIDUMP: &str = "minidump";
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
    #[error("nothing to undo")]
    NothingToUndo,
    /// Запись в проект, открытый [`Project::open_read`].
    #[error(".vectre is open read-only")]
    ReadOnly,
    /// Последняя запись журнала неизвестного вида. Undo её **снял** (иначе
    /// журнал застрял бы на ней навсегда), но ничего не откатил.
    #[error("undo: dropped unrecognised journal entry #{seq} (kind {kind:?}); nothing reverted")]
    UnknownOp { seq: u64, kind: String },
}

impl Error {
    /// Временная ошибка: файл держит другой владелец — стоит повторить.
    pub fn is_locked(&self) -> bool {
        matches!(self, Self::Locked(_))
    }

    fn from_redb(err: impl Into<redb::Error>) -> Self {
        match err.into() {
            redb::Error::DatabaseAlreadyOpen => Self::Locked("database already open".into()),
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

/// PE (`MZ`) или minidump (`MDMP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Pe,
    Minidump,
}

impl ImageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pe => KIND_PE,
            Self::Minidump => KIND_MINIDUMP,
        }
    }

    fn parse(s: &str) -> Result<Self, Error> {
        match s {
            KIND_PE => Ok(Self::Pe),
            KIND_MINIDUMP => Ok(Self::Minidump),
            other => Err(Error::NotAVectre(format!("unknown image kind {other}"))),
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
    pub path: PathBuf,
    pub kind: ImageKind,
    pub pdb: Option<PathBuf>,
    pub sha256: [u8; 32],
}

/// Одна строка сохранённого индекса функций (не CFG).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionIndexRow {
    pub rva: u64,
    pub addr: u64,
    pub name: String,
}

/// Снимок индекса функций образа в `.vectre`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionIndex {
    pub bits: u32,
    pub base: u64,
    pub entry: Option<u64>,
    pub rows: Vec<FunctionIndexRow>,
    /// Отпечаток фактов rdex, из которых посчитан список
    /// (`vect_db::discovery_facts`, P7.4): тот, кто читает индекс, сверяет
    /// его с отпечатком свежеоткрытого образа — обновление rdex, поменявшее
    /// семена или директории при том же файле, делает индекс устаревшим.
    /// Запись без поля (до P7.4) — пустая строка: не совпадёт ни с чем.
    #[serde(default)]
    pub facts: String,
}

/// Версия штампа индекса. 2 — размер/mtime/seed'ы сняты при анализе
/// ([`IndexSource`]), не при сохранении; записи версии 1 (штамп времени
/// сохранения) устарели все: файл, пересобранный при открытой вкладке,
/// получал новый размер/mtime рядом со старым списком.
const STAMP_VERSION: u32 = 2;

/// Из чего посчитан сохранённый [`FunctionIndex`]: sha256 образа (из
/// `images`), размер и mtime файла **на момент анализа**, хеш
/// пользовательских seed'ов анализа. Любое расхождение при чтении — индекс
/// устарел, `Ok(None)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IndexStamp {
    #[serde(default)]
    v: u32,
    sha256: String,
    file_len: u64,
    file_mtime_ns: Option<u128>,
    seeds: String,
    /// Байты анализа известны как `sha256`: тогда сдвиг размера/mtime
    /// (копия, touch) решается хешем файла. Иначе сдвиг — сразу устарел:
    /// файл мог быть пересобран до анализа и возвращён после.
    #[serde(default)]
    content_verified: bool,
}

#[derive(Serialize, Deserialize)]
struct StampedIndex {
    stamp: IndexStamp,
    index: FunctionIndex,
}

/// Размер и mtime файла — дешёвый отпечаток без чтения содержимого.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileMeta {
    pub len: u64,
    pub mtime_ns: Option<u128>,
}

impl FileMeta {
    /// Отпечаток файла `path` (один `stat`).
    ///
    /// # Errors
    /// Нет файла / нет прав.
    pub fn of(path: &Path) -> std::io::Result<Self> {
        let meta = std::fs::metadata(path)?;
        Ok(Self { len: meta.len(), mtime_ns: mtime_ns(&meta) })
    }
}

/// Из чего анализ посчитал список функций (16): снимается **до** чтения
/// образа — файл, изменённый во время или после анализа, тогда не совпадёт
/// с этим отпечатком, и индекс честно устареет. Едет от анализа к
/// [`Project::set_function_index`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexSource {
    file: FileMeta,
    seeds: String,
    content: Option<[u8; 32]>,
}

impl IndexSource {
    /// Отпечаток файла `path` и seed'ов, с которыми его будут анализировать.
    ///
    /// # Errors
    /// `stat` файла не удался.
    pub fn capture(path: &Path, seeds: &[u64]) -> std::io::Result<Self> {
        Ok(Self { file: FileMeta::of(path)?, seeds: seeds_hash(seeds), content: None })
    }

    /// Вызывающий ручается: байты с отпечатком [`Self::file`] хешируются в
    /// `sha256` (проверено хешем при том же размере/mtime).
    #[must_use]
    pub fn with_content(mut self, sha256: [u8; 32]) -> Self {
        self.content = Some(sha256);
        self
    }

    #[must_use]
    pub fn file(&self) -> FileMeta {
        self.file
    }
}

enum Db {
    Write(Database),
    Read(ReadOnlyDatabase),
}

/// Что сделала миграция при открытии на запись.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    /// Схема файла до миграции.
    pub from: u64,
    /// Копия файла до миграции — откат для старой сборки.
    pub backup: PathBuf,
}

/// Открытый проект. На запись ([`Project::open`]) — эксклюзивный замок,
/// на чтение ([`Project::open_read`]) — общий, пока значение живо.
pub struct Project {
    db: Db,
    /// Каталог `.vectre` — база для относительных путей образов.
    dir: PathBuf,
    /// Схема файла как лежит (у открытого на запись — всегда текущая).
    schema: u64,
    migration: Option<Migration>,
}

/// Ключ аннотации (имя, комментарий, seed) по адресу: `VA − база` по
/// модулю 2^64 (RV-H H3, находка 5). У PE — обычный RVA: всё, что лежит в
/// образе, не ниже базы. У дампа база — первый модуль, а код ниже неё
/// (модули ниже первого, JIT, распакованные регионы) бывает всегда: там
/// ключ «заворачивается» (`base − 1` → `u64::MAX`). Отображение взаимно
/// однозначно при данной базе — прежнее `saturating_sub` сводило всё ниже
/// базы к ключу 0, и одно имя доставалось всем таким функциям.
///
/// **Формат файла не менялся**: для каждого адреса, который прежние сборки
/// могли записать без потерь (VA ≥ базы), ключ тот же — старые проекты
/// читаются как есть, схема прежняя. Старая сборка читает новый файл, но
/// аннотаций ниже базы дампа не видит (её `база + ключ` насыщается; вывод
/// `vectre functions --project` старой сборки покажет такое имя у адреса
/// `0xFFFF…FFFF`). Обратно: ключи, записанные прежними сборками для адресов
/// ниже базы, были испорчены при записи (UI писал 0, CLI/MCP — сам VA) и
/// восстановить их нельзя; они читаются как `база + ключ`, как и прежде.
#[must_use]
pub fn annotation_key(va: u64, image_base: u64) -> u64 {
    va.wrapping_sub(image_base)
}

/// Обратное к [`annotation_key`]: VA аннотации по ключу и базе образа.
#[must_use]
pub fn annotation_va(key: u64, image_base: u64) -> u64 {
    image_base.wrapping_add(key)
}

/// Адрес, введённый человеком (CLI `project rename`, инструменты MCP) →
/// ключ аннотации. У PE адрес ниже базы — уже RVA (так его печатают
/// дизассемблеры и PDB-утилиты); у дампа адрес всегда VA — ниже базы там
/// живёт настоящий код, и «RVA-сокращение» сделало бы ключ неоднозначным.
#[must_use]
pub fn input_annotation_key(addr: u64, image_base: u64, kind: ImageKind) -> u64 {
    match kind {
        ImageKind::Pe if addr < image_base => addr,
        _ => annotation_key(addr, image_base),
    }
}

/// Сетевой путь или устройство — по одному только тексту пути, без
/// ввода-вывода: префикс не диск (`\\host\share`, `//host/share`,
/// `\\?\UNC\…`, `\\.\pipe\…`, `\\?\GLOBALROOT\…`) или имя DOS-устройства
/// (`CON`, `NUL`, `COM1`…`COM9`, `LPT1`…`LPT9`, с расширением или без —
/// `con.txt` тоже консоль).
///
/// Путь из `.vectre` — недоверенные данные: `canonicalize` / `open` по
/// `\\host\share` — SMB-сессия с NTLM-ответом пользователя, по `CON` или
/// именованному каналу — вечное чтение. Звать до любого ввода-вывода.
pub fn is_share_or_device(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    if let Some(Component::Prefix(p)) = path.components().next()
        && !matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    {
        return true;
    }
    // `//host/share` на не-Windows-разборе путей — тоже сеть.
    if let Some(s) = path.to_str()
        && (s.starts_with("\\\\") || s.starts_with("//"))
        && !s.starts_with(r"\\?\")
    {
        return true;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return false };
    let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    match stem.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => true,
        s => {
            s.len() == 4
                && (s.starts_with("COM") || s.starts_with("LPT"))
                && s.as_bytes()[3].is_ascii_digit()
                && s.as_bytes()[3] != b'0'
        }
    }
}

/// Канонический путь для хранения: `canonicalize` без verbatim-префикса
/// `\\?\` у обычного диска (`\\?\C:\x` → `C:\x`) — так путь читается
/// человеком и совпадает с тем, что показывает проводник.
pub fn canonical_path(path: &Path) -> std::io::Result<PathBuf> {
    let canon = std::fs::canonicalize(path)?;
    Ok(strip_verbatim_disk(canon))
}

fn strip_verbatim_disk(path: PathBuf) -> PathBuf {
    if let Some(s) = path.to_str()
        && let Some(rest) = s.strip_prefix(r"\\?\")
        && rest.as_bytes().get(1) == Some(&b':')
        && rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
    {
        return PathBuf::from(rest);
    }
    path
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
    let missing = || Error::MissingPath(format!("image id {image_id}"));
    let table = match txn.open_table(IMAGES) {
        Ok(t) => t,
        Err(TableError::TableDoesNotExist(_)) => return Err(missing()),
        Err(e) => return Err(Error::from_redb(e)),
    };
    if table.get(image_id).map_err(Error::from_redb)?.is_none() {
        return Err(missing());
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
    /// Файл старой схемы мигрирует — но сначала копируется в
    /// `<файл>.v<N>.bak` (под общим замком: никто не пишет, пока идёт
    /// копия), см. [`Self::migration`]. Старая сборка, отказавшаяся от
    /// файла новой схемы, открывает эту копию.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let dir = project_dir(path);
        let mut backup: Option<(u64, PathBuf)> = None;
        // Схема файла может смениться между копией и открытием на запись
        // (другой процесс мигрировал его сам) — тогда круг заново.
        for _ in 0..4 {
            // Сначала — под общим замком и без единой записи: старую схему
            // копируем ровно такой, какой нашли (открытие на запись уже
            // переписало бы заголовок).
            match ReadOnlyDatabase::open(path) {
                Ok(ro) => {
                    let version = schema_of(&ro)?;
                    check_schema(version)?;
                    if version != SCHEMA_VERSION && backup.as_ref().is_none_or(|b| b.0 != version) {
                        backup = Some((version, backup_file(path, version)?));
                    }
                }
                // Не закрыт чисто: открытие на запись восстановит, и снова.
                Err(DatabaseError::RepairAborted) => {
                    drop(Database::open(path).map_err(|e| Error::from_redb(e).locked_at(path))?);
                    continue;
                }
                Err(e) => return Err(Error::from_redb(e).locked_at(path)),
            }
            let db = Database::open(path).map_err(|e| Error::from_redb(e).locked_at(path))?;
            let version = schema_of(&db)?;
            check_schema(version)?;
            if version == SCHEMA_VERSION {
                return Ok(Self {
                    db: Db::Write(db),
                    dir,
                    schema: SCHEMA_VERSION,
                    migration: None,
                });
            }
            if let Some((from, bak)) = backup.take_if(|b| b.0 == version) {
                migrate(&db, version)?;
                let migration = Some(Migration { from, backup: bak });
                return Ok(Self { db: Db::Write(db), dir, schema: SCHEMA_VERSION, migration });
            }
        }
        Err(Error::NotAVectre(format!("{}: schema kept changing while migrating", path.display())))
    }

    /// Открыть `.vectre` только на чтение: общий замок (другие читатели не
    /// мешают, писатель ждёт), файл не меняется — ни миграции, ни записи
    /// заголовка при закрытии. Старая схема (1–3) читается как есть: её
    /// сироты (строки удалённых образов) не видны, несштампованный индекс
    /// функций — `None`. Запись — [`Error::ReadOnly`].
    ///
    /// Файл, не закрытый чисто (сбой писателя), сначала восстанавливается
    /// открытием на запись — без миграции.
    pub fn open_read(path: &Path) -> Result<Self, Error> {
        let db = match ReadOnlyDatabase::open(path) {
            Ok(db) => db,
            Err(DatabaseError::RepairAborted) => {
                drop(Database::open(path).map_err(|e| Error::from_redb(e).locked_at(path))?);
                ReadOnlyDatabase::open(path).map_err(|e| Error::from_redb(e).locked_at(path))?
            }
            Err(e) => return Err(Error::from_redb(e).locked_at(path)),
        };
        let schema = schema_of(&db)?;
        check_schema(schema)?;
        Ok(Self { db: Db::Read(db), dir: project_dir(path), schema, migration: None })
    }

    /// Миграция, сделанная этим открытием (схема до неё и копия файла).
    #[must_use]
    pub fn migration(&self) -> Option<&Migration> {
        self.migration.as_ref()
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
        let meta = match txn.open_table(META) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(0),
            Err(e) => return Err(Error::from_redb(e)),
        };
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

    /// Живые id образов: строки аннотаций других id — сироты, их чтение
    /// прячет. Старая схема (1–3, открытая на чтение) оставляла строки
    /// удалённых образов; схема 4 до RV-H H3 принимала запись под любым id —
    /// вкладка без проекта (scratch, id с битом 63) писала имена и
    /// комментарии в открытый проект. Такие строки из файла не удаляются
    /// (чтение файл не меняет), но не видны никому; новых не бывает:
    /// запись требует образа ([`require_image`]).
    fn live_ids(txn: &ReadTransaction) -> Result<BTreeSet<u64>, Error> {
        let table = match txn.open_table(IMAGES) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeSet::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut ids = BTreeSet::new();
        for entry in table.iter().map_err(Error::from_redb)? {
            ids.insert(entry.map_err(Error::from_redb)?.0.value());
        }
        Ok(ids)
    }

    fn init_empty(file: std::fs::File, dir: PathBuf) -> Result<Self, Error> {
        let db = Database::builder().create_file(file).map_err(Error::from_redb)?;
        let created =
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let txn = db.begin_write().map_err(Error::from_redb)?;
        {
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.insert(KEY_SCHEMA, SCHEMA_VERSION).map_err(Error::from_redb)?;
            meta.insert(KEY_CREATED, created).map_err(Error::from_redb)?;
            meta.insert(KEY_NEXT_IMAGE_ID, 1).map_err(Error::from_redb)?;
        }
        txn.open_table(IMAGES).map_err(Error::from_redb)?;
        txn.open_table(OVERLAY).map_err(Error::from_redb)?;
        txn.open_table(COMMENTS).map_err(Error::from_redb)?;
        txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
        txn.open_table(OPS).map_err(Error::from_redb)?;
        txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
        txn.commit().map_err(Error::from_redb)?;
        Ok(Self { db: Db::Write(db), dir, schema: SCHEMA_VERSION, migration: None })
    }

    /// Schema 1 `addr → name`: один образ — ключи `(id, addr)`; 2+ — не гадать.
    fn migrate_v1(db: &Database) -> Result<(), Error> {
        let txn = db.begin_write().map_err(Error::from_redb)?;
        bump_revision(&txn)?;
        let image_ids = {
            match txn.open_table(IMAGES) {
                Ok(table) => {
                    let mut ids = Vec::new();
                    for entry in table.iter().map_err(Error::from_redb)? {
                        let (k, _) = entry.map_err(Error::from_redb)?;
                        ids.push(k.value());
                    }
                    ids
                }
                Err(TableError::TableDoesNotExist(_)) => Vec::new(),
                Err(e) => return Err(Error::from_redb(e)),
            }
        };
        let overlay_rows = {
            match txn.open_table(OVERLAY_V1) {
                Ok(table) => {
                    let mut rows = Vec::new();
                    for entry in table.iter().map_err(Error::from_redb)? {
                        let (k, v) = entry.map_err(Error::from_redb)?;
                        rows.push((k.value(), v.value().to_owned()));
                    }
                    rows
                }
                Err(TableError::TableDoesNotExist(_)) => Vec::new(),
                Err(e) => return Err(Error::from_redb(e)),
            }
        };
        let ops_rows = {
            match txn.open_table(OPS_V1) {
                Ok(table) => {
                    let mut rows = Vec::new();
                    for entry in table.iter().map_err(Error::from_redb)? {
                        let (k, v) = entry.map_err(Error::from_redb)?;
                        let (kind, addr, old, new) = v.value();
                        rows.push((
                            k.value(),
                            kind.to_owned(),
                            addr,
                            old.map(str::to_owned),
                            new.to_owned(),
                        ));
                    }
                    rows
                }
                Err(TableError::TableDoesNotExist(_)) => Vec::new(),
                Err(e) => return Err(Error::from_redb(e)),
            }
        };
        let migrate_id = if overlay_rows.is_empty() && ops_rows.is_empty() {
            None
        } else {
            match image_ids.as_slice() {
                [id] => Some(*id),
                other => {
                    return Err(Error::NotAVectre(format!(
                        "schema 1 overlay cannot be migrated: {} images, need exactly one",
                        other.len()
                    )));
                }
            }
        };
        txn.delete_table(OVERLAY_V1).map_err(Error::from_redb)?;
        txn.delete_table(OPS_V1).map_err(Error::from_redb)?;
        {
            let mut overlay = txn.open_table(OVERLAY).map_err(Error::from_redb)?;
            let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
            if let Some(image_id) = migrate_id {
                for (addr, name) in &overlay_rows {
                    overlay.insert((image_id, *addr), name.as_str()).map_err(Error::from_redb)?;
                }
                for (seq, kind, addr, old, new) in &ops_rows {
                    ops.insert(
                        *seq,
                        (kind.as_str(), image_id, *addr, old.as_deref(), new.as_str()),
                    )
                    .map_err(Error::from_redb)?;
                }
            }
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.insert(KEY_SCHEMA, SCHEMA_V2).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Schema 2 → 3: additive `function_index` table; CFG/snapshots still not stored.
    fn migrate_v2_to_v3(db: &Database) -> Result<(), Error> {
        let txn = db.begin_write().map_err(Error::from_redb)?;
        bump_revision(&txn)?;
        txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
        {
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.insert(KEY_SCHEMA, SCHEMA_V3).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Schema 3 → 4. В schema 3 `remove_image` чистил только `images` и
    /// `overlay`, а id нового образа был `last + 1` — осиротевшие
    /// комментарии, seed'ы, записи журнала и кэш функций удалённого образа
    /// доставались следующему. Здесь: сироты (id, которого нет в `images`)
    /// удаляются, `next_image_id = max + 1`, старый `function_index` без
    /// штампа сбрасывается (discovery пересчитает), таблицы `comments` /
    /// `user_functions` заводятся явно.
    fn migrate_v3_to_v4(db: &Database) -> Result<(), Error> {
        let txn = db.begin_write().map_err(Error::from_redb)?;
        bump_revision(&txn)?;
        let live: std::collections::BTreeSet<u64> = {
            let table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
            let mut ids = std::collections::BTreeSet::new();
            for entry in table.iter().map_err(Error::from_redb)? {
                let (k, _) = entry.map_err(Error::from_redb)?;
                ids.insert(k.value());
            }
            ids
        };
        {
            let mut overlay = txn.open_table(OVERLAY).map_err(Error::from_redb)?;
            overlay.retain(|(id, _), _| live.contains(&id)).map_err(Error::from_redb)?;
            let mut comments = txn.open_table(COMMENTS).map_err(Error::from_redb)?;
            comments.retain(|(id, _), _| live.contains(&id)).map_err(Error::from_redb)?;
            let mut seeds = txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
            seeds.retain(|(id, _), _| live.contains(&id)).map_err(Error::from_redb)?;
            let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
            ops.retain(|_, (_, id, _, _, _)| live.contains(&id)).map_err(Error::from_redb)?;
            let mut index = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
            index.retain(|_, _| false).map_err(Error::from_redb)?;
            let next = live
                .last()
                .map_or(Some(1), |m| m.checked_add(1))
                .ok_or_else(|| Error::NotAVectre("image id overflow".into()))?;
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.insert(KEY_NEXT_IMAGE_ID, next).map_err(Error::from_redb)?;
            meta.insert(KEY_SCHEMA, SCHEMA_VERSION).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Абсолютный путь из хранимого: относительный — от каталога `.vectre`.
    fn resolve(&self, stored: &str) -> PathBuf {
        let p = Path::new(stored);
        if p.is_absolute() || p.has_root() { p.to_path_buf() } else { self.dir.join(p) }
    }

    /// Записать путь образа и optional PDB: [`prepare_image`] (хеш файла)
    /// и [`Self::add_prepared`] подряд. Хеш многогигабайтного дампа — секунды,
    /// и всё это время проект заперт: тот, кто делит файл с другими (UI,
    /// MCP), зовёт [`prepare_image`] до открытия проекта.
    pub fn add_image(&self, path: &Path, pdb: Option<&Path>) -> Result<u64, Error> {
        self.add_prepared(&prepare_image(path, pdb)?)
    }

    /// Записать подготовленный образ ([`prepare_image`]) — одна короткая
    /// транзакция, без чтения файла образа.
    pub fn add_prepared(&self, image: &PreparedImage) -> Result<u64, Error> {
        let txn = self.write()?;
        let id = insert_image(&txn, &image.path, image.kind, image.pdb.as_deref(), &image.sha256)?;
        txn.commit().map_err(Error::from_redb)?;
        Ok(id)
    }

    /// Всё, что проект знает об образе: запись, имена, комментарии, seed'ы и
    /// сохранённый индекс функций — для переноса в другой проект
    /// ([`Self::import_image`]). Журнал undo не переносится: это история
    /// правок этого проекта. Нет образа — [`Error::MissingPath`].
    pub fn export_image(&self, image_id: u64) -> Result<ImageBundle, Error> {
        let record = self
            .image(image_id)?
            .ok_or_else(|| Error::MissingPath(format!("image id {image_id}")))?;
        let index = {
            let txn = self.read()?;
            match txn.open_table(FUNCTION_INDEX) {
                Ok(t) => t.get(image_id).map_err(Error::from_redb)?.map(|v| v.value().to_owned()),
                Err(TableError::TableDoesNotExist(_)) => None,
                Err(e) => return Err(Error::from_redb(e)),
            }
        };
        Ok(ImageBundle {
            path: path_utf8(&record.path)?.to_owned(),
            kind: record.kind,
            pdb: record.pdb.as_deref().map(path_utf8).transpose()?.map(str::to_owned),
            sha256: record.sha256,
            names: self.names_of_image(image_id)?,
            comments: self.comments_of_image(image_id)?,
            seeds: self.user_functions_of_image(image_id)?,
            index,
        })
    }

    /// Новый образ с аннотациями `bundle` — одна транзакция: либо всё, либо
    /// ничего. Id — новый (из счётчика этого проекта). Файл образа не
    /// читается: запись (путь, вид, PDB, sha256) — как в исходном проекте.
    pub fn import_image(&self, bundle: &ImageBundle) -> Result<u64, Error> {
        let txn = self.write()?;
        let id =
            insert_image(&txn, &bundle.path, bundle.kind, bundle.pdb.as_deref(), &bundle.sha256)?;
        {
            let mut overlay = txn.open_table(OVERLAY).map_err(Error::from_redb)?;
            for (rva, name) in &bundle.names {
                overlay.insert((id, *rva), name.as_str()).map_err(Error::from_redb)?;
            }
            let mut comments = txn.open_table(COMMENTS).map_err(Error::from_redb)?;
            for (rva, text) in &bundle.comments {
                comments.insert((id, *rva), text.as_str()).map_err(Error::from_redb)?;
            }
            let mut seeds = txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
            for rva in &bundle.seeds {
                seeds.insert((id, *rva), 1u8).map_err(Error::from_redb)?;
            }
            // Штамп индекса — sha256 записи, размер/mtime файла и seed'ы: всё
            // это переехало как есть, штамп остаётся верным.
            if let Some(index) = &bundle.index {
                let mut table = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
                table.insert(id, index.as_str()).map_err(Error::from_redb)?;
            }
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(id)
    }

    /// Удалить образ и **всё** его: overlay имён, комментарии, seed'ы,
    /// кэш функций и записи журнала (откатывать их некуда). Одна транзакция.
    /// Id не переиспользуется (`meta.next_image_id`).
    ///
    /// Missing `image_id` → [`Error::MissingPath`].
    pub fn remove_image(&self, image_id: u64) -> Result<(), Error> {
        let txn = self.write()?;
        {
            let mut table = match txn.open_table(IMAGES) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => {
                    return Err(Error::MissingPath(format!("image id {image_id}")));
                }
                Err(e) => return Err(Error::from_redb(e)),
            };
            if table.remove(image_id).map_err(Error::from_redb)?.is_none() {
                return Err(Error::MissingPath(format!("image id {image_id}")));
            }
        }
        cascade_delete(&txn, image_id)?;
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Список образов, как лежит в redb. Потерянный файл на диске не стирает запись.
    pub fn images(&self) -> Result<Vec<ImageRecord>, Error> {
        let txn = self.read()?;
        let table = match txn.open_table(IMAGES) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut out = Vec::new();
        for entry in table.iter().map_err(Error::from_redb)? {
            let (k, v) = entry.map_err(Error::from_redb)?;
            let id = k.value();
            let (stored_path, kind, pdb, sha) = v.value();
            let sha256: [u8; 32] = sha
                .try_into()
                .map_err(|_| Error::NotAVectre(format!("image {id}: sha256 is not 32 bytes")))?;
            out.push(ImageRecord {
                id,
                path: self.resolve(stored_path),
                kind: ImageKind::parse(kind)?,
                pdb: pdb.map(|p| self.resolve(p)),
                sha256,
            });
        }
        Ok(out)
    }

    /// Одна запись `images`; нет такого id — `Ok(None)`.
    pub fn image(&self, image_id: u64) -> Result<Option<ImageRecord>, Error> {
        let txn = self.read()?;
        let table = match txn.open_table(IMAGES) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let Some(guard) = table.get(image_id).map_err(Error::from_redb)? else {
            return Ok(None);
        };
        let (stored_path, kind, pdb, sha) = guard.value();
        let sha256: [u8; 32] = sha
            .try_into()
            .map_err(|_| Error::NotAVectre(format!("image {image_id}: sha256 is not 32 bytes")))?;
        Ok(Some(ImageRecord {
            id: image_id,
            path: self.resolve(stored_path),
            kind: ImageKind::parse(kind)?,
            pdb: pdb.map(|p| self.resolve(p)),
            sha256,
        }))
    }

    /// Сохранить индекс функций образа (после discovery / автоанализа).
    ///
    /// Штамп — из `source`, снятого **при анализе** ([`IndexSource::capture`]
    /// до чтения образа), и sha256 записи образа. [`Self::function_index`]
    /// отдаёт индекс только при совпадении. Файл образа здесь не читается.
    /// Нет такого образа — ошибка.
    pub fn set_function_index(
        &self,
        image_id: u64,
        index: &FunctionIndex,
        source: &IndexSource,
    ) -> Result<(), Error> {
        let rec = self
            .image(image_id)?
            .ok_or_else(|| Error::MissingPath(format!("image id {image_id}")))?;
        let stamp = IndexStamp {
            v: STAMP_VERSION,
            sha256: hex(&rec.sha256),
            file_len: source.file.len,
            file_mtime_ns: source.file.mtime_ns,
            seeds: source.seeds.clone(),
            content_verified: source.content == Some(rec.sha256),
        };
        let json = serde_json::to_string(&StampedIndex { stamp, index: index.clone() })
            .map_err(|e| Error::NotAVectre(format!("function_index encode: {e}")))?;
        let txn = self.write()?;
        {
            let mut table = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
            table.insert(image_id, json.as_str()).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Прочитать индекс функций; `Ok(None)`, если его не сохраняли или он
    /// устарел: образ удалён, sha256 образа другой, файл на диске изменился
    /// (размер/mtime другие и хеш не сошёлся), seed'ы пользователя другие,
    /// запись старого формата без штампа.
    ///
    /// Сочетание [`Self::function_index_candidate`] →
    /// [`IndexCandidate::check_file`] → [`Self::confirm_function_index`] под
    /// одним открытием: хеш файла (если размер/mtime сдвинулись) — под
    /// замком. Делящие файл с другими зовут эти три шага сами.
    pub fn function_index(&self, image_id: u64) -> Result<Option<FunctionIndex>, Error> {
        let Some(candidate) = self.function_index_candidate(image_id)? else {
            return Ok(None);
        };
        match candidate.check_file() {
            Some(checked) => self.confirm_function_index(checked),
            None => Ok(None),
        }
    }

    /// Шаг 1 (под замком, дёшево): сохранённый индекс, чей штамп сходится
    /// с записью образа и текущими seed'ами. Файл образа не читается.
    pub fn function_index_candidate(&self, image_id: u64) -> Result<Option<IndexCandidate>, Error> {
        let Some(raw) = self.function_index_raw(image_id)? else {
            return Ok(None);
        };
        // Запись без штампа (schema 3) или со штампом прежней версии — не
        // наша, не ошибка.
        let Ok(stamped) = serde_json::from_str::<StampedIndex>(&raw) else {
            return Ok(None);
        };
        if stamped.stamp.v != STAMP_VERSION {
            return Ok(None);
        }
        let Some(rec) = self.image(image_id)? else {
            return Ok(None);
        };
        if stamped.stamp.sha256 != hex(&rec.sha256)
            || stamped.stamp.seeds != seeds_hash(&self.user_functions_of_image(image_id)?)
        {
            return Ok(None);
        }
        Ok(Some(IndexCandidate {
            image_id,
            path: rec.path,
            raw,
            stamp: stamped.stamp,
            index: stamped.index,
        }))
    }

    /// Шаг 3 (под замком, дёшево): запись индекса и seed'ы не сменились с
    /// шага 1 — индекс годен.
    pub fn confirm_function_index(
        &self,
        checked: CheckedIndex,
    ) -> Result<Option<FunctionIndex>, Error> {
        let CheckedIndex(candidate) = checked;
        let still = self.function_index_raw(candidate.image_id)?.as_deref()
            == Some(candidate.raw.as_str())
            && self.image(candidate.image_id)?.is_some()
            && candidate.stamp.seeds
                == seeds_hash(&self.user_functions_of_image(candidate.image_id)?);
        Ok(still.then_some(candidate.index))
    }

    fn function_index_raw(&self, image_id: u64) -> Result<Option<String>, Error> {
        let txn = self.read()?;
        if !Self::live_ids(&txn)?.contains(&image_id) {
            return Ok(None);
        }
        let table = match txn.open_table(FUNCTION_INDEX) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(Error::from_redb(e)),
        };
        Ok(table.get(image_id).map_err(Error::from_redb)?.map(|v| v.value().to_owned()))
    }

    /// Пользовательский комментарий строки листинга (B9a). `text.trim()`
    /// пустой — снять комментарий (запись из таблицы удаляется). Одна
    /// write-транзакция: append op + upsert/remove comments.
    ///
    /// Undo восстанавливает предыдущее значение (Some — вернуть текст,
    /// None — снова снять). Формат OPS: `new = ""` — маркер удаления.
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`].
    pub fn set_comment(&self, image_id: u64, rva: u64, text: &str) -> Result<(), Error> {
        let text = text.trim();
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        {
            let mut comments = txn.open_table(COMMENTS).map_err(Error::from_redb)?;
            let key = (image_id, rva);
            let old = comments.get(key).map_err(Error::from_redb)?.map(|v| v.value().to_owned());
            let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
            let seq = next_seq(&ops)?;
            ops.insert(seq, (KIND_COMMENT, image_id, rva, old.as_deref(), text))
                .map_err(Error::from_redb)?;
            if text.is_empty() {
                comments.remove(key).map_err(Error::from_redb)?;
            } else {
                comments.insert(key, text).map_err(Error::from_redb)?;
            }
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Все комментарии проекта: `(image_id, rva) → text`. Нет таблицы —
    /// пустая карта (совместимо с проектами до B9a).
    pub fn comments(&self) -> Result<BTreeMap<(u64, u64), String>, Error> {
        self.text_rows(COMMENTS, None)
    }

    /// Комментарии одного образа: `rva → text`. Нет записей / нет таблицы —
    /// пустая карта. Читает только диапазон образа.
    pub fn comments_of_image(&self, image_id: u64) -> Result<BTreeMap<u64, String>, Error> {
        Ok(self
            .text_rows(COMMENTS, Some(image_id))?
            .into_iter()
            .map(|((_, rva), t)| (rva, t))
            .collect())
    }

    /// B9b «Make function here» (P в IDA): пометить `rva` образа началом
    /// функции. Одна write-транзакция: append op + upsert в
    /// `user_functions`. Повторный вызов на том же ключе — no-op с точки
    /// зрения состояния таблицы, но op всё равно записан (undo вернёт
    /// прошлое присутствие; для UI это позволяет toggle-семантику).
    ///
    /// Возвращает `Ok(true)`, если seed действительно был добавлен
    /// (раньше отсутствовал), `Ok(false)`, если уже был. UI использует
    /// это чтобы не двоить строку в таблице Функций.
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`].
    pub fn add_user_function(&self, image_id: u64, rva: u64) -> Result<bool, Error> {
        self.set_user_function(image_id, rva, true)
    }

    /// Обратная операция: снять пользовательский seed. `Ok(true)`, если
    /// присутствовал и удалён; `Ok(false)`, если и так не было.
    pub fn remove_user_function(&self, image_id: u64, rva: u64) -> Result<bool, Error> {
        self.set_user_function(image_id, rva, false)
    }

    fn set_user_function(&self, image_id: u64, rva: u64, present: bool) -> Result<bool, Error> {
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        let changed;
        {
            let mut table = txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
            let key = (image_id, rva);
            let was_present = table.get(key).map_err(Error::from_redb)?.is_some();
            changed = was_present != present;
            let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
            let seq = next_seq(&ops)?;
            // `old` = предыдущее присутствие («1» / «0»); удобно в
            // одной ячейке `&str`, что и остальные ops. `None` — если
            // ключа в таблице никогда не касались (первый add).
            let old_flag = was_present.then_some("1");
            let new_flag = if present { "1" } else { "0" };
            ops.insert(seq, (KIND_USER_FUNC, image_id, rva, old_flag, new_flag))
                .map_err(Error::from_redb)?;
            if present {
                table.insert(key, 1u8).map_err(Error::from_redb)?;
            } else {
                table.remove(key).map_err(Error::from_redb)?;
            }
            if changed {
                // Seed'ы — вход discovery: сохранённый список функций устарел.
                let mut index = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
                index.remove(image_id).map_err(Error::from_redb)?;
            }
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(changed)
    }

    /// Все пользовательские seed-адреса проекта: `image_id → Vec<rva>` по
    /// возрастанию `rva`. Нет таблицы — пустая карта (совместимо с
    /// проектами до B9b).
    pub fn user_functions(&self) -> Result<BTreeMap<u64, Vec<u64>>, Error> {
        let mut out: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        // Ключ кортежный, итерация по возрастанию (image_id, rva): `Vec<rva>`
        // каждого образа уже отсортирован.
        for (image_id, rva) in self.seed_rows(None)? {
            out.entry(image_id).or_default().push(rva);
        }
        Ok(out)
    }

    /// Пользовательские seed-адреса одного образа по возрастанию. Нет
    /// записей — пустой Vec. Читает только диапазон образа.
    pub fn user_functions_of_image(&self, image_id: u64) -> Result<Vec<u64>, Error> {
        Ok(self.seed_rows(Some(image_id))?.into_iter().map(|(_, rva)| rva).collect())
    }

    fn seed_rows(&self, image: Option<u64>) -> Result<Vec<(u64, u64)>, Error> {
        let txn = self.read()?;
        let live = Self::live_ids(&txn)?;
        if let Some(id) = image
            && !live.contains(&id)
        {
            return Ok(Vec::new());
        }
        let table = match txn.open_table(USER_FUNCTIONS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let range = match image {
            Some(id) => table.range(image_range(id)),
            None => table.iter(),
        }
        .map_err(Error::from_redb)?;
        let mut out = Vec::new();
        for entry in range {
            let key = entry.map_err(Error::from_redb)?.0.value();
            if live.contains(&key.0) {
                out.push(key);
            }
        }
        Ok(out)
    }

    /// Строки `(image_id, rva) → text` таблицы: все или диапазон образа.
    /// Старая схема (открыта на чтение): без сирот; schema 1 — overlay
    /// `addr → name` единственного образа.
    fn text_rows(
        &self,
        def: TableDefinition<(u64, u64), &str>,
        image: Option<u64>,
    ) -> Result<BTreeMap<(u64, u64), String>, Error> {
        let txn = self.read()?;
        if self.schema == SCHEMA_V1 && def.name() == OVERLAY.name() {
            return v1_names(&txn, image);
        }
        let live = Self::live_ids(&txn)?;
        if let Some(id) = image
            && !live.contains(&id)
        {
            return Ok(BTreeMap::new());
        }
        let table = match txn.open_table(def) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let range = match image {
            Some(id) => table.range(image_range(id)),
            None => table.iter(),
        }
        .map_err(Error::from_redb)?;
        let mut out = BTreeMap::new();
        for entry in range {
            let (k, v) = entry.map_err(Error::from_redb)?;
            let key = k.value();
            if live.contains(&key.0) {
                out.insert(key, v.value().to_owned());
            }
        }
        Ok(out)
    }

    /// Overlay имя функции. Одна write-транзакция: append op + overlay.
    /// Пустое (после `trim`) имя — снять overlay (в журнале `new = ""`,
    /// undo вернёт прежнее имя).
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`], ничего не
    /// записано (RV-H H3).
    pub fn rename_function(&self, image_id: u64, rva: u64, name: &str) -> Result<(), Error> {
        let name = name.trim();
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        {
            let mut overlay = txn.open_table(OVERLAY).map_err(Error::from_redb)?;
            let key = (image_id, rva);
            let old = overlay.get(key).map_err(Error::from_redb)?.map(|v| v.value().to_owned());
            let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
            let seq = next_seq(&ops)?;
            ops.insert(seq, (KIND_RENAME, image_id, rva, old.as_deref(), name))
                .map_err(Error::from_redb)?;
            if name.is_empty() {
                overlay.remove(key).map_err(Error::from_redb)?;
            } else {
                overlay.insert(key, name).map_err(Error::from_redb)?;
            }
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Вся overlay-таблица: `(image_id, rva) → name`. Нет таблицы — пустая карта.
    pub fn names(&self) -> Result<BTreeMap<(u64, u64), String>, Error> {
        self.text_rows(OVERLAY, None)
    }

    /// Overlay одного образа: rva → name. Нет записей / нет таблицы — пустая
    /// карта. Читает только диапазон образа.
    pub fn names_of_image(&self, image_id: u64) -> Result<BTreeMap<u64, String>, Error> {
        Ok(self
            .text_rows(OVERLAY, Some(image_id))?
            .into_iter()
            .map(|((_, rva), n)| (rva, n))
            .collect())
    }

    /// Имя из overlay, если задано. Нет записи / нет таблицы — None, не `sub_*`.
    pub fn name_of(&self, image_id: u64, rva: u64) -> Result<Option<String>, Error> {
        if self.schema < SCHEMA_VERSION {
            return Ok(self.names_of_image(image_id)?.remove(&rva));
        }
        let txn = self.read()?;
        if !Self::live_ids(&txn)?.contains(&image_id) {
            return Ok(None);
        }
        let table = match txn.open_table(OVERLAY) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(Error::from_redb(e)),
        };
        Ok(table.get((image_id, rva)).map_err(Error::from_redb)?.map(|v| v.value().to_owned()))
    }

    /// Inverse последней op. Пустой журнал — ошибка, не паника.
    ///
    /// Неизвестный вид записи (битый файл) — запись снимается, возвращается
    /// [`Error::UnknownOp`]: журнал не застревает на ней навсегда.
    pub fn undo(&self) -> Result<(), Error> {
        let txn = self.write()?;
        let unknown;
        {
            let mut ops = match txn.open_table(OPS) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Err(Error::NothingToUndo),
                Err(e) => return Err(Error::from_redb(e)),
            };
            let live: BTreeSet<u64> = {
                let images = txn.open_table(IMAGES).map_err(Error::from_redb)?;
                let mut ids = BTreeSet::new();
                for entry in images.iter().map_err(Error::from_redb)? {
                    ids.insert(entry.map_err(Error::from_redb)?.0.value());
                }
                ids
            };
            // Запись журнала для образа, которого нет (сирота прежних сборок,
            // см. [`Self::live_ids`]), снимается без отката: её строки никому
            // не видны, и undo не должен тратиться на них.
            let (seq, kind, image_id, rva, old) = loop {
                let op = match ops.last().map_err(Error::from_redb)? {
                    Some((k, v)) => {
                        let (kind, image_id, rva, old, _new) = v.value();
                        (k.value(), kind.to_owned(), image_id, rva, old.map(str::to_owned))
                    }
                    None => return Err(Error::NothingToUndo),
                };
                ops.remove(op.0).map_err(Error::from_redb)?;
                if live.contains(&op.2) {
                    break op;
                }
            };
            let key = (image_id, rva);
            unknown = match kind.as_str() {
                KIND_RENAME => {
                    let mut overlay = txn.open_table(OVERLAY).map_err(Error::from_redb)?;
                    match old.as_deref() {
                        Some(name) if !name.is_empty() => {
                            overlay.insert(key, name).map_err(Error::from_redb)?;
                        }
                        _ => {
                            overlay.remove(key).map_err(Error::from_redb)?;
                        }
                    }
                    None
                }
                KIND_COMMENT => {
                    let mut comments = txn.open_table(COMMENTS).map_err(Error::from_redb)?;
                    match old.as_deref() {
                        Some(text) if !text.is_empty() => {
                            comments.insert(key, text).map_err(Error::from_redb)?;
                        }
                        _ => {
                            comments.remove(key).map_err(Error::from_redb)?;
                        }
                    }
                    None
                }
                KIND_USER_FUNC => {
                    let mut table = txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
                    let was = table.get(key).map_err(Error::from_redb)?.is_some();
                    let restore = old.as_deref() == Some("1");
                    // Раньше seed был помечен — вернуть его; иначе снять
                    // (`None` = вообще никогда не касались, `Some("0")` =
                    // только что убрали через remove_user_function).
                    if restore {
                        table.insert(key, 1u8).map_err(Error::from_redb)?;
                    } else {
                        table.remove(key).map_err(Error::from_redb)?;
                    }
                    if was != restore {
                        let mut index = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
                        index.remove(image_id).map_err(Error::from_redb)?;
                    }
                    None
                }
                _ => Some(Error::UnknownOp { seq, kind }),
            };
        }
        txn.commit().map_err(Error::from_redb)?;
        match unknown {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// Сколько заявка ожидания ([`WaitNotice`]) считается живой без
/// обновления: ждущий обновляет её на каждом повторе (каждые
/// [`WAIT_POLL`]), упавший ждущий перестаёт мешать через это время.
pub const WAIT_FRESH: Duration = Duration::from_millis(1500);
/// Сколько короткоживущий участник (MCP, CLI) ждёт занятый `.vectre`:
/// писатель UI уступает файл по заявке в пределах одного задания, так
/// что это запас на медленный диск, не на чужие пачки.
pub const PEER_WAIT: Duration = Duration::from_secs(3);
/// Пауза между попытками открыть занятый файл в [`open_patiently`].
pub const WAIT_POLL: Duration = Duration::from_millis(10);

/// Файл заявки «жду `.vectre`» рядом с проектом: `<файл>.wait`.
#[must_use]
pub fn wait_marker_path(project: &Path) -> PathBuf {
    let mut name = project.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(".wait");
    project.with_file_name(name)
}

/// Кросс-процессная заявка (4): «я жду этот `.vectre`». Долгоживущий
/// писатель (UI) видит её ([`someone_waits`]) и уступает файл — не
/// забирает его снова сразу после своей пачки, пока заявка свежа. Без
/// неё короткие окна между пачками писателя почти никогда не совпадали с
/// паузами повторов ждущего (MCP получал `Locked` под автоанализом).
///
/// Снимается при drop (если файл заявки всё ещё наш).
#[derive(Debug)]
pub struct WaitNotice {
    path: PathBuf,
    token: String,
}

impl WaitNotice {
    /// Подать (или перехватить) заявку на `project`.
    #[must_use]
    pub fn announce(project: &Path) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let notice = Self {
            path: wait_marker_path(project),
            token: format!("{}:{nanos}", std::process::id()),
        };
        notice.refresh();
        notice
    }

    /// Освежить заявку (mtime файла) — ждущий всё ещё здесь.
    pub fn refresh(&self) {
        // Не записалась (каталог только на чтение) — просто нет честности,
        // не ошибка ожидания.
        let _ = std::fs::write(&self.path, &self.token);
    }
}

impl Drop for WaitNotice {
    fn drop(&mut self) {
        if std::fs::read_to_string(&self.path).is_ok_and(|t| t == self.token) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Кто-то ждёт `project` (свежая заявка [`WaitNotice`]). Один `stat`.
#[must_use]
pub fn someone_waits(project: &Path) -> bool {
    std::fs::metadata(wait_marker_path(project))
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().map_or(true, |age| age < WAIT_FRESH))
}

/// Проект, открытый [`open_patiently`], и заявка ожидания, если она
/// понадобилась: заявка живёт, пока открыт проект, — писатель, уступивший
/// файл, не хватает его снова, пока мы не закончили.
pub struct Held {
    // Порядок полей = порядок drop: сначала файл, потом заявка.
    project: Project,
    _notice: Option<WaitNotice>,
}

impl std::ops::Deref for Held {
    type Target = Project;

    fn deref(&self) -> &Project {
        &self.project
    }
}

/// Открыть `.vectre` (на запись или `read_only`), пока его держит другой
/// владелец: частые попытки ([`WAIT_POLL`]) и заявка [`WaitNotice`] с
/// первого `Locked` — не дольше `budget`. Блокирующий.
///
/// # Errors
/// Любая ошибка открытия, кроме `Locked`; `Locked` — если бюджет вышел.
pub fn open_patiently(path: &Path, read_only: bool, budget: Duration) -> Result<Held, Error> {
    let open = || if read_only { Project::open_read(path) } else { Project::open(path) };
    let deadline = std::time::Instant::now() + budget;
    let mut notice: Option<WaitNotice> = None;
    loop {
        match open() {
            Ok(project) => return Ok(Held { project, _notice: notice }),
            Err(e) if e.is_locked() && std::time::Instant::now() < deadline => {
                match &notice {
                    Some(n) => n.refresh(),
                    None => notice = Some(WaitNotice::announce(path)),
                }
                std::thread::sleep(WAIT_POLL);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Образ, подготовленный к записи в проект: канонический путь, вид, PDB,
/// sha256 байтов. Готовится **без** открытого проекта ([`prepare_image`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedImage {
    path: String,
    kind: ImageKind,
    pdb: Option<String>,
    sha256: [u8; 32],
}

impl PreparedImage {
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    #[must_use]
    pub fn kind(&self) -> ImageKind {
        self.kind
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        Path::new(&self.path)
    }
}

/// Проверить и захешировать образ для [`Project::add_prepared`]: sha256 —
/// потоково (файл целиком в память не читается); путь — канонический
/// (см. [`canonical_path`]). Проект не нужен — звать до его открытия.
///
/// Сетевой путь или устройство здесь не отвергается — это политика
/// вызывающего ([`is_share_or_device`]); UI может добавлять образы с
/// сетевого диска осознанно.
///
/// # Errors
/// Нет файла, не PE / minidump, путь не UTF-8, нет PDB.
pub fn prepare_image(path: &Path, pdb: Option<&Path>) -> Result<PreparedImage, Error> {
    let shown = path.display().to_string();
    let canon = canonical_path(path).map_err(|e| Error::MissingPath(format!("{shown}: {e}")))?;
    let path_s = path_utf8(&canon)?.to_owned();
    let (sha256, kind) =
        hash_and_sniff(&canon).map_err(|e| Error::MissingPath(format!("{shown}: {e}")))?;
    let kind = kind.ok_or_else(|| Error::NotAnImage(shown.clone()))?;
    let pdb = match pdb {
        Some(p) => {
            if !p.is_file() {
                return Err(Error::MissingPath(p.display().to_string()));
            }
            let canon = canonical_path(p)
                .map_err(|e| Error::MissingPath(format!("{}: {e}", p.display())))?;
            Some(path_utf8(&canon)?.to_owned())
        }
        None => None,
    };
    Ok(PreparedImage { path: path_s, kind, pdb, sha256 })
}

/// sha256 файла потоком (буфер 1 МиБ) — без чтения файла в память целиком.
///
/// # Errors
/// Ошибка чтения файла.
pub fn hash_file(path: &Path) -> std::io::Result<[u8; 32]> {
    hash_and_sniff(path).map(|(sha, _)| sha)
}

/// Образ со всеми аннотациями проекта ([`Project::export_image`]) — для
/// переноса в другой проект одной транзакцией ([`Project::import_image`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageBundle {
    path: String,
    kind: ImageKind,
    pdb: Option<String>,
    sha256: [u8; 32],
    pub names: BTreeMap<u64, String>,
    pub comments: BTreeMap<u64, String>,
    pub seeds: Vec<u64>,
    /// Сохранённый индекс функций со штампом, как лежит.
    index: Option<String>,
}

impl ImageBundle {
    #[must_use]
    pub fn path(&self) -> &Path {
        Path::new(&self.path)
    }

    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    #[must_use]
    pub fn kind(&self) -> ImageKind {
        self.kind
    }
}

/// Кандидат индекса функций (шаг 1 [`Project::function_index`]): штамп
/// сошёлся с записью образа и seed'ами; осталось сверить файл на диске.
#[derive(Debug, Clone)]
pub struct IndexCandidate {
    image_id: u64,
    path: PathBuf,
    raw: String,
    stamp: IndexStamp,
    index: FunctionIndex,
}

/// Кандидат, чей файл на диске совпал со штампом (шаг 2).
#[derive(Debug, Clone)]
pub struct CheckedIndex(IndexCandidate);

impl IndexCandidate {
    /// Шаг 2 — **без** открытого проекта: размер/mtime файла совпали со
    /// штампом — годен; сдвинулись (копия, touch) — решает хеш содержимого,
    /// если байты анализа известны ([`IndexSource::with_content`]); иначе
    /// устарел. `None` — устарел.
    #[must_use]
    pub fn check_file(self) -> Option<CheckedIndex> {
        let meta = FileMeta::of(&self.path).ok()?;
        let same_file =
            meta.len == self.stamp.file_len && meta.mtime_ns == self.stamp.file_mtime_ns;
        if !same_file {
            if !self.stamp.content_verified {
                return None;
            }
            let sha = hash_file(&self.path).ok()?;
            if hex(&sha) != self.stamp.sha256 {
                return None;
            }
        }
        Some(CheckedIndex(self))
    }
}

/// Строка `images` + продвинутый `meta.next_image_id` в транзакции `txn`.
fn insert_image(
    txn: &WriteTransaction,
    path: &str,
    kind: ImageKind,
    pdb: Option<&str>,
    sha256: &[u8; 32],
) -> Result<u64, Error> {
    let mut table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
    let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
    let stored_next = meta.get(KEY_NEXT_IMAGE_ID).map_err(Error::from_redb)?.map(|v| v.value());
    // Защита от рассинхрона (ручная правка): не ниже `last + 1`.
    let after_last = match table.last().map_err(Error::from_redb)? {
        Some((k, _)) => {
            k.value().checked_add(1).ok_or_else(|| Error::NotAVectre("image id overflow".into()))?
        }
        None => 1,
    };
    let id = stored_next.unwrap_or(1).max(after_last);
    let next = id.checked_add(1).ok_or_else(|| Error::NotAVectre("image id overflow".into()))?;
    meta.insert(KEY_NEXT_IMAGE_ID, next).map_err(Error::from_redb)?;
    table.insert(id, (path, kind.as_str(), pdb, sha256.as_slice())).map_err(Error::from_redb)?;
    Ok(id)
}

/// Все per-image таблицы: строки `image_id` прочь (в той же транзакции).
fn cascade_delete(txn: &WriteTransaction, image_id: u64) -> Result<(), Error> {
    let mut overlay = txn.open_table(OVERLAY).map_err(Error::from_redb)?;
    overlay.retain_in(image_range(image_id), |_, _| false).map_err(Error::from_redb)?;
    let mut comments = txn.open_table(COMMENTS).map_err(Error::from_redb)?;
    comments.retain_in(image_range(image_id), |_, _| false).map_err(Error::from_redb)?;
    let mut seeds = txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
    seeds.retain_in(image_range(image_id), |_, _| false).map_err(Error::from_redb)?;
    let mut index = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
    index.remove(image_id).map_err(Error::from_redb)?;
    // Журнал ключуется seq: undo по удалённому образу воскресил бы его
    // строки под мёртвым id — такие записи уходят вместе с образом.
    let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
    ops.retain(|_, (_, id, _, _, _)| id != image_id).map_err(Error::from_redb)?;
    Ok(())
}

/// Overlay schema 1 (`addr → name`, один образ) в ключах `(id, addr)` —
/// тем же правилом, что и миграция: образов не один — не гадать.
fn v1_names(
    txn: &ReadTransaction,
    image: Option<u64>,
) -> Result<BTreeMap<(u64, u64), String>, Error> {
    let rows: Vec<(u64, String)> = match txn.open_table(OVERLAY_V1) {
        Ok(table) => {
            let mut rows = Vec::new();
            for entry in table.iter().map_err(Error::from_redb)? {
                let (k, v) = entry.map_err(Error::from_redb)?;
                rows.push((k.value(), v.value().to_owned()));
            }
            rows
        }
        Err(TableError::TableDoesNotExist(_)) => Vec::new(),
        Err(e) => return Err(Error::from_redb(e)),
    };
    if rows.is_empty() {
        return Ok(BTreeMap::new());
    }
    let ids: Vec<u64> = match txn.open_table(IMAGES) {
        Ok(table) => {
            let mut ids = Vec::new();
            for entry in table.iter().map_err(Error::from_redb)? {
                ids.push(entry.map_err(Error::from_redb)?.0.value());
            }
            ids
        }
        Err(TableError::TableDoesNotExist(_)) => Vec::new(),
        Err(e) => return Err(Error::from_redb(e)),
    };
    let [id] = ids.as_slice() else {
        return Err(Error::NotAVectre(format!(
            "schema 1 overlay cannot be read: {} images, need exactly one",
            ids.len()
        )));
    };
    if image.is_some_and(|want| want != *id) {
        return Ok(BTreeMap::new());
    }
    Ok(rows.into_iter().map(|(addr, name)| ((*id, addr), name)).collect())
}

/// `meta.schema_version` открытой базы (любого вида).
fn schema_of(db: &impl ReadableDatabase) -> Result<u64, Error> {
    let txn = db.begin_read().map_err(Error::from_redb)?;
    let meta = match txn.open_table(META) {
        Ok(t) => t,
        Err(TableError::TableDoesNotExist(_)) => {
            return Err(Error::NotAVectre("missing meta table".into()));
        }
        Err(e) => return Err(Error::from_redb(e)),
    };
    Ok(meta
        .get(KEY_SCHEMA)
        .map_err(Error::from_redb)?
        .ok_or_else(|| Error::NotAVectre("missing schema_version".into()))?
        .value())
}

/// Схема, которую эта сборка умеет читать (1…текущая).
fn check_schema(version: u64) -> Result<(), Error> {
    match version {
        SCHEMA_V1..=SCHEMA_VERSION => Ok(()),
        other if other > SCHEMA_VERSION => Err(Error::NotAVectre(format!(
            "schema_version {other} is newer than this VectRE understands \
             ({SCHEMA_VERSION}); open it with a newer build"
        ))),
        other => {
            Err(Error::NotAVectre(format!("schema_version {other}, expected {SCHEMA_VERSION}")))
        }
    }
}

/// Миграция `version` → текущая схема (каждый шаг — своя транзакция).
fn migrate(db: &Database, version: u64) -> Result<(), Error> {
    if version == SCHEMA_V1 {
        Project::migrate_v1(db)?;
    }
    if version <= SCHEMA_V2 {
        Project::migrate_v2_to_v3(db)?;
    }
    if version <= SCHEMA_V3 {
        Project::migrate_v3_to_v4(db)?;
    }
    Ok(())
}

/// +1 к ревизии содержимого в транзакции записи.
fn bump_revision(txn: &WriteTransaction) -> Result<(), Error> {
    let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
    let now = meta.get(KEY_REVISION).map_err(Error::from_redb)?.map_or(0, |v| v.value());
    meta.insert(KEY_REVISION, now.wrapping_add(1)).map_err(Error::from_redb)?;
    Ok(())
}

/// Копия `.vectre` схемы `version` перед миграцией: `<файл>.v<N>.bak`
/// (через временный файл — прежняя копия заменяется целиком или никак).
/// Звать под общим замком ([`ReadOnlyDatabase`]): писатель ждёт, пока
/// идёт копия. Прежняя копия той же схемы заменяется: файл снова в старой
/// схеме — значит, его вернули из копии, и откат — это он.
fn backup_file(path: &Path, version: u64) -> Result<PathBuf, Error> {
    let bak = backup_path(path, version);
    let tmp = PathBuf::from(format!("{}.tmp", bak.display()));
    std::fs::copy(path, &tmp).map_err(Error::Io)?;
    if let Err(e) = std::fs::rename(&tmp, &bak) {
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::Io(e));
    }
    Ok(bak)
}

/// `<файл>.v<N>.bak` рядом с `.vectre`.
#[must_use]
pub fn backup_path(path: &Path, version: u64) -> PathBuf {
    let mut name = path.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(format!(".v{version}.bak"));
    path.with_file_name(name)
}

/// Каталог `.vectre` — абсолютный, если удаётся.
fn project_dir(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    abs.parent().map(Path::to_path_buf).unwrap_or_default()
}

fn path_utf8(path: &Path) -> Result<&str, Error> {
    path.to_str().ok_or_else(|| Error::NotAnImage(format!("path is not UTF-8: {}", path.display())))
}

fn sniff_kind(bytes: &[u8]) -> Option<ImageKind> {
    if bytes.starts_with(MINIDUMP_MAGIC) {
        Some(ImageKind::Minidump)
    } else if bytes.starts_with(PE_MAGIC) {
        Some(ImageKind::Pe)
    } else {
        None
    }
}

/// sha256 файла потоком (буфер 1 МиБ, не весь файл) и вид по магии.
fn hash_and_sniff(path: &Path) -> std::io::Result<([u8; 32], Option<ImageKind>)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut head: Vec<u8> = Vec::with_capacity(MINIDUMP_MAGIC.len());
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if head.len() < MINIDUMP_MAGIC.len() {
            let want = (MINIDUMP_MAGIC.len() - head.len()).min(n);
            head.extend_from_slice(&buf[..want]);
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize().into(), sniff_kind(&head)))
}

fn mtime_ns(meta: &std::fs::Metadata) -> Option<u128> {
    meta.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_nanos())
}

/// Стабильный (между сборками) хеш множества seed'ов: sha256 от `rva` LE.
fn seeds_hash(rvas: &[u64]) -> String {
    let mut h = Sha256::new();
    for rva in rvas {
        h.update(rva.to_le_bytes());
    }
    let digest: [u8; 32] = h.finalize().into();
    hex(&digest[..8])
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{is_share_or_device, strip_verbatim_disk};

    #[test]
    fn shares_and_devices_are_told_apart_from_files_by_the_path_alone() {
        for bad in [
            r"\\attacker\share\x.exe",
            r"//attacker/share/x.exe",
            r"\\?\UNC\attacker\share\x.exe",
            r"\\.\pipe\x",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\x.exe",
            "CON",
            "con.txt",
            r"C:\x\NUL",
            "COM1",
            "lpt9.exe",
        ] {
            assert!(is_share_or_device(Path::new(bad)), "{bad}");
        }
        for ok in [
            r"C:\Windows\System32\notepad.exe",
            r"\\?\C:\Windows\System32\notepad.exe",
            "notepad.exe",
            "console.exe",
            "COM10",
            "COM0",
            "lpt",
        ] {
            assert!(!is_share_or_device(Path::new(ok)), "{ok}");
        }
    }

    #[test]
    fn verbatim_disk_prefix_is_stripped_but_unc_is_kept() {
        assert_eq!(strip_verbatim_disk(PathBuf::from(r"\\?\C:\x\y.exe")), Path::new(r"C:\x\y.exe"));
        let unc = PathBuf::from(r"\\?\UNC\host\share\x");
        assert_eq!(strip_verbatim_disk(unc.clone()), unc);
    }
}
