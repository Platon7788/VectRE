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

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{
    Database, ReadableDatabase, ReadableTable, TableDefinition, TableError, WriteTransaction,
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

/// Из чего посчитан сохранённый [`FunctionIndex`]: sha256 образа (из
/// `images`), размер и mtime файла на момент записи, хеш пользовательских
/// seed'ов. Любое расхождение при чтении — индекс устарел, `Ok(None)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IndexStamp {
    sha256: String,
    file_len: u64,
    file_mtime_ns: Option<u128>,
    seeds: String,
}

#[derive(Serialize, Deserialize)]
struct StampedIndex {
    stamp: IndexStamp,
    index: FunctionIndex,
}

/// Открытый проект: exclusive lock на файл, пока значение живо.
pub struct Project {
    db: Database,
    /// Каталог `.vectre` — база для относительных путей образов.
    dir: PathBuf,
}

/// Overlay-ключ: VA минус база, если `addr >= image_base`, иначе адрес уже RVA.
pub fn overlay_rva(addr: u64, image_base: u64) -> u64 {
    if addr >= image_base { addr - image_base } else { addr }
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

    /// Открыть существующий `.vectre`. Усечённый или чужой файл — ошибка;
    /// файл держит другой владелец — [`Error::Locked`].
    pub fn open(path: &Path) -> Result<Self, Error> {
        let db = Database::open(path).map_err(|e| match Error::from_redb(e) {
            Error::Locked(_) => Error::Locked(path.display().to_string()),
            other => other,
        })?;
        Self::require_schema(db, project_dir(path))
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
        Ok(Self { db, dir })
    }

    fn require_schema(db: Database, dir: PathBuf) -> Result<Self, Error> {
        let version = {
            let txn = db.begin_read().map_err(Error::from_redb)?;
            let meta = match txn.open_table(META) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => {
                    return Err(Error::NotAVectre("missing meta table".into()));
                }
                Err(e) => return Err(Error::from_redb(e)),
            };
            meta.get(KEY_SCHEMA)
                .map_err(Error::from_redb)?
                .ok_or_else(|| Error::NotAVectre("missing schema_version".into()))?
                .value()
        };
        match version {
            SCHEMA_VERSION => {}
            SCHEMA_V3 => Self::migrate_v3_to_v4(&db)?,
            SCHEMA_V2 => {
                Self::migrate_v2_to_v3(&db)?;
                Self::migrate_v3_to_v4(&db)?;
            }
            SCHEMA_V1 => {
                Self::migrate_v1(&db)?;
                Self::migrate_v2_to_v3(&db)?;
                Self::migrate_v3_to_v4(&db)?;
            }
            other if other > SCHEMA_VERSION => {
                return Err(Error::NotAVectre(format!(
                    "schema_version {other} is newer than this VectRE understands \
                     ({SCHEMA_VERSION}); open it with a newer build"
                )));
            }
            other => {
                return Err(Error::NotAVectre(format!(
                    "schema_version {other}, expected {SCHEMA_VERSION}"
                )));
            }
        }
        Ok(Self { db, dir })
    }

    /// Schema 1 `addr → name`: один образ — ключи `(id, addr)`; 2+ — не гадать.
    fn migrate_v1(db: &Database) -> Result<(), Error> {
        let txn = db.begin_write().map_err(Error::from_redb)?;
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

    /// Записать путь образа и optional PDB. sha256 — хеш байтов файла
    /// (потоково, файл целиком в память не читается). Путь хранится
    /// каноническим (см. [`canonical_path`]).
    ///
    /// Сетевой путь или устройство здесь не отвергается — это политика
    /// вызывающего ([`is_share_or_device`]); UI может добавлять образы с
    /// сетевого диска осознанно.
    pub fn add_image(&self, path: &Path, pdb: Option<&Path>) -> Result<u64, Error> {
        let shown = path.display().to_string();
        let canon =
            canonical_path(path).map_err(|e| Error::MissingPath(format!("{shown}: {e}")))?;
        let path_s = path_utf8(&canon)?.to_owned();
        let (sha256, kind) =
            hash_and_sniff(&canon).map_err(|e| Error::MissingPath(format!("{shown}: {e}")))?;
        let kind = kind.ok_or_else(|| Error::NotAnImage(shown.clone()))?;
        let pdb_s = match pdb {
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

        let txn = self.db.begin_write().map_err(Error::from_redb)?;
        let id = {
            let mut table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            let stored_next =
                meta.get(KEY_NEXT_IMAGE_ID).map_err(Error::from_redb)?.map(|v| v.value());
            // Защита от рассинхрона (ручная правка): не ниже `last + 1`.
            let after_last = match table.last().map_err(Error::from_redb)? {
                Some((k, _)) => k
                    .value()
                    .checked_add(1)
                    .ok_or_else(|| Error::NotAVectre("image id overflow".into()))?,
                None => 1,
            };
            let id = stored_next.unwrap_or(1).max(after_last);
            let next =
                id.checked_add(1).ok_or_else(|| Error::NotAVectre("image id overflow".into()))?;
            meta.insert(KEY_NEXT_IMAGE_ID, next).map_err(Error::from_redb)?;
            table
                .insert(id, (path_s.as_str(), kind.as_str(), pdb_s.as_deref(), sha256.as_slice()))
                .map_err(Error::from_redb)?;
            id
        };
        txn.commit().map_err(Error::from_redb)?;
        Ok(id)
    }

    /// Удалить образ и **всё** его: overlay имён, комментарии, seed'ы,
    /// кэш функций и записи журнала (откатывать их некуда). Одна транзакция.
    /// Id не переиспользуется (`meta.next_image_id`).
    ///
    /// Missing `image_id` → [`Error::MissingPath`].
    pub fn remove_image(&self, image_id: u64) -> Result<(), Error> {
        let txn = self.db.begin_write().map_err(Error::from_redb)?;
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
        let txn = self.db.begin_read().map_err(Error::from_redb)?;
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
        let txn = self.db.begin_read().map_err(Error::from_redb)?;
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
    /// Индекс штампуется тем, из чего посчитан: sha256 образа, размер и
    /// mtime файла, хеш пользовательских seed'ов. [`Self::function_index`]
    /// отдаёт его только при совпадении. Нет такого образа — ошибка.
    pub fn set_function_index(&self, image_id: u64, index: &FunctionIndex) -> Result<(), Error> {
        let rec = self
            .image(image_id)?
            .ok_or_else(|| Error::MissingPath(format!("image id {image_id}")))?;
        let meta = std::fs::metadata(&rec.path)
            .map_err(|e| Error::MissingPath(format!("{}: {e}", rec.path.display())))?;
        let seeds = self.user_functions_of_image(image_id)?;
        let stamp = IndexStamp {
            sha256: hex(&rec.sha256),
            file_len: meta.len(),
            file_mtime_ns: mtime_ns(&meta),
            seeds: seeds_hash(&seeds),
        };
        let json = serde_json::to_string(&StampedIndex { stamp, index: index.clone() })
            .map_err(|e| Error::NotAVectre(format!("function_index encode: {e}")))?;
        let txn = self.db.begin_write().map_err(Error::from_redb)?;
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
    pub fn function_index(&self, image_id: u64) -> Result<Option<FunctionIndex>, Error> {
        let raw = {
            let txn = self.db.begin_read().map_err(Error::from_redb)?;
            let table = match txn.open_table(FUNCTION_INDEX) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(e) => return Err(Error::from_redb(e)),
            };
            let Some(guard) = table.get(image_id).map_err(Error::from_redb)? else {
                return Ok(None);
            };
            guard.value().to_owned()
        };
        // Запись без штампа (schema 3) — не наша, не ошибка.
        let Ok(stamped) = serde_json::from_str::<StampedIndex>(&raw) else {
            return Ok(None);
        };
        let Some(rec) = self.image(image_id)? else {
            return Ok(None);
        };
        let stamp = &stamped.stamp;
        if stamp.sha256 != hex(&rec.sha256) {
            return Ok(None);
        }
        if stamp.seeds != seeds_hash(&self.user_functions_of_image(image_id)?) {
            return Ok(None);
        }
        let Ok(meta) = std::fs::metadata(&rec.path) else {
            return Ok(None);
        };
        let same_file = meta.len() == stamp.file_len && mtime_ns(&meta) == stamp.file_mtime_ns;
        if !same_file {
            // Метаданные сдвинулись (копия, touch) — решает содержимое.
            match hash_and_sniff(&rec.path) {
                Ok((sha, _)) if hex(&sha) == stamp.sha256 => {}
                _ => return Ok(None),
            }
        }
        Ok(Some(stamped.index))
    }

    /// Пользовательский комментарий строки листинга (B9a). `text.trim()`
    /// пустой — снять комментарий (запись из таблицы удаляется). Одна
    /// write-транзакция: append op + upsert/remove comments.
    ///
    /// Undo восстанавливает предыдущее значение (Some — вернуть текст,
    /// None — снова снять). Формат OPS: `new = ""` — маркер удаления.
    pub fn set_comment(&self, image_id: u64, rva: u64, text: &str) -> Result<(), Error> {
        let text = text.trim();
        let txn = self.db.begin_write().map_err(Error::from_redb)?;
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
        let txn = self.db.begin_read().map_err(Error::from_redb)?;
        let table = match txn.open_table(COMMENTS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut out = BTreeMap::new();
        for entry in table.iter().map_err(Error::from_redb)? {
            let (k, v) = entry.map_err(Error::from_redb)?;
            out.insert(k.value(), v.value().to_owned());
        }
        Ok(out)
    }

    /// Комментарии одного образа: `rva → text`. Нет записей / нет таблицы —
    /// пустая карта. Читает только диапазон образа.
    pub fn comments_of_image(&self, image_id: u64) -> Result<BTreeMap<u64, String>, Error> {
        let txn = self.db.begin_read().map_err(Error::from_redb)?;
        let table = match txn.open_table(COMMENTS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut out = BTreeMap::new();
        for entry in table.range(image_range(image_id)).map_err(Error::from_redb)? {
            let (k, v) = entry.map_err(Error::from_redb)?;
            out.insert(k.value().1, v.value().to_owned());
        }
        Ok(out)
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
    pub fn add_user_function(&self, image_id: u64, rva: u64) -> Result<bool, Error> {
        self.set_user_function(image_id, rva, true)
    }

    /// Обратная операция: снять пользовательский seed. `Ok(true)`, если
    /// присутствовал и удалён; `Ok(false)`, если и так не было.
    pub fn remove_user_function(&self, image_id: u64, rva: u64) -> Result<bool, Error> {
        self.set_user_function(image_id, rva, false)
    }

    fn set_user_function(&self, image_id: u64, rva: u64, present: bool) -> Result<bool, Error> {
        let txn = self.db.begin_write().map_err(Error::from_redb)?;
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
        let txn = self.db.begin_read().map_err(Error::from_redb)?;
        let table = match txn.open_table(USER_FUNCTIONS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut out: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for entry in table.iter().map_err(Error::from_redb)? {
            let (k, _) = entry.map_err(Error::from_redb)?;
            let (image_id, rva) = k.value();
            out.entry(image_id).or_default().push(rva);
        }
        // BTreeMap-итерация уже дала (image_id, rva) по возрастанию — ключ
        // кортежный, сортируется лексикографически. Значит `Vec<rva>`
        // каждого image_id тоже отсортирован. Отдельного sort не нужно.
        Ok(out)
    }

    /// Пользовательские seed-адреса одного образа по возрастанию. Нет
    /// записей — пустой Vec. Читает только диапазон образа.
    pub fn user_functions_of_image(&self, image_id: u64) -> Result<Vec<u64>, Error> {
        let txn = self.db.begin_read().map_err(Error::from_redb)?;
        let table = match txn.open_table(USER_FUNCTIONS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut out = Vec::new();
        for entry in table.range(image_range(image_id)).map_err(Error::from_redb)? {
            let (k, _) = entry.map_err(Error::from_redb)?;
            out.push(k.value().1);
        }
        Ok(out)
    }

    /// Overlay имя функции. Одна write-транзакция: append op + overlay.
    /// Пустое (после `trim`) имя — снять overlay (в журнале `new = ""`,
    /// undo вернёт прежнее имя).
    pub fn rename_function(&self, image_id: u64, rva: u64, name: &str) -> Result<(), Error> {
        let name = name.trim();
        let txn = self.db.begin_write().map_err(Error::from_redb)?;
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
        let txn = self.db.begin_read().map_err(Error::from_redb)?;
        let table = match txn.open_table(OVERLAY) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut out = BTreeMap::new();
        for entry in table.iter().map_err(Error::from_redb)? {
            let (k, v) = entry.map_err(Error::from_redb)?;
            out.insert(k.value(), v.value().to_owned());
        }
        Ok(out)
    }

    /// Overlay одного образа: rva → name. Нет записей / нет таблицы — пустая
    /// карта. Читает только диапазон образа.
    pub fn names_of_image(&self, image_id: u64) -> Result<BTreeMap<u64, String>, Error> {
        let txn = self.db.begin_read().map_err(Error::from_redb)?;
        let table = match txn.open_table(OVERLAY) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut out = BTreeMap::new();
        for entry in table.range(image_range(image_id)).map_err(Error::from_redb)? {
            let (k, v) = entry.map_err(Error::from_redb)?;
            out.insert(k.value().1, v.value().to_owned());
        }
        Ok(out)
    }

    /// Имя из overlay, если задано. Нет записи / нет таблицы — None, не `sub_*`.
    pub fn name_of(&self, image_id: u64, rva: u64) -> Result<Option<String>, Error> {
        let txn = self.db.begin_read().map_err(Error::from_redb)?;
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
        let txn = self.db.begin_write().map_err(Error::from_redb)?;
        let unknown;
        {
            let mut ops = match txn.open_table(OPS) {
                Ok(t) => t,
                Err(TableError::TableDoesNotExist(_)) => return Err(Error::NothingToUndo),
                Err(e) => return Err(Error::from_redb(e)),
            };
            let (seq, kind, image_id, rva, old) = match ops.last().map_err(Error::from_redb)? {
                Some((k, v)) => {
                    let (kind, image_id, rva, old, _new) = v.value();
                    (k.value(), kind.to_owned(), image_id, rva, old.map(str::to_owned))
                }
                None => return Err(Error::NothingToUndo),
            };
            ops.remove(seq).map_err(Error::from_redb)?;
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
