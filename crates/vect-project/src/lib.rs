//! Проект VectRE — файл `*.vectre` на redb, только входы.
//!
//! Salsa сюда не пишется: CFG/SSA пересчитываются из байтов. Здесь —
//! [`Project::create`] / [`Project::open`], список образов (`add_image`),
//! overlay имён (`rename_function` / `name_of`) и undo по журналу `ops`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, TableError};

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
/// image_id → JSON `{bits,base,entry,rows:[{rva,addr,name}]}` — индекс функций, не CFG.
const FUNCTION_INDEX: TableDefinition<u64, &str> = TableDefinition::new("function_index");
const SCHEMA_VERSION: u64 = 3;
const SCHEMA_V2: u64 = 2;
const SCHEMA_V1: u64 = 1;
const KEY_SCHEMA: &str = "schema_version";
const KEY_CREATED: &str = "created";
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
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a usable .vectre: {0}")]
    NotAVectre(String),
    #[error("image path missing: {0}")]
    MissingPath(String),
    #[error("not a PE or minidump: {0}")]
    NotAnImage(String),
    #[error("nothing to undo")]
    NothingToUndo,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRecord {
    pub id: u64,
    pub path: PathBuf,
    pub kind: ImageKind,
    pub pdb: Option<PathBuf>,
    pub sha256: [u8; 32],
}

impl Error {
    fn from_redb(err: impl std::fmt::Display) -> Self {
        Self::NotAVectre(err.to_string())
    }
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
}

/// Открытый проект: exclusive lock на файл, пока значение живо.
pub struct Project {
    db: Database,
}

/// Overlay-ключ: VA минус база, если `addr >= image_base`, иначе адрес уже RVA.
pub fn overlay_rva(addr: u64, image_base: u64) -> u64 {
    if addr >= image_base { addr - image_base } else { addr }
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
        match Self::init_empty(file) {
            Ok(project) => Ok(project),
            Err(e) => {
                let _ = std::fs::remove_file(path);
                Err(e)
            }
        }
    }

    /// Открыть существующий `.vectre`. Усечённый или чужой файл — ошибка.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let db = Database::open(path).map_err(Error::from_redb)?;
        Self::require_schema(db)
    }

    fn init_empty(file: std::fs::File) -> Result<Self, Error> {
        let db = Database::builder().create_file(file).map_err(Error::from_redb)?;
        let created =
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let txn = db.begin_write().map_err(Error::from_redb)?;
        {
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.insert(KEY_SCHEMA, SCHEMA_VERSION).map_err(Error::from_redb)?;
            meta.insert(KEY_CREATED, created).map_err(Error::from_redb)?;
        }
        txn.open_table(IMAGES).map_err(Error::from_redb)?;
        txn.open_table(OVERLAY).map_err(Error::from_redb)?;
        txn.open_table(OPS).map_err(Error::from_redb)?;
        txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
        txn.commit().map_err(Error::from_redb)?;
        Ok(Self { db })
    }

    fn require_schema(db: Database) -> Result<Self, Error> {
        let version = {
            let txn = db.begin_read().map_err(Error::from_redb)?;
            let meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.get(KEY_SCHEMA)
                .map_err(Error::from_redb)?
                .ok_or_else(|| Error::NotAVectre("missing schema_version".into()))?
                .value()
        };
        match version {
            SCHEMA_VERSION => Ok(Self { db }),
            SCHEMA_V2 => {
                Self::migrate_v2_to_v3(&db)?;
                Ok(Self { db })
            }
            SCHEMA_V1 => {
                Self::migrate_v1(&db)?;
                Self::migrate_v2_to_v3(&db)?;
                Ok(Self { db })
            }
            other => {
                Err(Error::NotAVectre(format!("schema_version {other}, expected {SCHEMA_VERSION}")))
            }
        }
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
            meta.insert(KEY_SCHEMA, SCHEMA_VERSION).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Записать путь образа и optional PDB. sha256 — хеш байтов файла.
    pub fn add_image(&self, path: &Path, pdb: Option<&Path>) -> Result<u64, Error> {
        let path_s = path_utf8(path)?.to_owned();
        let bytes =
            std::fs::read(path).map_err(|e| Error::MissingPath(format!("{path_s}: {e}")))?;
        let kind = sniff_kind(&bytes).ok_or_else(|| Error::NotAnImage(path_s.clone()))?;
        let pdb_s = match pdb {
            Some(p) => {
                if !p.is_file() {
                    return Err(Error::MissingPath(p.display().to_string()));
                }
                Some(path_utf8(p)?.to_owned())
            }
            None => None,
        };
        let sha256: [u8; 32] = Sha256::digest(&bytes).into();

        let txn = self.db.begin_write().map_err(Error::from_redb)?;
        let id = {
            let mut table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
            let id = match table.last().map_err(Error::from_redb)? {
                Some((k, _)) => k
                    .value()
                    .checked_add(1)
                    .ok_or_else(|| Error::NotAVectre("image id overflow".into()))?,
                None => 1,
            };
            table
                .insert(id, (path_s.as_str(), kind.as_str(), pdb_s.as_deref(), sha256.as_slice()))
                .map_err(Error::from_redb)?;
            id
        };
        txn.commit().map_err(Error::from_redb)?;
        Ok(id)
    }

    /// Remove an image and its overlay names. Op log entries are left as history.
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
            if table.get(image_id).map_err(Error::from_redb)?.is_none() {
                return Err(Error::MissingPath(format!("image id {image_id}")));
            }
            table.remove(image_id).map_err(Error::from_redb)?;
        }
        match txn.open_table(OVERLAY) {
            Ok(mut overlay) => {
                let keys: Vec<(u64, u64)> = overlay
                    .iter()
                    .map_err(Error::from_redb)?
                    .filter_map(|entry| {
                        let (k, _) = entry.ok()?;
                        let (id, rva) = k.value();
                        (id == image_id).then_some((id, rva))
                    })
                    .collect();
                for key in keys {
                    overlay.remove(key).map_err(Error::from_redb)?;
                }
            }
            Err(TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(Error::from_redb(e)),
        }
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
                path: PathBuf::from(stored_path),
                kind: ImageKind::parse(kind)?,
                pdb: pdb.map(PathBuf::from),
                sha256,
            });
        }
        Ok(out)
    }

    /// Сохранить индекс функций образа (после discovery / автоанализа).
    pub fn set_function_index(&self, image_id: u64, index: &FunctionIndex) -> Result<(), Error> {
        let json = serde_json::to_string(index)
            .map_err(|e| Error::NotAVectre(format!("function_index encode: {e}")))?;
        let txn = self.db.begin_write().map_err(Error::from_redb)?;
        {
            let mut table = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
            table.insert(image_id, json.as_str()).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Прочитать индекс функций; `Ok(None)` если ещё не сохраняли.
    pub fn function_index(&self, image_id: u64) -> Result<Option<FunctionIndex>, Error> {
        let txn = self.db.begin_read().map_err(Error::from_redb)?;
        let table = match txn.open_table(FUNCTION_INDEX) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let Some(guard) = table.get(image_id).map_err(Error::from_redb)? else {
            return Ok(None);
        };
        let raw = guard.value();
        let index: FunctionIndex = serde_json::from_str(raw)
            .map_err(|e| Error::NotAVectre(format!("function_index decode: {e}")))?;
        Ok(Some(index))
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
            let seq = match ops.last().map_err(Error::from_redb)? {
                Some((k, _)) => k
                    .value()
                    .checked_add(1)
                    .ok_or_else(|| Error::NotAVectre("op seq overflow".into()))?,
                None => 1,
            };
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
    /// пустая карта.
    pub fn comments_of_image(&self, image_id: u64) -> Result<BTreeMap<u64, String>, Error> {
        let mut out = BTreeMap::new();
        for ((id, rva), text) in self.comments()? {
            if id == image_id {
                out.insert(rva, text);
            }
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
            let seq = match ops.last().map_err(Error::from_redb)? {
                Some((k, _)) => k
                    .value()
                    .checked_add(1)
                    .ok_or_else(|| Error::NotAVectre("op seq overflow".into()))?,
                None => 1,
            };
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

    /// Пользовательские seed-адреса одного образа. Нет записей — пустой Vec.
    pub fn user_functions_of_image(&self, image_id: u64) -> Result<Vec<u64>, Error> {
        Ok(self.user_functions()?.remove(&image_id).unwrap_or_default())
    }

    /// Overlay имя функции. Одна write-транзакция: append op + overlay.
    pub fn rename_function(&self, image_id: u64, rva: u64, name: &str) -> Result<(), Error> {
        let txn = self.db.begin_write().map_err(Error::from_redb)?;
        {
            let mut overlay = txn.open_table(OVERLAY).map_err(Error::from_redb)?;
            let key = (image_id, rva);
            let old = overlay.get(key).map_err(Error::from_redb)?.map(|v| v.value().to_owned());
            let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
            let seq = match ops.last().map_err(Error::from_redb)? {
                Some((k, _)) => k
                    .value()
                    .checked_add(1)
                    .ok_or_else(|| Error::NotAVectre("op seq overflow".into()))?,
                None => 1,
            };
            ops.insert(seq, (KIND_RENAME, image_id, rva, old.as_deref(), name))
                .map_err(Error::from_redb)?;
            overlay.insert(key, name).map_err(Error::from_redb)?;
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

    /// Overlay одного образа: rva → name. Нет записей / нет таблицы — пустая карта.
    pub fn names_of_image(&self, image_id: u64) -> Result<BTreeMap<u64, String>, Error> {
        let mut out = BTreeMap::new();
        for ((id, rva), name) in self.names()? {
            if id == image_id {
                out.insert(rva, name);
            }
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
    pub fn undo(&self) -> Result<(), Error> {
        let txn = self.db.begin_write().map_err(Error::from_redb)?;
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
            match kind.as_str() {
                KIND_RENAME => {
                    ops.remove(seq).map_err(Error::from_redb)?;
                    let mut overlay = txn.open_table(OVERLAY).map_err(Error::from_redb)?;
                    let key = (image_id, rva);
                    match old.as_deref() {
                        Some(name) => {
                            overlay.insert(key, name).map_err(Error::from_redb)?;
                        }
                        None => {
                            overlay.remove(key).map_err(Error::from_redb)?;
                        }
                    }
                }
                KIND_COMMENT => {
                    ops.remove(seq).map_err(Error::from_redb)?;
                    let mut comments = txn.open_table(COMMENTS).map_err(Error::from_redb)?;
                    let key = (image_id, rva);
                    match old.as_deref() {
                        Some(text) if !text.is_empty() => {
                            comments.insert(key, text).map_err(Error::from_redb)?;
                        }
                        _ => {
                            comments.remove(key).map_err(Error::from_redb)?;
                        }
                    }
                }
                KIND_USER_FUNC => {
                    ops.remove(seq).map_err(Error::from_redb)?;
                    let mut table =
                        txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
                    let key = (image_id, rva);
                    match old.as_deref() {
                        // Раньше seed был помечен — вернуть его.
                        Some("1") => {
                            table.insert(key, 1u8).map_err(Error::from_redb)?;
                        }
                        // Раньше seed'а не было — снять запись
                        // (`None` = вообще никогда не касались,
                        // `Some("0")` = только что убрали через
                        // remove_user_function).
                        None | Some(_) => {
                            table.remove(key).map_err(Error::from_redb)?;
                        }
                    }
                }
                other => return Err(Error::NotAVectre(format!("unknown op kind {other}"))),
            }
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }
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
