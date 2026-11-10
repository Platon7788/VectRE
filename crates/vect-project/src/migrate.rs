//! Миграции схемы `.vectre` и копия файла перед ними.

use super::*;

impl Project {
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
            meta.insert(KEY_SCHEMA, SCHEMA_V4).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Schema 4 → 5 (SCR-1): таблицы знаний и происхождения — явно;
    /// сироты `region_policy` (сборки схемы 4 не чистили её при удалении
    /// образа) — прочь; сохранённые индексы функций — прочь: их штамп без
    /// версии обнаружения (F10) устарел весь, обнаружение пересчитает.
    fn migrate_v4_to_v5(db: &Database) -> Result<(), Error> {
        let txn = db.begin_write().map_err(Error::from_redb)?;
        bump_revision(&txn)?;
        let live: BTreeSet<u64> = {
            let table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
            let mut ids = BTreeSet::new();
            for entry in table.iter().map_err(Error::from_redb)? {
                ids.insert(entry.map_err(Error::from_redb)?.0.value());
            }
            ids
        };
        knowledge::create_tables(&txn)?;
        knowledge::drop_orphans(&txn, &live)?;
        {
            let mut index = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
            index.retain(|_, _| false).map_err(Error::from_redb)?;
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.insert(KEY_SCHEMA, SCHEMA_V5).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Schema 5 → 6: таблицы маркеров и закладок листинга — явно (данных
    /// для переноса нет).
    fn migrate_v5_to_v6(db: &Database) -> Result<(), Error> {
        let txn = db.begin_write().map_err(Error::from_redb)?;
        bump_revision(&txn)?;
        marks::create_tables(&txn)?;
        {
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.insert(KEY_SCHEMA, SCHEMA_VERSION).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }
}

/// Overlay schema 1 (`addr → name`, один образ) в ключах `(id, addr)` —
/// тем же правилом, что и миграция: образов не один — не гадать.
pub(super) fn v1_names(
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
pub(super) fn schema_of(db: &impl ReadableDatabase) -> Result<u64, Error> {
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
pub(super) fn check_schema(version: u64) -> Result<(), Error> {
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
pub(super) fn migrate(db: &Database, version: u64) -> Result<(), Error> {
    if version == SCHEMA_V1 {
        Project::migrate_v1(db)?;
    }
    if version <= SCHEMA_V2 {
        Project::migrate_v2_to_v3(db)?;
    }
    if version <= SCHEMA_V3 {
        Project::migrate_v3_to_v4(db)?;
    }
    if version <= SCHEMA_V4 {
        Project::migrate_v4_to_v5(db)?;
    }
    if version <= SCHEMA_V5 {
        Project::migrate_v5_to_v6(db)?;
    }
    Ok(())
}

/// Копия `.vectre` схемы `version` перед миграцией: `<файл>.v<N>.bak`
/// (через временный файл — прежняя копия заменяется целиком или никак).
/// Звать под общим замком ([`ReadOnlyDatabase`]): писатель ждёт, пока
/// идёт копия. Прежняя копия той же схемы заменяется: файл снова в старой
/// схеме — значит, его вернули из копии, и откат — это он.
pub(super) fn backup_file(path: &Path, version: u64) -> Result<PathBuf, Error> {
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
