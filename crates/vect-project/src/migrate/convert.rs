//! Таблицы старого файла (схемы 1–6, redb 4) — в таблицы схемы
//! [`SCHEMA_VERSION`] нового файла, одной транзакцией записи.
//!
//! **Типы.** redb 5 хранит `Option<&str>` с нишей `&str`; строки redb 4 с
//! `Option<&str>` (`images`, `ops`, `op_origins`, журнал схемы 1) читаются
//! здесь как `Option<Legacy<&str>>` и пишутся в живые таблицы родными
//! типами. Остальные таблицы в redb 4 и 5 одного вида — читаются живыми
//! определениями.
//!
//! **Правила старых схем** (их нёс прежний пошаговый перенос 1 → … → 6):
//! - схема 1: overlay `addr → name` и журнал без id образа — на id
//!   единственного образа; образов не один, а строки есть — отказ (не
//!   гадать);
//! - индекс функций до схемы 5 — без штампа версии обнаружения (F10):
//!   устарел весь, не переносится;
//! - `meta.next_image_id` — не ниже `последний id + 1` (до схемы 4 счётчика
//!   не было);
//! - **строки образа, которого нет в `images`** (сироты `remove_image`
//!   схемы 3, записи вкладки без проекта до RV-H H3, `region_policy` до
//!   схемы 5), не переносятся ни в одной таблице — как и их строки
//!   журнала и происхождения: схема 7 сирот не знает, и чтению не нужно
//!   их прятать;
//! - таблица, которой эта сборка не знает, — отказ: её строки потерялись
//!   бы молча.

use std::collections::BTreeSet;

use redb::{
    Key, Legacy, MultimapTableHandle, ReadOnlyTable, ReadTransaction, ReadableTable,
    ReadableTableMetadata, TableDefinition, TableError, TableHandle, Value, WriteTransaction,
};

use super::super::knowledge::{CLASS_NAMES, ENCODING_POLICY};
use super::super::marks::{LISTING_BOOKMARKS, LISTING_MARKS};
use super::super::origin::{OP_ORIGINS, OWNERS};
use super::super::region_policy::REGION_POLICY;
use super::super::{
    COMMENTS, Error, FUNCTION_INDEX, IMAGES, KEY_NEXT_IMAGE_ID, KEY_REVISION, KEY_SCHEMA, META,
    OPS, OVERLAY, SCHEMA_VERSION, USER_FUNCTIONS,
};
use super::{SCHEMA_STAMPED_INDEX, SCHEMA_V1};

/// `images` redb 4: путь, вид, PDB (`Option<&str>` старой кодировки), sha256.
type OldImageRow = (&'static str, &'static str, Option<Legacy<&'static str>>, &'static [u8]);
const OLD_IMAGES: TableDefinition<u64, OldImageRow> = TableDefinition::new("images");
/// `ops` схем 2–6: вид, образ, rva, прежнее значение, новое.
type OldOpRow = (&'static str, u64, u64, Option<Legacy<&'static str>>, &'static str);
const OLD_OPS: TableDefinition<u64, OldOpRow> = TableDefinition::new("ops");
/// `op_origins`: происхождение, мс, прежний владелец, его мс.
type OldOpOriginRow = (&'static str, u64, Option<Legacy<&'static str>>, u64);
const OLD_OP_ORIGINS: TableDefinition<u64, OldOpOriginRow> = TableDefinition::new("op_origins");
/// Схема 1: журнал без id образа (вид, адрес, прежнее, новое).
type OldOpRowV1 = (&'static str, u64, Option<Legacy<&'static str>>, &'static str);
const OLD_OPS_V1: TableDefinition<u64, OldOpRowV1> = TableDefinition::new("ops");
/// Схема 1: overlay `addr → name` единственного образа.
const OLD_OVERLAY_V1: TableDefinition<u64, &str> = TableDefinition::new("overlay");

/// Всё содержимое `old` (схемы `from`) — в `new` (таблицы схемы
/// [`SCHEMA_VERSION`] уже заведены).
pub(super) fn copy(old: &ReadTransaction, new: &WriteTransaction, from: u64) -> Result<(), Error> {
    refuse_unknown_tables(old)?;
    let live = copy_images(old, new)?;
    let alive = |id: u64| live.contains(&id);
    let mut seqs = BTreeSet::new();
    if from == SCHEMA_V1 {
        copy_v1(old, new, &live, &mut seqs)?;
    } else {
        copy_same(old, new, OVERLAY, |k| alive(k.0))?;
        if let Some(src) = open_old(old, OLD_OPS)? {
            let mut dst = new.open_table(OPS).map_err(Error::from_redb)?;
            for entry in src.iter().map_err(Error::from_redb)? {
                let (k, v) = entry.map_err(Error::from_redb)?;
                let (kind, image_id, rva, prev, next) = v.value();
                if alive(image_id) {
                    dst.insert(k.value(), (kind, image_id, rva, prev, next))
                        .map_err(Error::from_redb)?;
                    seqs.insert(k.value());
                }
            }
        }
    }
    copy_same(old, new, COMMENTS, |k| alive(k.0))?;
    copy_same(old, new, USER_FUNCTIONS, |k| alive(k.0))?;
    #[cfg(test)]
    super::checkpoint(super::Step::Copy)?;
    if from >= SCHEMA_STAMPED_INDEX {
        copy_same(old, new, FUNCTION_INDEX, |k| alive(*k))?;
    }
    copy_same(old, new, ENCODING_POLICY, |k| alive(*k))?;
    copy_same(old, new, CLASS_NAMES, |k| alive(k.0))?;
    copy_same(old, new, REGION_POLICY, |k| alive(k.0))?;
    copy_same(old, new, OWNERS, |k| alive(k.1))?;
    copy_same(old, new, LISTING_MARKS, |k| alive(k.0))?;
    copy_same(old, new, LISTING_BOOKMARKS, |k| alive(k.0))?;
    if let Some(src) = open_old(old, OLD_OP_ORIGINS)? {
        let mut dst = new.open_table(OP_ORIGINS).map_err(Error::from_redb)?;
        for entry in src.iter().map_err(Error::from_redb)? {
            let (k, v) = entry.map_err(Error::from_redb)?;
            if seqs.contains(&k.value()) {
                dst.insert(k.value(), v.value()).map_err(Error::from_redb)?;
            }
        }
    }
    copy_meta(old, new, &live)
}

/// `images` как есть; id живых образов.
fn copy_images(old: &ReadTransaction, new: &WriteTransaction) -> Result<BTreeSet<u64>, Error> {
    let mut live = BTreeSet::new();
    let Some(src) = open_old(old, OLD_IMAGES)? else { return Ok(live) };
    let mut dst = new.open_table(IMAGES).map_err(Error::from_redb)?;
    for entry in src.iter().map_err(Error::from_redb)? {
        let (k, v) = entry.map_err(Error::from_redb)?;
        let (path, kind, pdb, sha) = v.value();
        dst.insert(k.value(), (path, kind, pdb, sha)).map_err(Error::from_redb)?;
        live.insert(k.value());
    }
    Ok(live)
}

/// Схема 1: overlay и журнал — на id единственного образа.
fn copy_v1(
    old: &ReadTransaction,
    new: &WriteTransaction,
    live: &BTreeSet<u64>,
    seqs: &mut BTreeSet<u64>,
) -> Result<(), Error> {
    let overlay = open_old(old, OLD_OVERLAY_V1)?;
    let ops = open_old(old, OLD_OPS_V1)?;
    let names = overlay.as_ref().map_or(Ok(0), |t| t.len()).map_err(Error::from_redb)?;
    let edits = ops.as_ref().map_or(Ok(0), |t| t.len()).map_err(Error::from_redb)?;
    if names + edits == 0 {
        return Ok(());
    }
    let [id] = *live.iter().copied().collect::<Vec<_>>().as_slice() else {
        return Err(Error::NotAVectre(format!(
            "schema 1 overlay cannot be migrated: {} images, need exactly one",
            live.len()
        )));
    };
    if let Some(src) = overlay {
        let mut dst = new.open_table(OVERLAY).map_err(Error::from_redb)?;
        for entry in src.iter().map_err(Error::from_redb)? {
            let (k, v) = entry.map_err(Error::from_redb)?;
            dst.insert((id, k.value()), v.value()).map_err(Error::from_redb)?;
        }
    }
    if let Some(src) = ops {
        let mut dst = new.open_table(OPS).map_err(Error::from_redb)?;
        for entry in src.iter().map_err(Error::from_redb)? {
            let (k, v) = entry.map_err(Error::from_redb)?;
            let (kind, addr, prev, next) = v.value();
            dst.insert(k.value(), (kind, id, addr, prev, next)).map_err(Error::from_redb)?;
            seqs.insert(k.value());
        }
    }
    Ok(())
}

/// `meta` как есть, кроме схемы (текущая), счётчика id (не ниже
/// `последний + 1`) и ревизии (+1: файл переписан — наблюдатели
/// перечитают его).
fn copy_meta(
    old: &ReadTransaction,
    new: &WriteTransaction,
    live: &BTreeSet<u64>,
) -> Result<(), Error> {
    copy_same(old, new, META, |_| true)?;
    let mut meta = new.open_table(META).map_err(Error::from_redb)?;
    let stored = meta.get(KEY_NEXT_IMAGE_ID).map_err(Error::from_redb)?.map(|v| v.value());
    let after_last = live
        .last()
        .map_or(Some(1), |m| m.checked_add(1))
        .ok_or_else(|| Error::NotAVectre("image id overflow".into()))?;
    let revision = meta.get(KEY_REVISION).map_err(Error::from_redb)?.map_or(0, |v| v.value());
    meta.insert(KEY_NEXT_IMAGE_ID, stored.unwrap_or(1).max(after_last))
        .map_err(Error::from_redb)?;
    meta.insert(KEY_REVISION, revision.wrapping_add(1)).map_err(Error::from_redb)?;
    meta.insert(KEY_SCHEMA, SCHEMA_VERSION).map_err(Error::from_redb)?;
    Ok(())
}

/// Строки таблицы одного вида в redb 4 и 5, чей ключ проходит `keep`.
fn copy_same<K: Key + 'static, V: Value + 'static>(
    old: &ReadTransaction,
    new: &WriteTransaction,
    def: TableDefinition<K, V>,
    keep: impl Fn(&K::SelfType<'_>) -> bool,
) -> Result<(), Error> {
    let Some(src) = open_old(old, def)? else { return Ok(()) };
    let mut dst = new.open_table(def).map_err(Error::from_redb)?;
    for entry in src.iter().map_err(Error::from_redb)? {
        let (k, v) = entry.map_err(Error::from_redb)?;
        let key = k.value();
        if keep(&key) {
            dst.insert(key, v.value()).map_err(Error::from_redb)?;
        }
    }
    Ok(())
}

/// Таблица старого файла: нет её (старая схема) — `None`; не того вида —
/// отказ с её именем.
fn open_old<K: Key + 'static, V: Value + 'static>(
    txn: &ReadTransaction,
    def: TableDefinition<K, V>,
) -> Result<Option<ReadOnlyTable<K, V>>, Error> {
    match txn.open_table(def) {
        Ok(t) => Ok(Some(t)),
        Err(TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e @ (TableError::TableTypeMismatch(_) | TableError::TypeDefinitionChanged(_))) => {
            Err(Error::NotAVectre(format!(
                "table `{}` is not in the form VectRE wrote it ({e})",
                def.name()
            )))
        }
        Err(e) => Err(Error::from_redb(e)),
    }
}

/// Таблицы, которых эта сборка не знает (чужая программа, сборка новее),
/// — отказ: миграция потеряла бы их строки.
fn refuse_unknown_tables(old: &ReadTransaction) -> Result<(), Error> {
    let known = [
        META.name(),
        IMAGES.name(),
        OVERLAY.name(),
        COMMENTS.name(),
        USER_FUNCTIONS.name(),
        OPS.name(),
        FUNCTION_INDEX.name(),
        ENCODING_POLICY.name(),
        CLASS_NAMES.name(),
        REGION_POLICY.name(),
        OP_ORIGINS.name(),
        OWNERS.name(),
        LISTING_MARKS.name(),
        LISTING_BOOKMARKS.name(),
    ];
    let mut unknown: Vec<String> = old
        .list_tables()
        .map_err(Error::from_redb)?
        .map(|t| t.name().to_owned())
        .filter(|n| !known.contains(&n.as_str()))
        .collect();
    unknown
        .extend(old.list_multimap_tables().map_err(Error::from_redb)?.map(|t| t.name().to_owned()));
    if unknown.is_empty() {
        return Ok(());
    }
    Err(Error::NotAVectre(format!(
        "unknown tables {unknown:?} (another program or a newer VectRE wrote them)"
    )))
}
