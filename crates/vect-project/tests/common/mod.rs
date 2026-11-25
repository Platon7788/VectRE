//! Общее тестов миграции: временные пути, уборка копий `.bak`, файлы
//! старых схем (1–6) в кодировке redb 4.
//!
//! **Старый файл.** redb 4 хранил `Option<&str>` с байтом-тегом; redb 5
//! пишет ту же кодировку и то же имя типа через `Option<Legacy<&str>>`
//! (формат файла у 4 и 5 один). Так тест строит файл любой старой схемы,
//! каким его оставляла сборка на redb 4; что это та же кодировка, держит
//! `migrate_test::the_redb4_fixture_*` — настоящий файл redb 4.6.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, Legacy, TableDefinition};

pub fn tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("vect-migrate-{}-{n}-{tag}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// Файлы теста и копии миграции рядом с ними (`.bak`, `.bak2`, …) — прочь.
pub struct Guard(pub Vec<PathBuf>);
impl Drop for Guard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
            for n in 1..=4 {
                let mut name = p.file_name().unwrap_or_default().to_os_string();
                name.push(if n == 1 { ".bak".to_owned() } else { format!(".bak{n}") });
                let _ = std::fs::remove_file(p.with_file_name(name));
            }
        }
    }
}

pub fn write_mdmp(path: &Path) {
    std::fs::write(path, b"MDMP\x00\x00").unwrap();
}

/// `meta.schema_version` на диске.
pub fn schema_on_disk(path: &Path) -> u64 {
    use redb::{ReadableDatabase as _, ReadableTable as _};
    let db = redb::ReadOnlyDatabase::open(path).unwrap();
    let txn = db.begin_read().unwrap();
    txn.open_table(META).unwrap().get("schema_version").unwrap().unwrap().value()
}

pub type OldImageRow = (&'static str, &'static str, Option<Legacy<&'static str>>, &'static [u8]);
pub type OldOpRow = (&'static str, u64, u64, Option<Legacy<&'static str>>, &'static str);
pub type OldOpOriginRow = (&'static str, u64, Option<Legacy<&'static str>>, u64);
pub const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
pub const OLD_IMAGES: TableDefinition<u64, OldImageRow> = TableDefinition::new("images");
pub const OVERLAY: TableDefinition<(u64, u64), &str> = TableDefinition::new("overlay");
pub const COMMENTS: TableDefinition<(u64, u64), &str> = TableDefinition::new("comments");
pub const USER_FUNCTIONS: TableDefinition<(u64, u64), u8> = TableDefinition::new("user_functions");
pub const OLD_OPS: TableDefinition<u64, OldOpRow> = TableDefinition::new("ops");
pub const FUNCTION_INDEX: TableDefinition<u64, &str> = TableDefinition::new("function_index");
pub const ENCODING_POLICY: TableDefinition<u64, &str> = TableDefinition::new("encoding_policy");
pub const CLASS_NAMES: TableDefinition<(u64, &str), &str> = TableDefinition::new("class_names");
pub const REGION_POLICY: TableDefinition<(u64, u64), &str> = TableDefinition::new("region_policy");
pub const OLD_OP_ORIGINS: TableDefinition<u64, OldOpOriginRow> = TableDefinition::new("op_origins");
pub const OWNERS: TableDefinition<(u8, u64, u64), (&str, u64)> = TableDefinition::new("owners");
pub const LISTING_MARKS: TableDefinition<(u64, u64), (u32, &str)> =
    TableDefinition::new("listing_marks");
pub const LISTING_BOOKMARKS: TableDefinition<(u64, u64), (Option<u8>, &str)> =
    TableDefinition::new("listing_bookmarks");
/// Схема 1: overlay `addr → name` и журнал без id образа.
pub const OLD_OVERLAY_V1: TableDefinition<u64, &str> = TableDefinition::new("overlay");
pub type OldOpRowV1 = (&'static str, u64, Option<Legacy<&'static str>>, &'static str);
pub const OLD_OPS_V1: TableDefinition<u64, OldOpRowV1> = TableDefinition::new("ops");

/// Файл схемы `version` в кодировке redb 4: `meta.schema_version`,
/// `created = 0` и то, что положит `fill`.
pub fn write_old(path: &Path, version: u64, fill: impl FnOnce(&redb::WriteTransaction)) {
    let db = Database::create(path).unwrap();
    let txn = db.begin_write().unwrap();
    {
        let mut meta = txn.open_table(META).unwrap();
        meta.insert("schema_version", version).unwrap();
        meta.insert("created", 0u64).unwrap();
    }
    fill(&txn);
    txn.commit().unwrap();
}

/// Строка `images` старой кодировки.
pub fn old_image(txn: &redb::WriteTransaction, id: u64, path: &str, kind: &str, pdb: Option<&str>) {
    let sha = [id as u8; 32];
    txn.open_table(OLD_IMAGES).unwrap().insert(id, (path, kind, pdb, sha.as_slice())).unwrap();
}
