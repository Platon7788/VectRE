//! Приёмка миграции (SCR-1, REDB5) на **копиях** настоящих `.vectre`. Не
//! идёт в обычном прогоне (`#[ignore]`): каталог копий — в
//! `VECTRE_MIGRATE_COPIES` (оригиналы не трогаются никогда — их копирует
//! тот, кто запускает):
//!
//! ```text
//! VECTRE_MIGRATE_COPIES=E:\tmp\copies cargo test -p vect-project --test migrate_copies -- --ignored --nocapture
//! ```
//!
//! На каждый файл: образы / имена / комментарии / seed'ы / решения об
//! областях живых образов, прочитанные прямо из старых таблиц (кодировка
//! redb 4, `Legacy`), и после открытия (миграция с копией `<файл>.bak`) —
//! должны совпасть; копия — байт в байт файл до миграции; схема после —
//! текущая.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use common::*;
use redb::{ReadOnlyDatabase, ReadableDatabase, ReadableTable, ReadableTableMetadata};
use vect_project::{Project, SCHEMA_VERSION};

#[derive(Debug, PartialEq, Eq)]
struct Counts {
    images: usize,
    names: usize,
    comments: usize,
    seeds: usize,
    regions: usize,
}

fn counts(p: &Project) -> Counts {
    let images = p.images().unwrap();
    let regions = images.iter().map(|i| p.region_policies_of_image(i.id).unwrap().len()).sum();
    Counts {
        images: images.len(),
        names: p.names().unwrap().len(),
        comments: p.comments().unwrap().len(),
        seeds: p.user_functions().unwrap().values().map(Vec::len).sum(),
        regions,
    }
}

/// Те же числа из старого файла: строки живых образов.
fn old_counts(path: &Path) -> Result<(u64, Counts), String> {
    let db = ReadOnlyDatabase::open(path).map_err(|e| e.to_string())?;
    let txn = db.begin_read().map_err(|e| e.to_string())?;
    let schema = txn
        .open_table(META)
        .and_then(|t| Ok(t.get("schema_version")?.map(|v| v.value())))
        .map_err(|e| e.to_string())?
        .ok_or("no schema_version")?;
    let mut live = BTreeSet::new();
    if let Ok(t) = txn.open_table(OLD_IMAGES) {
        for e in t.iter().map_err(|e| e.to_string())? {
            live.insert(e.map_err(|e| e.to_string())?.0.value());
        }
    }
    let keyed = |def: redb::TableDefinition<(u64, u64), &str>| -> usize {
        txn.open_table(def).map_or(0, |t| {
            t.iter().unwrap().flatten().filter(|(k, _)| live.contains(&k.value().0)).count()
        })
    };
    let names = if schema == 1 {
        txn.open_table(OLD_OVERLAY_V1).map_or(0, |t| t.len().unwrap() as usize)
    } else {
        keyed(OVERLAY)
    };
    let seeds = txn.open_table(USER_FUNCTIONS).map_or(0, |t| {
        t.iter().unwrap().flatten().filter(|(k, _)| live.contains(&k.value().0)).count()
    });
    Ok((
        schema,
        Counts {
            images: live.len(),
            names,
            comments: keyed(COMMENTS),
            seeds,
            regions: keyed(REGION_POLICY),
        },
    ))
}

fn vectre_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            vectre_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "vectre") {
            out.push(p);
        }
    }
}

#[test]
#[ignore = "needs VECTRE_MIGRATE_COPIES: a folder of copied .vectre files"]
fn copies_of_real_projects_migrate_without_losing_knowledge() {
    let dir =
        PathBuf::from(std::env::var_os("VECTRE_MIGRATE_COPIES").expect("VECTRE_MIGRATE_COPIES"));
    let mut files = Vec::new();
    vectre_files(&dir, &mut files);
    assert!(!files.is_empty(), "no .vectre under {}", dir.display());
    let mut failed = Vec::new();
    for f in &files {
        let bytes = std::fs::read(f).unwrap();
        let before = match old_counts(f) {
            Ok(b) => b,
            Err(e) => {
                println!("SKIP  {}: not readable: {e}", f.display());
                failed.push(f.clone());
                continue;
            }
        };
        let after = match Project::open(f) {
            Ok(p) => (p.migration().cloned(), counts(&p)),
            Err(e) => {
                println!("FAIL  {}: {e}", f.display());
                failed.push(f.clone());
                continue;
            }
        };
        let backup_ok = match &after.0 {
            Some(m) => std::fs::read(&m.backup).is_ok_and(|b| b == bytes),
            None => before.0 == SCHEMA_VERSION,
        };
        let ok = backup_ok && schema_on_disk(f) == SCHEMA_VERSION && after.1 == before.1;
        println!(
            "{}  {} schema {} -> {SCHEMA_VERSION} (backup {:?}); {:?}",
            if ok { "ok  " } else { "DIFF" },
            f.display(),
            before.0,
            after.0.as_ref().map(|m| m.backup.display().to_string()),
            after.1
        );
        if !ok {
            println!("      before {:?}", before.1);
            failed.push(f.clone());
        }
    }
    println!("{} files, {} failed", files.len(), failed.len());
    assert!(failed.is_empty(), "{failed:?}");
}
