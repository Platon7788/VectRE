//! Приёмка SCR-1: миграция до схемы 5 на **копиях** настоящих `.vectre`.
//! Не идёт в обычном прогоне (`#[ignore]`): каталог копий — в
//! `VECTRE_MIGRATE_COPIES` (оригиналы не трогаются никогда — их копирует
//! тот, кто запускает):
//!
//! ```text
//! VECTRE_MIGRATE_COPIES=E:\tmp\copies cargo test -p vect-project --test migrate_copies -- --ignored --nocapture
//! ```
//!
//! На каждый файл: схема до, образы / имена / комментарии / seed'ы /
//! решения об областях до (только чтение) и после открытия на запись
//! (миграция с копией `.v<N>.bak`) — должны совпасть; схема после — 5.

use std::path::{Path, PathBuf};

use vect_project::Project;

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
fn copies_of_real_projects_migrate_to_schema_5_without_losing_knowledge() {
    let dir =
        PathBuf::from(std::env::var_os("VECTRE_MIGRATE_COPIES").expect("VECTRE_MIGRATE_COPIES"));
    let mut files = Vec::new();
    vectre_files(&dir, &mut files);
    assert!(!files.is_empty(), "no .vectre under {}", dir.display());
    let mut failed = Vec::new();
    for f in &files {
        let before = match Project::open_read(f) {
            Ok(p) => (p.schema_version(), counts(&p)),
            Err(e) => {
                println!("SKIP  {}: not readable: {e}", f.display());
                failed.push(f.clone());
                continue;
            }
        };
        let after = match Project::open(f) {
            Ok(p) => {
                let from = p.migration().map(|m| m.from);
                (from, p.schema_version(), counts(&p))
            }
            Err(e) => {
                println!("FAIL  {}: {e}", f.display());
                failed.push(f.clone());
                continue;
            }
        };
        let ok = after.1 == 5 && after.2 == before.1;
        println!(
            "{}  {} schema {} -> {} (migrated from {:?}); {:?}",
            if ok { "ok  " } else { "DIFF" },
            f.display(),
            before.0,
            after.1,
            after.0,
            after.2
        );
        if !ok {
            println!("      before {:?}", before.1);
            failed.push(f.clone());
        }
    }
    println!("{} files, {} failed", files.len(), failed.len());
    assert!(failed.is_empty(), "{failed:?}");
}
