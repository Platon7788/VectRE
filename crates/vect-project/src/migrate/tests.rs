//! Обрыв миграции на каждом шаге оставляет оригинал целым; остатки
//! оборванной миграции убирает следующая.

use super::*;

const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/schema6-redb4.vectre");

fn fixture(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join(format!("vect-project-migrate-unit-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("p.vectre");
    std::fs::write(&path, FIXTURE).unwrap();
    path
}

/// Имена файлов каталога `path`, кроме него самого.
fn neighbours(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != "p.vectre")
        .collect();
    out.sort();
    out
}

#[test]
fn a_failure_at_any_step_leaves_the_original_intact_and_the_next_open_migrates() {
    for step in [Step::Backup, Step::Copy, Step::Replace] {
        let path = fixture(&format!("{step:?}"));
        FAIL_AT.set(Some(step));
        let got = Project::open(&path);
        FAIL_AT.set(None);
        let text = got.err().unwrap_or_else(|| panic!("{step:?}: the open must fail")).to_string();
        assert!(text.contains("injected") && text.contains("the file is unchanged"), "{text}");
        assert_eq!(std::fs::read(&path).unwrap(), FIXTURE, "{step:?}: the original is intact");
        assert_eq!(
            neighbours(&path),
            ["p.vectre.bak", "p.vectre.migrate.lock"],
            "{step:?}: only the backup (and the lock for the next migrant) is left"
        );

        let p = Project::open(&path).unwrap();
        let m = p.migration().cloned().expect("the next open migrates");
        assert_eq!(m.backup, backup_path(&path), "{step:?}: the same copy is taken again");
        assert_eq!(std::fs::read(&m.backup).unwrap(), FIXTURE);
        assert_eq!(p.name_of(2, 0x2000).unwrap().as_deref(), Some("имя_юникод"));
        drop(p);
        assert_eq!(neighbours(&path), ["p.vectre.bak"], "{step:?}: no second copy, no temp");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}

/// Процесс оборвался посреди миграции: временные файлы остались. Старые
/// убирает следующая миграция; свежие (их, может быть, пишет кто-то
/// сейчас) — не трогает.
#[test]
fn leftovers_of_a_killed_migration_are_removed_by_the_next_one() {
    let path = fixture("killed");
    let stale = path.with_file_name("p.vectre.migrate-1-0.tmp");
    let stale_bak = path.with_file_name("p.vectre.bak-1-1.tmp");
    let fresh = path.with_file_name("p.vectre.migrate-2-0.tmp");
    let alien = path.with_file_name("other.vectre.migrate-1-0.tmp");
    let past = SystemTime::now() - Duration::from_secs(600);
    for f in [&stale, &stale_bak, &fresh, &alien] {
        std::fs::write(f, b"half").unwrap();
    }
    for f in [&stale, &stale_bak, &alien] {
        File::options().write(true).open(f).unwrap().set_modified(past).unwrap();
    }
    let p = Project::open(&path).unwrap();
    assert!(p.migration().is_some());
    drop(p);
    assert_eq!(
        neighbours(&path),
        ["other.vectre.migrate-1-0.tmp", "p.vectre.bak", "p.vectre.migrate-2-0.tmp"]
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn backup_names_count_up_from_bak() {
    let p = Path::new(r"D:\x\p.vectre");
    assert_eq!(backup_path(p), Path::new(r"D:\x\p.vectre.bak"));
    assert_eq!(backup_candidate(p, 2), Path::new(r"D:\x\p.vectre.bak2"));
    assert_eq!(backup_candidate(p, 13), Path::new(r"D:\x\p.vectre.bak13"));
}

/// Несколько открытий старого файла разом (GUI, `vectre-mcp`): мигрирует
/// один, остальные ждут замка и видят новый файл — одна копия, данные
/// целы, замок убран.
#[test]
fn concurrent_opens_migrate_once() {
    let path = fixture("concurrent");
    let migrated: Vec<bool> = std::thread::scope(|s| {
        let all: Vec<_> = (0..4)
            .map(|_| {
                s.spawn(|| {
                    let p = Project::open_read(&path).unwrap();
                    assert_eq!(p.name_of(2, 0x2000).unwrap().as_deref(), Some("имя_юникод"));
                    p.migration().is_some()
                })
            })
            .collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(migrated.iter().filter(|m| **m).count(), 1, "{migrated:?}");
    assert_eq!(std::fs::read(backup_path(&path)).unwrap(), FIXTURE);
    assert_eq!(neighbours(&path), ["p.vectre.bak"]);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
