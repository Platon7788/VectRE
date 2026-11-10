//! Тесты стража диска (`disk.rs`); вынесены в TGT-1, чтобы `disk.rs` не рос
//! к пределу в 1000 строк.

use std::time::{Duration, SystemTime};

use super::*;

#[test]
fn levels() {
    assert_eq!(classify(30 * GB, 25 * GB, 8 * GB), Level::Ok);
    assert_eq!(classify(25 * GB, 25 * GB, 8 * GB), Level::Ok);
    assert_eq!(classify(25 * GB - 1, 25 * GB, 8 * GB), Level::Low);
    assert_eq!(classify(8 * GB, 25 * GB, 8 * GB), Level::Low);
    assert_eq!(classify(8 * GB - 1, 25 * GB, 8 * GB), Level::Critical);
    // Пороги из окружения: по умолчанию, свои, мягкий не ниже жёсткого.
    assert_eq!(thresholds(|_| None).unwrap(), (25 * GB, 8 * GB));
    let env = |k: &str| Some(if k == SOFT_ENV { "3" } else { "5" }.to_owned());
    assert_eq!(thresholds(env).unwrap(), (5 * GB, 5 * GB));
    assert!(thresholds(|_| Some("lots".into())).is_err());
}

/// EXT-1: предел размера `target` — чистка и при достаточном месте на
/// томе; без предела (`0`) или без замера (чужой каталог) — только по
/// месту.
#[test]
fn a_target_above_the_cap_is_swept_even_with_space_to_spare() {
    let (soft, hard, cap) = (25 * GB, 8 * GB, Some(75 * GB));
    let plenty = 300 * GB;
    let d = decide(plenty, Some(40 * GB), soft, hard, cap);
    assert_eq!(d, Decision { level: Level::Ok, over_cap: false });
    assert!(!d.sweep(), "at the cap is within it");
    let d = decide(plenty, Some(40 * GB + 1), soft, hard, cap);
    assert_eq!(d, Decision { level: Level::Ok, over_cap: true });
    assert!(d.sweep());
    // Предела нет или размер не мерили — решает только место.
    assert!(!decide(plenty, Some(70 * GB), soft, hard, None).sweep());
    assert!(!decide(plenty, None, soft, hard, cap).sweep());
    // Мало места — чистка и при маленьком `target`.
    let d = decide(10 * GB, Some(GB), soft, hard, cap);
    assert_eq!(d, Decision { level: Level::Low, over_cap: false });
    assert!(d.sweep());
    assert_eq!(decide(GB, Some(70 * GB), soft, hard, cap).level, Level::Critical);
    // Предел из окружения: по умолчанию 75 ГБ, `0` — выключен, мусор — ошибка.
    assert_eq!(target_cap(|_| None).unwrap(), Some(75 * GB));
    assert_eq!(target_cap(|k| (k == CAP_ENV).then(|| "12".into())).unwrap(), Some(12 * GB));
    assert_eq!(target_cap(|k| (k == CAP_ENV).then(|| "0".into())).unwrap(), None);
    assert!(target_cap(|k| (k == CAP_ENV).then(|| "big".into())).is_err());
}

#[test]
fn dep_names() {
    assert_eq!(
        parse_dep_name("libvect_db-0123456789abcdef.rlib"),
        Some(("vect_db", "0123456789abcdef", ".rlib"))
    );
    assert_eq!(
        parse_dep_name("vect_db-0123456789abcdef.exe"),
        Some(("vect_db", "0123456789abcdef", ".exe"))
    );
    // `lib` — часть имени, если это не библиотека: `libc` как тест-exe.
    assert_eq!(parse_dep_name("libc-0123456789abcdef.d"), Some(("libc", "0123456789abcdef", ".d")));
    assert_eq!(
        parse_dep_name("serde_derive-0123456789abcdef.dll.lib"),
        Some(("serde_derive", "0123456789abcdef", ".dll.lib"))
    );
    assert_eq!(parse_dep_name("vect_ui.dll"), None);
    assert_eq!(parse_dep_name("x-0123.rlib"), None);
    assert_eq!(parse_dep_name("x-0123456789abcdeg.rlib"), None);
}

fn file(name: &str, size: u64, age_h: u64) -> DepFile {
    DepFile {
        name: name.to_owned(),
        size,
        mtime: SystemTime::UNIX_EPOCH + Duration::from_secs(10_000_000 - age_h * 3600),
    }
}

#[test]
fn superseded_keeps_the_newest_of_each_crate_and_kind() {
    let files = [
        // vect_db, библиотека: три конфигурации, живая — новейшая (A).
        file("libvect_db-aaaaaaaaaaaaaaaa.rlib", 10, 1),
        file("libvect_db-aaaaaaaaaaaaaaaa.rmeta", 1, 1),
        file("vect_db-aaaaaaaaaaaaaaaa.d", 1, 1),
        file("libvect_db-bbbbbbbbbbbbbbbb.rlib", 20, 5),
        file("vect_db-bbbbbbbbbbbbbbbb.d", 1, 5),
        file("libvect_db-cccccccccccccccc.rlib", 30, 50),
        // vect_db, тест-exe старше библиотеки — другой вид, остаётся.
        file("vect_db-dddddddddddddddd.exe", 40, 100),
        file("vect_db-dddddddddddddddd.pdb", 40, 100),
        // Единственный юнит крейта — не трогается, как бы стар ни был.
        file("libsolo-eeeeeeeeeeeeeeee.rlib", 5, 1000),
        // proc-macro: две версии.
        file("derive-ffffffffffffffff.dll", 3, 2),
        file("derive-ffffffffffffffff.dll.lib", 1, 2),
        file("derive-1111111111111111.dll", 3, 9),
        file("derive-1111111111111111.pdb", 2, 9),
        // Не артефакт юнита.
        file("stray.txt", 99, 2000),
    ];
    let got: Vec<(String, String, u64, usize)> =
        superseded(&files).into_iter().map(|u| (u.krate, u.hash, u.size, u.files.len())).collect();
    assert_eq!(
        got,
        [
            ("vect_db".into(), "cccccccccccccccc".into(), 30, 1),
            ("derive".into(), "1111111111111111".into(), 5, 2),
            ("vect_db".into(), "bbbbbbbbbbbbbbbb".into(), 21, 2),
        ],
        "oldest first; the newest of each (crate, kind) and lone units survive"
    );
}

/// Чистка на настоящем каталоге: удаляет `incremental`, вытесненное в
/// `deps` от старого к новому до цели, и ничего вне `target`.
#[test]
fn sweep_stays_inside_target_and_stops_at_the_goal() {
    let base = std::env::temp_dir().join(format!("xtask-disk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let target = base.join("target");
    let outside = base.join("keep.rlib");
    let deps = target.join("debug").join("deps");
    let inc = target.join("debug").join("incremental").join("vect_db-x").join("s-1");
    fs::create_dir_all(&deps).unwrap();
    fs::create_dir_all(&inc).unwrap();
    fs::write(inc.join("dep-graph.bin"), [0u8; 64]).unwrap();
    fs::write(&outside, b"x").unwrap();
    let old = SystemTime::now() - Duration::from_secs(3 * 86_400);
    let mid = SystemTime::now() - Duration::from_secs(86_400);
    let put = |name: &str, t: SystemTime| {
        let p = deps.join(name);
        fs::write(&p, [0u8; 16]).unwrap();
        fs::File::options().write(true).open(&p).unwrap().set_modified(t).unwrap();
    };
    put("liba-0000000000000001.rlib", old);
    put("liba-0000000000000002.rlib", mid);
    put("liba-0000000000000003.rlib", SystemTime::now());
    put("libb-0000000000000001.rlib", mid);
    put("libb-0000000000000002.rlib", SystemTime::now());
    fs::write(target.join("debug").join("vectre.exe"), b"x").unwrap();
    let target = fs::canonicalize(&target).unwrap();

    // Цель достигается после первого удалённого юнита `deps`.
    let mut calls = 0;
    let s = sweep(&target, true, |_| {
        calls += 1;
        calls > 1
    });
    let removed: Vec<String> = s
        .removed
        .iter()
        .map(|(p, _)| p.strip_prefix(&target).unwrap().to_string_lossy().replace('\\', "/"))
        .collect();
    assert_eq!(removed, ["debug/incremental/vect_db-x", "debug/deps/liba-0000000000000001.rlib"]);
    assert!(s.busy.is_empty());
    assert!(deps.join("liba-0000000000000002.rlib").is_file());
    assert!(deps.join("libb-0000000000000001.rlib").is_file());
    assert!(target.join("debug").join("vectre.exe").is_file());
    assert!(outside.is_file());

    // Цель по удалённым байтам (предел размера): юниты по 16 байт —
    // остановка после первого, чей размер набрал цель.
    put("liba-0000000000000004.rlib", old);
    put("liba-0000000000000005.rlib", mid);
    // Без `incremental` (предел размера): каталог не трогается.
    let inc2 = target.join("debug").join("incremental").join("vect_db-y");
    fs::create_dir_all(&inc2).unwrap();
    let s = sweep(&target, false, |removed| removed >= 16);
    let removed: Vec<String> = s
        .removed
        .iter()
        .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(removed, ["liba-0000000000000004.rlib"]);
    assert_eq!(s.bytes(), 16);
    assert!(inc2.is_dir(), "the size cap leaves incremental alone");
    fs::remove_dir_all(&inc2).unwrap();
    fs::remove_file(deps.join("liba-0000000000000005.rlib")).unwrap();

    // Без цели — всё вытесненное; новейшие остаются.
    let s = sweep(&target, true, |_| false);
    assert_eq!(s.removed.len(), 2);
    let mut left: Vec<String> = fs::read_dir(&deps)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["liba-0000000000000003.rlib", "libb-0000000000000002.rlib"]);
    assert!(outside.is_file());

    // Профиль, чью блокировку держит «другой cargo», не трогается.
    put("libb-0000000000000009.rlib", old);
    let lock = fs::File::create(target.join("debug").join(".cargo-lock")).unwrap();
    lock.lock().unwrap();
    let s = sweep(&target, true, |_| false);
    assert!(s.removed.is_empty());
    assert_eq!(s.busy, [target.join("debug")]);
    lock.unlock().unwrap();
    assert!(deps.join("libb-0000000000000009.rlib").is_file());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn volume_names() {
    if cfg!(windows) {
        assert_eq!(volume_of(Path::new(r"\\?\D:\x\target")), r"D:\");
        assert_eq!(volume_of(Path::new(r"C:\x")), r"C:\");
        assert_eq!(plain(PathBuf::from(r"\\?\D:\x")), PathBuf::from(r"D:\x"));
        assert_eq!(plain(PathBuf::from(r"\\?\UNC\h\s")), PathBuf::from(r"\\?\UNC\h\s"));
    }
    assert!(free_space(&std::env::temp_dir()).is_some_and(|b| b > 0));
}

#[test]
fn cargo_test_can_queue_old_executables_after_releasing_the_build_lock() {
    let base = std::env::temp_dir().join(format!("xtask-queued-exe-{}", std::process::id()));
    let target = base.join("target");
    let profile = target.join("debug");
    let deps = profile.join("deps");
    fs::create_dir_all(&deps).unwrap();
    let target = fs::canonicalize(&target).unwrap();
    let lock = fs::File::create(profile.join(".cargo-lock")).unwrap();
    lock.lock().unwrap();
    lock.unlock().unwrap(); // Cargo releases this before executing its test queue.
    // Час назад — внутри окна удержания; сутки назад — за ним.
    let queued_at = SystemTime::now() - Duration::from_secs(3600);
    let old = SystemTime::now() - Duration::from_secs(86_400);
    let put = |name: &str, time: SystemTime| {
        let path = deps.join(name);
        fs::write(&path, b"artifact").unwrap();
        fs::File::options().write(true).open(path).unwrap().set_modified(time).unwrap();
    };
    let queued = [
        "queued-0000000000000001.exe",
        "queued-0000000000000001.pdb",
        "queued-0000000000000001.d",
        "libqueued-0000000000000001.rlib",
        "unix_queue-0000000000000001",
        "unix_queue-0000000000000001.d",
    ];
    for name in queued {
        put(name, queued_at);
    }
    put("stale-0000000000000001.exe", old);
    put("stale-0000000000000002.exe", SystemTime::now());
    for name in [
        "queued-0000000000000002.exe",
        "libqueued-0000000000000002.rlib",
        "unix_queue-0000000000000002",
    ] {
        put(name, SystemTime::now());
    }
    put("libreplaceable-0000000000000001.rlib", old);
    put("libreplaceable-0000000000000002.rlib", SystemTime::now());
    let swept = sweep(&target, false, |_| false);
    assert!(swept.busy.is_empty(), "the build lock alone cannot protect the test queue");
    assert_eq!(swept.retained_executables, 2);
    for name in queued {
        assert!(deps.join(name).is_file(), "queued executable unit was removed: {name}");
    }
    assert!(
        !deps.join("stale-0000000000000001.exe").exists(),
        "a superseded executable past the retention window is swept"
    );
    assert!(deps.join("stale-0000000000000002.exe").is_file());
    assert!(!deps.join("libreplaceable-0000000000000001.rlib").exists());
    assert!(deps.join("libreplaceable-0000000000000002.rlib").is_file());
    let resolved_base = fs::canonicalize(&base).unwrap();
    assert_eq!(resolved_base.join("target"), target);
    fs::remove_dir_all(resolved_base).unwrap();
}

/// TGT-1: вытесненного нет, а `target` больше предела — страж убирает
/// `incremental` свободных профилей; если и без него больше — отказ перед
/// шагом с разбивкой, а не предупреждение. Живые `deps` не трогаются.
#[test]
fn above_the_cap_without_superseded_units_drops_incremental_then_refuses() {
    let base = std::env::temp_dir().join(format!("xtask-disk-cap-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let target = base.join("target");
    let deps = target.join("debug").join("deps");
    let inc = target.join("debug").join("incremental").join("vect_db-x").join("s-1");
    fs::create_dir_all(&deps).unwrap();
    fs::create_dir_all(&inc).unwrap();
    fs::write(inc.join("dep-graph.bin"), [0u8; 1000]).unwrap();
    fs::write(deps.join("liba-0000000000000001.rlib"), [0u8; 100]).unwrap();
    let target = fs::canonicalize(&target).unwrap();
    let guard =
        |cap: u64| Guard { target: target.clone(), own: true, soft: 0, hard: 0, cap: Some(cap) };

    // Без `incremental` — в пределе: шаг идёт дальше.
    guard(500).over_cap_after_sweep(500).unwrap();
    assert!(!target.join("debug").join("incremental").join("vect_db-x").exists());
    assert!(deps.join("liba-0000000000000001.rlib").is_file());

    // Живые артефакты сами больше предела — отказ с разбивкой.
    let err = guard(50).over_cap_after_sweep(50).unwrap_err().to_string();
    assert!(err.contains("even without superseded units"), "{err}");
    assert!(err.contains("deps"), "{err}");
    assert!(deps.join("liba-0000000000000001.rlib").is_file(), "live units stay");
    let _ = fs::remove_dir_all(&base);
}
