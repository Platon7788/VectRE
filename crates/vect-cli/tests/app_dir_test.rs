//! APPDIR-1: крошки сторожа живут в каталоге приложения (`VECTRE_APP_DIR`),
//! а не всегда в `%LOCALAPPDATA%\VectRE`. Раньше `vectre`, запущенный тестом
//! со своим `VECTRE_APP_DIR`, всё равно читал крошки пользователя, печатал
//! чужой «прошлый запуск кончился посреди …» в stderr и удалял их.
//!
//! Крошка мёртвого процесса сажается в «профиль пользователя»
//! (`LOCALAPPDATA` ребёнка = B, крошка в `B\VectRE\crumbs`); `vectre` с
//! `VECTRE_APP_DIR` = A её не видит и не трогает (до APPDIR-1 — видел и
//! удалял), а `vectre` с каталогом приложения, где она лежит, сообщает о ней
//! и убирает.

#![cfg(windows)]

use std::path::Path;

use vect_perf::app_dir::{APP_DIR_ENV, for_tests};

/// pid вне диапазона Windows — процесс заведомо мёртв.
const DEAD_PID: &str = "4000000001";
const CRUMB_LINE: &str = "the previous run of planted.exe (pid 4000000001) ended while computing";

fn plant(crumbs: &Path) -> std::path::PathBuf {
    std::fs::create_dir_all(crumbs).unwrap();
    let file = crumbs.join(DEAD_PID);
    std::fs::write(
        &file,
        format!(
            "exe=planted.exe\npid={DEAD_PID}\ncreated=1\nused=1073741824\n\
             ceiling=4294967296\nroot=vectre ssa planted.exe\n"
        ),
    )
    .unwrap();
    file
}

/// `vectre functions Cargo.toml` (не PE: команда кончается сразу, сторож
/// уже поставлен и крошки собраны) с каталогом приложения `app` и
/// `LOCALAPPDATA` = `local`.
fn vectre_stderr(app: &Path, local: &Path) -> String {
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_vectre"))
        .args(["functions", manifest])
        .env(APP_DIR_ENV, app)
        .env("LOCALAPPDATA", local)
        .output()
        .unwrap();
    assert!(!out.status.success(), "Cargo.toml is not a PE");
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn an_app_dir_override_neither_reports_nor_harvests_the_users_crumb() {
    let local = for_tests();
    let crumb = plant(&local.join("VectRE").join("crumbs"));
    let app = for_tests();
    let stderr = vectre_stderr(&app, &local);
    assert!(!stderr.contains("previous run"), "{stderr}");
    assert!(crumb.exists(), "the user's crumb is not harvested by an isolated run");
    let _ = std::fs::remove_dir_all(local);
    let _ = std::fs::remove_dir_all(app);
}

#[test]
fn the_same_app_dir_reports_the_crumb_once_and_harvests_it() {
    let app = for_tests();
    let local = for_tests();
    let crumb = plant(&app.join("crumbs"));
    let stderr = vectre_stderr(&app, &local);
    assert!(stderr.contains(CRUMB_LINE), "{stderr}");
    assert!(stderr.contains("vectre ssa planted.exe"), "{stderr}");
    assert!(!crumb.exists(), "a reported crumb is removed");
    let again = vectre_stderr(&app, &local);
    assert!(!again.contains("previous run"), "reported once: {again}");
    let _ = std::fs::remove_dir_all(app);
    let _ = std::fs::remove_dir_all(local);
}
