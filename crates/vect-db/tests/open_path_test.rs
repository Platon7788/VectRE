//! `open_path` и `open(bytes)` — одна и та же база: тот же образ, те же
//! функции. Путь нужен дампам (rdex отображает файл); PE через путь — это
//! `fs::read` внутри, и результат обязан совпасть с чтением снаружи.

mod common;

use std::path::Path;

use vect_db::queries::functions;

#[test]
fn open_path_agrees_with_open_bytes_on_a_corpus_exe() {
    let exe = common::corpus::corpus_dir().join("build").join("cond-x64-Od.exe");
    let file = std::fs::read(&exe).expect("corpus exe is built");
    let (db_bytes, img_bytes) = vect_db::open(&file).expect("valid PE");
    let (db_path, img_path) = vect_db::open_path(&exe).expect("valid PE by path");

    assert_eq!(img_bytes.parsed(&db_bytes).base(), img_path.parsed(&db_path).base());
    assert_eq!(img_bytes.parsed(&db_bytes).bits(), img_path.parsed(&db_path).bits());
    // `functions` отдаёт `Vec<u64>` — адреса входов, отсортированные.
    assert_eq!(functions(&db_bytes, img_bytes), functions(&db_path, img_path));
    assert!(
        img_path.parsed(&db_path).diagnostics().is_empty(),
        "{:?}",
        img_path.parsed(&db_path).diagnostics()
    );
}

#[test]
fn open_path_names_a_missing_file() {
    let err = match vect_db::open_path(Path::new("no-such-vect-db-open-path.exe")) {
        Ok(_) => panic!("a missing file cannot open"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("no-such-vect-db-open-path.exe"), "{err}");
}
