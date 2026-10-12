//! FIX-RN: `rename` по адресу, который `function` / `disasm` разбирают, но
//! обход функций не нашёл (переходник из vtable, блок внутри функции). Прежде
//! ответ был голым «is not a function», и агент не знал, что делать, а
//! `function` по тому же адресу отвечал как о функции. Теперь `function`
//! говорит `found: false`, а отказ `rename` называет функцию, внутри которой
//! адрес, и путь: `make_function`, затем `rename`.

mod common;

use std::path::{Path, PathBuf};

use common::{call, open, start, text};
use vect_db::queries::{Function, cfg, functions};
use vect_project::Project;

fn corpus(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name)
}

struct Guard(PathBuf);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_of_a_code_address_that_is_not_a_found_function_says_what_to_do() {
    let exe = corpus("calls-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    // Начало блока внутри найденной функции — код, но не функция.
    let (db, img) = vect_db::open_path(&exe).expect("open");
    let found = functions(&db, img).clone();
    let (owner, inner) = found
        .iter()
        .find_map(|&f| {
            let graph = cfg(&db, img, Function::new(&db, f));
            let inner = graph.blocks().map(|(_, b)| b.start).find(|&s| s != f)?;
            found.binary_search(&inner).is_err().then_some((f, inner))
        })
        .expect("an inner block");
    drop(db);

    let vectre =
        std::env::temp_dir().join(format!("vect-mcp-fixrn-{}-target.vectre", std::process::id()));
    let _ = std::fs::remove_file(&vectre);
    let _g = Guard(vectre.clone());
    Project::create(&vectre).unwrap().add_image(&exe, None).unwrap();
    let live = start().await;
    call(&live, "project_open", serde_json::json!({ "path": vectre.display().to_string() })).await;
    let image = open(&live, &exe.display().to_string()).await;

    // `function` разбирает адрес, но говорит, что это не найденная функция.
    let f = call(&live, "function", serde_json::json!({ "image": image, "addr": inner })).await;
    assert_eq!(f.structured_content.clone().unwrap()["found"], false, "{}", text(&f));
    assert!(text(&f).contains("not a found function"), "{}", text(&f));
    let f = call(&live, "function", serde_json::json!({ "image": image, "addr": owner })).await;
    assert_eq!(f.structured_content.clone().unwrap()["found"], true, "{}", text(&f));

    // Отказ `rename` называет функцию, внутри которой адрес, и путь.
    let args = serde_json::json!({ "image": image, "addr": inner, "name": "inner_label" });
    let r = call(&live, "rename", args.clone()).await;
    assert_eq!(r.is_error, Some(true), "{}", text(&r));
    let why = text(&r);
    assert!(why.contains("is not a function start"), "{why}");
    assert!(why.contains(&format!("inside {owner:#x}")), "{why}");
    assert!(why.contains("make_function"), "{why}");

    // Путь из отказа работает: `make_function`, затем `rename`.
    let m =
        call(&live, "make_function", serde_json::json!({ "image": image, "addr": inner })).await;
    assert_ne!(m.is_error, Some(true), "{}", text(&m));
    let r = call(&live, "rename", args).await;
    assert_ne!(r.is_error, Some(true), "{}", text(&r));
    let f = call(&live, "function", serde_json::json!({ "image": image, "addr": inner })).await;
    let out = f.structured_content.clone().unwrap();
    assert_eq!(out["name"], "inner_label", "{}", text(&f));
    assert_eq!(out["found"], true, "{}", text(&f));
}
