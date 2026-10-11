//! Снимки экрана UI без окна — запуск `cargo xtask shots` (он задаёт
//! каталог и сцены). Обычный `cargo test` этот тест пропускает.
//!
//! - `VECTRE_SHOTS_OUT` — каталог PNG (обязателен);
//! - `VECTRE_SHOTS_SCENES` — имена сцен через запятую (пусто — все,
//!   список — `vect_ui::shots::SCENES`).

use std::path::{Path, PathBuf};

#[test]
#[ignore = "renders PNG files; run through `cargo xtask shots`"]
fn shots() {
    let out = PathBuf::from(std::env::var("VECTRE_SHOTS_OUT").expect("VECTRE_SHOTS_OUT is set"));
    let only: Vec<String> = std::env::var("VECTRE_SHOTS_SCENES")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
    let (written, adapter) = vect_ui::shots::run(&corpus, &out, &only).expect("the shots");
    println!("adapter: {adapter}");
    for p in written {
        println!("shot: {}", p.display());
    }
}
