//! Замер цены сводок (CS-1, CS-2; `#[ignore]`, release): `local_facts` и
//! полная `summary` всех функций одного образа без кэша, три прогона.
//!
//! Образ — ключ `VECTRE_SUMMARY_IMAGE` (`vect_image::test_input::local_input`);
//! у владельца — `Engine.dll` дампа AdenLand.
//!
//! ```text
//! cargo test -p vect-db --release --test summary_measure -- --ignored --nocapture
//! ```

use std::time::Instant;

use vect_db::queries::{Function, functions};

#[test]
#[ignore = "замер: образ вне корпуса, release"]
fn time_local_facts_and_summaries() {
    let Some(path) =
        vect_image::test_input::local_input_or_missing("VECTRE_SUMMARY_IMAGE", "image to measure")
    else {
        return;
    };
    let Ok(file) = std::fs::read(&path) else {
        eprintln!("нет образа {path}");
        return;
    };
    for round in 0..3 {
        let (db, img) = vect_db::open(&file).unwrap();
        let found = functions(&db, img).clone();
        for &e in &found {
            let _ = vect_db::queries::cfg(&db, img, Function::new(&db, e));
        }
        let t = Instant::now();
        for &e in &found {
            let _ = vect_db::local_facts(&db, img, Function::new(&db, e));
        }
        let local = t.elapsed();
        let t = Instant::now();
        let mut done = 0usize;
        for &e in &found {
            done += usize::from(vect_db::summary(&db, img, Function::new(&db, e)).done);
        }
        let full = t.elapsed();
        eprintln!(
            "прогон {round}: функций {}, local_facts {:.2} с, summary {:.3} с (done {done})",
            found.len(),
            local.as_secs_f64(),
            full.as_secs_f64()
        );
    }
}
