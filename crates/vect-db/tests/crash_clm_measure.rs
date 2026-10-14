//! CRASH-CLM: per-query timings of the GUI's `Job::ImageFacts` step on one
//! image (`VECTRE_CLM_PATH`), on a thread with the analysis stack.
//! `cargo test --release -p vect-db --test crash_clm_measure -- --ignored --nocapture`

use std::time::Instant;

use vect_db::queries::{functions, noreturn_functions};

#[test]
#[ignore = "measure: needs VECTRE_CLM_PATH"]
fn image_facts_steps() {
    let Ok(path) = std::env::var("VECTRE_CLM_PATH") else {
        return;
    };
    std::thread::Builder::new()
        .stack_size(vect_db::ANALYSIS_STACK)
        .spawn(move || {
            let file = std::fs::read(&path).unwrap();
            let (db, img) = vect_db::open_with_pdb(&file, None).unwrap();
            let t = Instant::now();
            let n = functions(&db, img).len();
            eprintln!("functions {n}: {:.1} s", t.elapsed().as_secs_f64());
            let t = Instant::now();
            let n = noreturn_functions(&db, img).len();
            eprintln!("noreturn {n}: {:.1} s", t.elapsed().as_secs_f64());
            let t = Instant::now();
            let _ = vect_db::call_graph(&db, img);
            eprintln!("call_graph: {:.1} s", t.elapsed().as_secs_f64());
            let t = Instant::now();
            let _ = vect_db::data_refs(&db, img);
            eprintln!("data_refs: {:.1} s", t.elapsed().as_secs_f64());
            let t = Instant::now();
            let n = vect_db::region_plausibility(&db, img).len();
            eprintln!("plausibility {n}: {:.1} s", t.elapsed().as_secs_f64());
        })
        .unwrap()
        .join()
        .unwrap();
}
