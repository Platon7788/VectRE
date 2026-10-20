//! Замер переоткрытия (CAS-1b, R39 rdex): `cargo xtask measure reopen_measure`.
//! Без порогов (порог ≤ 1 с — у `cache_gate`). На каждый образ — три
//! отдельных процесса: `bare` (без кэша), `fill` (кэш пустой, пишет) и
//! `warm` (кэш полон); ОС-кэш файлов тёплый у всех трёх.
//!
//! Круги до нашего «первого экрана» (как `cache_gate::first_screen`:
//! открытие образа и базы — `open_pe` у rdex, функции, имена, `noreturn`,
//! листинг у входа и заголовки 256 функций), затем — отдельно — границы
//! rdex `function_map`, `rdex_names` и семена образа (таблицы указателей).
//! Без кэша первый экран их уже посчитал (≈ 0); с полным кэшем — это то,
//! что первый экран пропустил. Плюс пик частной памяти процесса.
//!
//! Образы — `VECTRE_REOPEN_IMAGES` (через `;`), иначе mshtml, shell32,
//! combase и `Engine.dll` (AdenLand).

use std::path::{Path, PathBuf};
use std::time::Instant;

use vect_db::{
    ANALYSIS_STACK, CacheState, cache_status, enable_cache, flush_cache, open_cache,
    open_path_with_sidecar,
};
use vect_perf::{CpuSource, PhaseMeter};

const IMAGES: &str = r"C:\Windows\System32\mshtml.dll;C:\Windows\System32\shell32.dll;C:\Windows\System32\combase.dll;D:\Dll_DUMP\AdenLand\L2.bin_dump_11-10-2026_19_41_25\Engine.dll";
const TEST: &str = "reopen_at_rdex_boundaries_and_to_the_first_screen";
const CHILD: &str = "VECTRE_REOPEN_CHILD";
const CHILD_IMAGE: &str = "VECTRE_REOPEN_IMAGE";
const CHILD_ROOT: &str = "VECTRE_REOPEN_ROOT";

fn child(image: &Path, root: &Path, role: &str) {
    let total = PhaseMeter::start(CpuSource::Process);
    let mut laps: Vec<(&str, f64)> = Vec::new();
    let mut at = Instant::now();
    let mut lap = |what: &'static str, at: &mut Instant| {
        laps.push((what, at.elapsed().as_secs_f64()));
        *at = Instant::now();
    };
    let id = vect_project::hash_file(image).expect("the sample identity");
    lap("identity", &mut at);
    let (mut db, img) =
        open_path_with_sidecar(image, &vect_image::Cancel::none()).expect("the image opens");
    db.set_telemetry(false);
    if role != "bare" {
        let c = open_cache(root, None).expect("the cache root");
        assert_eq!(enable_cache(&mut db, img, c, id), CacheState::On);
    }
    lap("open_pe", &mut at);
    let found = vect_db::queries::functions(&db, img).clone();
    lap("functions", &mut at);
    let _names = vect_db::plain_function_names(&db, img, &found);
    lap("names", &mut at);
    let _ = vect_db::queries::noreturn_functions(&db, img);
    lap("noreturn", &mut at);
    let entry = img.parsed(&db).entry_point().or(found.first().copied());
    if let Some(e) = entry.filter(|e| found.binary_search(e).is_ok()) {
        let _ = vect_db::listing(&db, img, vect_db::queries::Function::new(&db, e));
    }
    for &f in found.iter().take(256) {
        let _ = vect_db::frame_facts(&db, img, vect_db::queries::Function::new(&db, f));
    }
    lap("listing", &mut at);
    let screen: f64 = laps.iter().skip(1).map(|(_, s)| s).sum();
    // Границы rdex отдельно — после первого экрана, чтобы не менять его путь.
    let t = Instant::now();
    let _ = vect_db::function_map(&db, img);
    let fmap = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let _ = vect_db::rdex_names(&db, img);
    let rnames = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let _ = img.parsed(&db).seed_entries().len();
    let seeds = t.elapsed().as_secs_f64();
    let computed: u64 = cache_status(&db).products.iter().map(|p| p.computed).sum();
    flush_cache(&db);
    let m = total.finish();
    let name = image.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let laps: Vec<String> = laps.iter().map(|(w, s)| format!("{w} {s:.3}")).collect();
    println!(
        "REOPEN {name:<12} {role:<4} screen {screen:.3} s | {} | after: function_map {fmap:.3} \
         rdex_names {rnames:.3} seeds {seeds:.3} | {} functions, computed {computed}, peak private {} MiB",
        laps.join(", "),
        found.len(),
        m.peak_private.unwrap_or(0) >> 20
    );
}

#[test]
#[ignore = "measurement: cargo xtask measure reopen_measure"]
fn reopen_at_rdex_boundaries_and_to_the_first_screen() {
    if let Ok(role) = std::env::var(CHILD) {
        let image = PathBuf::from(std::env::var_os(CHILD_IMAGE).unwrap());
        let root = PathBuf::from(std::env::var_os(CHILD_ROOT).unwrap());
        std::thread::Builder::new()
            .stack_size(ANALYSIS_STACK)
            .spawn(move || child(&image, &root, &role))
            .expect("a thread")
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p));
        return;
    }
    let list = std::env::var("VECTRE_REOPEN_IMAGES").unwrap_or_else(|_| IMAGES.into());
    for image in list.split(';').filter(|p| !p.is_empty()) {
        if !vect_image::test_input::present(image) {
            continue;
        }
        let root = std::env::temp_dir().join("vect-reopen-measure").join(format!(
            "{}-{:x}",
            std::process::id(),
            vect_cas::now_nanos()
        ));
        std::fs::create_dir_all(&root).expect("a scratch dir");
        for role in ["bare", "fill", "warm"] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1", "--ignored"])
                .env(CHILD, role)
                .env(CHILD_IMAGE, image)
                .env(CHILD_ROOT, &root)
                .status()
                .expect("a child test process");
            assert!(status.success(), "{image} {role}: {status}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
