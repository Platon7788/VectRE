//! Замер: параллельный пул против последовательного (`--ignored`).

use super::*;

/// D1 бенч (opt-in, `--ignored --nocapture`): пул реально считает
/// параллельно.
///
/// Как запускать (release; иначе snapshot слишком дёшев, ratio теряется):
/// `cargo test -p vect-ui --release parallel_pool_speedup_bench -- --ignored --nocapture`.
///
/// Как замеряется. Салса меморизует результаты, поэтому serial и parallel
/// должны стартовать с **изолированных** DB — иначе второй замер станет
/// lookup'ом первого. Открываем `lua-x64-O2.exe` дважды: свой `Worker` и
/// свой DB для каждого замера. Берём 16 адресов функций (одинаковый набор)
/// и считаем full-snapshots — сначала serially через `snapshot_of` на
/// клоне слота (модель поведения до D1: мьютекс держался на весь запрос,
/// воркеры сериализовались), потом теми же 16 job'ами через пул
/// `available_parallelism.clamp(2, 8)`. Full-snapshots (не light), потому
/// что они дороже — параллельный выигрыш виден.
///
/// Ratio ≈ min(16, workers). Ниже — где-то ещё сидит сериализация или
/// работы недостаточно, чтобы окупить оверхед канала.
///
/// Тест не ворота: числа зависят от машины, порог — 1.5×, что заведомо
/// достижимо при ≥2 воркерах.
#[test]
#[ignore = "release bench; run explicitly: cargo test --release -- --ignored parallel_pool_speedup_bench --nocapture"]
fn parallel_pool_speedup_bench() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/lua-x64-O2.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let pdb = path.with_extension("pdb");
    let pdb = pdb.is_file().then_some(pdb);
    const JOBS: usize = 16;

    // Общий набор адресов — берём из первого воркера, чтобы обе стороны
    // считали одно и то же (одинаковая работа при cold-cache).
    let worker_sample = Worker::spawn(|| {});
    worker_sample.send(Job::LoadFunctions {
        image_id: SCRATCH_IMAGE_ID,
        path: path.clone(),
        pdb: pdb.clone(),
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    let Msg::Functions { rows, .. } =
        recv_until(&worker_sample, |m| matches!(m, Msg::Functions { .. })).expect("functions")
    else {
        panic!("Functions");
    };
    assert!(rows.len() >= JOBS, "corpus has enough functions: {}", rows.len());
    let sample: Vec<(u64, u64)> = rows.iter().take(JOBS).map(|r| (r.addr, r.rva)).collect();
    let names: Arc<BTreeMap<u64, String>> =
        Arc::new(rows.iter().map(|r| (r.addr, r.name.clone())).collect());
    drop(worker_sample); // не смешиваем его DB с замерами ниже.

    // Serial baseline: свежий DB, ни одного посчитанного запроса. Клон
    // слота один раз, `snapshot_of` без пула — модель поведения до D1
    // (мьютекс держался на весь запрос → воркеры сериализовались).
    // Full snapshot (`light=false`): decompile + структура + сигнатуры.
    let slot = open_slot(&path, pdb.as_deref(), std::sync::Arc::from(Vec::<u64>::new()))
        .expect("open serial slot");
    let serial_start = Instant::now();
    for (addr, _) in &sample {
        let mut report = |_p: AnalysisPhase, _f: Option<f32>, _d: String| {};
        let out = snapshot_of(
            &slot,
            *addr,
            None,
            None,
            /* light */ false,
            &names,
            Default::default(),
            /* frame_names */ false,
            &mut report,
        );
        assert!(out.is_ok(), "serial snapshot failed at 0x{:X}: {:?}", addr, out.err());
    }
    let serial = serial_start.elapsed();
    drop(slot);

    // Parallel: свежий Worker → свежий DB, кэши холодные (те же 16
    // адресов, та же работа). wall-time от «отослали первый» до
    // «получили последний».
    let worker_parallel = Worker::spawn(|| {});
    worker_parallel.send(Job::LoadFunctions {
        image_id: SCRATCH_IMAGE_ID,
        path: path.clone(),
        pdb: pdb.clone(),
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    // LoadFunctions прогревает discovery, но не сигнатуры/декомпайл —
    // ровно то же, что до D1 делал первый LoadFunctions в UI.
    let _ = recv_until(&worker_parallel, |m| matches!(m, Msg::Functions { .. }))
        .expect("parallel LoadFunctions");
    let parallel_start = Instant::now();
    for (addr, rva) in &sample {
        worker_parallel.send(Job::Snapshot {
            image_id: SCRATCH_IMAGE_ID,
            addr: *addr,
            rva: *rva,
            names: Arc::clone(&names),
            display: vect_db::NameDisplay::default(),
            frame_names: false,
            prev_addr: None,
            next_addr: None,
            light: false,
            background: false,
            generation: 0,
            open_gen: 0,
            names_version: 0,
        });
    }
    let mut done = 0;
    while done < sample.len() {
        match recv_until(&worker_parallel, |m| {
            matches!(m, Msg::Snapshot { .. } | Msg::Failed { .. } | Msg::Superseded { .. })
        }) {
            Some(Msg::Snapshot { .. }) | Some(Msg::Superseded { .. }) => done += 1,
            Some(Msg::Failed { err, .. }) => panic!("parallel snapshot failed: {err}"),
            Some(_) => unreachable!(),
            None => panic!("parallel timed out at {done}/{}", sample.len()),
        }
    }
    let parallel = parallel_start.elapsed();

    let ratio = serial.as_secs_f64() / parallel.as_secs_f64();
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(2, 8);
    eprintln!("=== D1 parallel-pool bench ({JOBS} full snapshots, {workers} workers) ===");
    eprintln!("serial   : {serial:?}");
    eprintln!("parallel : {parallel:?}");
    eprintln!("speedup  : {ratio:.2}x  (upper bound {})", workers.min(JOBS));
    assert!(
        ratio >= 1.5,
        "pool did not show parallel speedup: serial={serial:?}, parallel={parallel:?}, ratio={ratio:.2}"
    );
}
