//! Замер MEM-1a (приёмка, дизайн 2026-10-05 §2.4): образ с протектором
//! (ключ `VECTRE_HOSTILE_IMAGE`, `vect_image::test_input::local_input`; у
//! владельца — L2Reborn `L2.exe`, секции `.smrt0/.smrt2`) — как его
//! открывает пользователь в GUI: бросить файл, первый экран листинга (у
//! входа), автоанализ (снимки), затем прогрев сигнатур — и пик частных
//! байт процесса, время до каждой вехи. До MEM-1a GUI падал от одного
//! заголовка листинга (рекурсия `signature` по компоненте в 16 569 функций,
//! +3 ГБ/с до 117 ГБ).
//!
//! App без окна (`vect_ui::harness`), не `vect-ui.exe`: единственный
//! экземпляр GUI владельца не трогается; если он запущен, замер всё равно не
//! идёт — две тяжёлые копии анализа одного образа машине не нужны.
//!
//! Образ копируется во временный каталог (ключ `VECTRE_HOSTILE_TMP`, без
//! него — `mem1a` во временном каталоге процесса) и удаляется после: файлы
//! владельца не трогаются.
//!
//! Порогов нет — таблица: `cargo xtask measure gui_hostile` (release).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use vect_ui::harness::{GuiHarness, HarnessOptions};

const LIMIT: Duration = Duration::from_secs(60 * 60);

fn private_bytes() -> u64 {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, get_current_pid};
    let Ok(pid) = get_current_pid() else { return 0 };
    let Ok(mut s) = System::new() else { return 0 };
    s.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    s.process(pid).map_or(0, sysinfo::Process::virtual_memory)
}

fn gui_running() -> bool {
    let Ok(mut s) = sysinfo::System::new() else { return false };
    s.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    s.processes().values().any(|p| p.name().eq_ignore_ascii_case("vect-ui.exe"))
}

#[test]
#[ignore = "measurement: cargo xtask measure gui_hostile"]
fn hostile_image_opens_lists_and_warms_in_the_gui() {
    let Some(source) =
        vect_image::test_input::local_input_or_missing("VECTRE_HOSTILE_IMAGE", "protected image")
    else {
        return;
    };
    let source = PathBuf::from(source);
    if !source.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", source.display()));
        return;
    }
    if gui_running() {
        println!("vect-ui.exe is running — the measure does not run next to the owner's GUI");
        return;
    }
    let dir = vect_image::test_input::local_input("VECTRE_HOSTILE_TMP")
        .map_or_else(|| std::env::temp_dir().join("mem1a"), PathBuf::from);
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    let path = dir.join(source.file_name().expect("a file name"));
    std::fs::copy(&source, &path).expect("a scratch copy of the image");

    // Пик частных байт — фоновым опросом раз в 200 мс.
    let peak = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (peak, stop) = (Arc::clone(&peak), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                peak.fetch_max(private_bytes(), Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(200));
            }
        })
    };
    let mib = |b: u64| b >> 20;
    let base = private_bytes();
    let t = Instant::now();
    // С хостом MCP: вкладка «готова» для харнесса, когда её видит и агент.
    let h = GuiHarness::start_with(HarnessOptions::default());
    h.open(&path);
    let tab = h.wait_tab(Path::new(&path), LIMIT).expect("discovery");
    let discovery = t.elapsed();
    println!(
        "discovery: {:.1} s, peak {} MiB",
        discovery.as_secs_f64(),
        mib(peak.load(Ordering::Relaxed))
    );
    let entry = vect_image::Image::open_path(&path)
        .expect("the image")
        .entry_point()
        .expect("an entry point");
    let lap = Instant::now();
    assert!(h.wait_listing_chunk(tab.image_id, entry, LIMIT), "the first listing screen");
    println!(
        "first listing screen (entry {entry:#x}): {:.2} s, peak {} MiB",
        lap.elapsed().as_secs_f64(),
        mib(peak.load(Ordering::Relaxed))
    );
    // MEM-1b: первый экран — до фактов образа (`worker::facts`); полный
    // (сигнатуры, перекрёстки) — когда они готовы.
    assert!(h.wait_full_listing_chunk(tab.image_id, entry, LIMIT), "the full listing screen");
    println!(
        "full listing screen (image facts): {:.1} s after discovery, peak {} MiB",
        lap.elapsed().as_secs_f64(),
        mib(peak.load(Ordering::Relaxed))
    );
    let lap = Instant::now();
    h.start_autoanalysis(tab.image_id);
    let mut snapshots_done: Option<Duration> = None;
    loop {
        let (aa, warm, (done, total)) = h.analysis_busy(tab.image_id);
        if !aa && snapshots_done.is_none() {
            snapshots_done = Some(lap.elapsed());
            println!(
                "autoanalysis snapshots ({done} / {total}): {:.1} s, peak {} MiB",
                lap.elapsed().as_secs_f64(),
                mib(peak.load(Ordering::Relaxed))
            );
        }
        if !aa && !warm {
            break;
        }
        assert!(lap.elapsed() < LIMIT, "autoanalysis + warm-up longer than {LIMIT:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
    let total = lap.elapsed();
    println!(
        "signature warm-up: {:.1} s (autoanalysis + warm-up {:.1} s)",
        (total - snapshots_done.unwrap_or_default()).as_secs_f64(),
        total.as_secs_f64()
    );
    // Листинг после прогрева: тот же экран с полными сигнатурами.
    assert!(h.wait_listing_chunk(tab.image_id, entry, LIMIT), "the listing after warm-up");
    assert!(h.shutdown());
    stop.store(true, Ordering::Relaxed);
    let _ = sampler.join();
    let _ = std::fs::remove_file(&path);
    println!(
        "MEASURE {}: before {} MiB, peak {} MiB, total {:.1} s",
        source.display(),
        mib(base),
        mib(peak.load(Ordering::Relaxed)),
        t.elapsed().as_secs_f64()
    );
}
