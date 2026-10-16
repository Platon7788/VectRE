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

/// Спуск CFG от каждой первичной записи `.pdata`: байт тела, блоков, время;
/// спуск длиннее `VECTRE_CLM_CAP` инструкций (по умолчанию 2^22) обрывается.
#[test]
#[ignore = "measure: needs VECTRE_CLM_PATH"]
fn cfg_descent_per_pdata_root() {
    use std::cell::Cell;
    use vect_analysis::{AllReturn, recover_cfg_in};
    use vect_db::PageSource;
    use vect_db::queries::{disassembler, function_bounds, function_chunks};
    let Ok(path) = std::env::var("VECTRE_CLM_PATH") else {
        return;
    };
    let cap: usize =
        std::env::var("VECTRE_CLM_CAP").ok().and_then(|s| s.parse().ok()).unwrap_or(1 << 22);
    let file = std::fs::read(&path).unwrap();
    let (db, img) = vect_db::open_with_pdb(&file, None).unwrap();
    let image = img.parsed(&db);
    let dis = disassembler(image.bits());
    let primary: Vec<u64> = image
        .function_bounds_slice()
        .iter()
        .filter(|b| b.parent.is_none())
        .map(|b| b.start)
        .collect();
    let bounds = function_bounds(&db, img).clone();
    let chunks = function_chunks(&db, img);
    let src = PageSource::new(&db, img);
    let mut rows = Vec::new();
    let all = Instant::now();
    for start in primary {
        let limit = bounds.iter().find(|b| b.0 == start).map(|b| b.1);
        let checks = Cell::new(0usize);
        let stop = || {
            checks.set(checks.get() + 1);
            checks.get() * 4096 >= cap
        };
        let t = Instant::now();
        let g = recover_cfg_in(&src, &dis, start, chunks.extent(start, limit), &AllReturn, &stop);
        let ms = t.elapsed().as_secs_f64() * 1e3;
        let (bytes, blocks) = g
            .as_ref()
            .map_or((0, 0), |g| (g.blocks().map(|(_, b)| b.end - b.start).sum::<u64>(), g.len()));
        let section = image
            .sections()
            .iter()
            .find(|s| s.contains(start))
            .map_or(String::from("?"), |s| s.name.clone());
        rows.push((checks.get() * 4096, bytes, blocks, ms, start, section, g.is_none()));
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    let total_ms: f64 = rows.iter().map(|r| r.3).sum();
    eprintln!(
        "roots {}, total {:.1} s (wall {:.1} s)",
        rows.len(),
        total_ms / 1e3,
        all.elapsed().as_secs_f64()
    );
    for r in rows.iter().take(40) {
        eprintln!(
            "  {:#x} {:<8} insns>={:<9} bytes {:<9} blocks {:<7} {:>9.1} ms{}",
            r.4,
            r.5,
            r.0,
            r.1,
            r.2,
            r.3,
            if r.6 { " CUT" } else { "" }
        );
    }
    let mut by_sec: std::collections::BTreeMap<&str, (usize, u64, f64)> = Default::default();
    for r in &rows {
        let e = by_sec.entry(&r.5).or_default();
        e.0 += 1;
        e.1 += r.1;
        e.2 += r.3;
    }
    for (s, (n, b, ms)) in by_sec {
        eprintln!("section {s}: roots {n}, Σbytes {b}, Σ {:.1} s", ms / 1e3);
    }
}

/// Путь от корня `VECTRE_CLM_ROOT` (hex) без предела: первые блоки в
/// порядке обхода в ширину с их инструкциями.
#[test]
#[ignore = "measure: needs VECTRE_CLM_PATH and VECTRE_CLM_ROOT"]
fn cfg_path_of_one_root() {
    use vect_analysis::{AllReturn, recover_cfg_in};
    use vect_db::PageSource;
    use vect_db::queries::{disassembler, function_chunks};
    let (Ok(path), Ok(root)) = (std::env::var("VECTRE_CLM_PATH"), std::env::var("VECTRE_CLM_ROOT"))
    else {
        return;
    };
    let root = u64::from_str_radix(root.trim_start_matches("0x"), 16).unwrap();
    let file = std::fs::read(&path).unwrap();
    let (db, img) = vect_db::open_with_pdb(&file, None).unwrap();
    let dis = disassembler(img.parsed(&db).bits());
    let src = PageSource::new(&db, img);
    let g = recover_cfg_in(
        &src,
        &dis,
        root,
        function_chunks(&db, img).extent(root, None),
        &AllReturn,
        &|| false,
    )
    .unwrap();
    let mut seen = std::collections::HashSet::new();
    let mut q = std::collections::VecDeque::from([g.entry().unwrap()]);
    let mut shown = 0;
    while let Some(id) = q.pop_front() {
        if !seen.insert(id) || shown > 25 {
            continue;
        }
        shown += 1;
        let b = g.block(id);
        let bytes = vect_analysis::CodeSource::bytes_at(&src, b.start, (b.end - b.start) as usize)
            .unwrap_or_default();
        let mut text = Vec::new();
        let mut at = 0usize;
        while at < bytes.len() {
            let d = dis.decode_at(&bytes[at..], b.start + at as u64);
            text.push(format!("{:#x} len {} {:?} {:x?}", d.addr, d.len, d.flow, d.target));
            at += d.len.max(1) as usize;
        }
        let succ: Vec<String> =
            b.succs.iter().map(|s| format!("{:#x}", g.block(*s).start)).collect();
        eprintln!(
            "{:#x}..{:#x} -> [{}]\n    {}",
            b.start,
            b.end,
            succ.join(", "),
            text.join("\n    ")
        );
        q.extend(b.succs.iter().copied());
    }
}
