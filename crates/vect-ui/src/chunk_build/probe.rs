use crate::line_build::code_text;
use crate::listing_doc::{CHUNK, ListingDoc};
use crate::worker::ChunkProbe;
use egui_listing::LineKind;

#[test]
#[ignore = "needs a real image: VECTRE_PROBE, VECTRE_PROBE_ADDR"]
fn probe_listing_at() {
    // `VECTRE_PROBE_STACK_MB`: стек потока пробы (запросы salsa на
    // большом образе бывают глубокими).
    let mb: usize =
        std::env::var("VECTRE_PROBE_STACK_MB").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    if mb > 0 {
        std::thread::Builder::new()
            .stack_size(mb << 20)
            .spawn(probe_body)
            .expect("probe thread")
            .join()
            .expect("probe");
    } else {
        probe_body();
    }
}

fn probe_body() {
    let (Ok(path), Ok(addr)) = (std::env::var("VECTRE_PROBE"), std::env::var("VECTRE_PROBE_ADDR"))
    else {
        return;
    };
    let addr = u64::from_str_radix(addr.trim_start_matches("0x"), 16).expect("hex address");
    let span: u64 =
        std::env::var("VECTRE_PROBE_SPAN").ok().and_then(|s| s.parse().ok()).unwrap_or(16);
    let t = std::time::Instant::now();
    let probe = ChunkProbe::open(std::path::Path::new(&path));
    eprintln!("open: {:?}", t.elapsed());
    if std::env::var("VECTRE_PROBE_LAYOUT").is_ok() {
        let t = std::time::Instant::now();
        let (sites, refs) = probe.pointer_counts();
        eprintln!(
            "relocations: {sites} pointer slots, {refs} data->data refs in {:?}",
            t.elapsed()
        );
        let t = std::time::Instant::now();
        let items = probe.layout_at(addr);
        eprintln!("layout: {} items in {:?}", items.len(), t.elapsed());
        for kind in [
            vect_db::LayoutKind::VTable,
            vect_db::LayoutKind::CompleteObjectLocator,
            vect_db::LayoutKind::TypeDescriptor,
        ] {
            for (a, k, s) in items.iter().filter(|x| x.1 == kind).take(2) {
                eprintln!("  {a:X} {k:?} {s}");
            }
        }
    }
    let mut passes = vec![("linear", false)];
    if std::env::var("VECTRE_PROBE_FULL").is_ok() {
        passes.push(("full", true));
    }
    for (name, full) in passes {
        if full {
            let t = std::time::Instant::now();
            let n = probe.finish_discovery().len();
            eprintln!("discovery: {n} functions in {:?}", t.elapsed());
            let t = std::time::Instant::now();
            let refs = probe.code_refs();
            eprintln!("data_refs: {refs} code references in {:?}", t.elapsed());
        }
        let key = ListingDoc::chunk_key(addr);
        let t = std::time::Instant::now();
        let (lines, _) = probe.chunk(key);
        eprintln!("--- {name} --- first chunk {:?}", t.elapsed());
        let i = lines.iter().position(|l| l.address.is_some_and(|a| a >= addr)).unwrap_or(0);
        for l in &lines[i.saturating_sub(4)..(i + 8).min(lines.len())] {
            let c = l.comment.as_ref().map_or(String::new(), |c| format!("  ; {}", c.text));
            eprintln!("{}:{:08X}  {}{c}", l.segment, l.address.unwrap_or(0), code_text(l));
        }
        // Соседние чанки: время и стыки.
        let t = std::time::Instant::now();
        let mut next: Option<u64> = None;
        let mut prev_tail: Vec<egui_listing::Line> = Vec::new();
        let mut worst = std::time::Duration::ZERO;
        for k in 0..span {
            let key = key + k * CHUNK;
            let c = std::time::Instant::now();
            let (lines, _) = probe.chunk(key);
            worst = worst.max(c.elapsed());
            if c.elapsed() > std::time::Duration::from_millis(20) {
                eprintln!("slow chunk {key:#x}: {:?}", c.elapsed());
            }
            let covered: Vec<(u64, u64)> = lines
                .iter()
                .filter(|l| matches!(l.kind, LineKind::Instruction | LineKind::Data))
                .filter_map(|l| Some((l.address?, l.bytes.len() as u64)))
                .collect();
            for w in covered.windows(2) {
                assert!(w[0].0 + w[0].1 <= w[1].0, "overlap inside chunk {key:#x}: {w:x?}");
            }
            if let (Some(n), Some(&(first, _))) = (next, covered.first())
                && n != first
                && lines.iter().all(|l| l.kind != LineKind::Comment || l.address != Some(n))
            {
                eprintln!(
                    "seam {key:#x}: previous chunk ended at {n:#x}, this one starts at {first:#x}"
                );
                if full {
                    eprintln!("    crossing at {key:#x}: {:x?}", probe.crossing(key));
                }
                for l in prev_tail.iter().chain(lines.iter().take(4)) {
                    eprintln!(
                        "    {:?} {:08X} {} [{}]",
                        l.kind,
                        l.address.unwrap_or(0),
                        code_text(l),
                        l.bytes.len()
                    );
                }
            }
            next = covered.last().map(|&(a, n)| a + n);
            prev_tail = lines[lines.len().saturating_sub(3)..].to_vec();
        }
        eprintln!("{span} chunks from {key:#x}: {:?} total, worst {worst:?}", t.elapsed());
        // Второй проход: запросы salsa (кадр, сигнатуры, ссылки) уже
        // посчитаны — это цена сборки чанка как такового.
        let t = std::time::Instant::now();
        let mut worst = std::time::Duration::ZERO;
        for k in 0..span {
            let c = std::time::Instant::now();
            let _ = probe.chunk(key + k * CHUNK);
            worst = worst.max(c.elapsed());
        }
        eprintln!("again (memoized): {:?} total, worst {worst:?}", t.elapsed());
    }
}
