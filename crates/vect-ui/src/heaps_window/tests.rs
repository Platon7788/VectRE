use std::sync::Arc;
use std::time::{Duration, Instant};

use egui_vtable::TableRowCtx;
use rdex::facts::{BlockState, HeapPlace};

use super::blocks::{
    BlockCtx, BlockIx, COL_ADDR, COL_SIZE, COL_STATE, COL_USER, COL_WHERE, compute_order,
};
use egui_vtree::TreeNodeCtx;

use super::blocks::StateFilter;
use super::tree::{HeapNode, TreeCtx};
use super::*;
use crate::i18n::Locale;

const BASE: u64 = 0x7FF6_1000_0000;

fn sample() -> Arc<DumpHeaps> {
    Arc::new(super::synthetic::heaps(BASE, 30))
}

fn order(f: &BlockFilter, sort: Option<(usize, bool)>) -> Vec<u32> {
    let d = sample();
    compute_order(&d.heaps[0], f, sort, &|| false).expect("not cancelled")
}

#[test]
fn totals_count_blocks_bytes_and_every_refusal() {
    let d = sample();
    let t = Totals::of(&d);
    assert_eq!(t.heaps, 2);
    assert_eq!(t.blocks, 30);
    // Мир (32 бит) и куча, найденная сканом: оба отказа — в счёте.
    assert_eq!(t.refusals, 2);
    let busy: u64 = d.heaps[0]
        .blocks
        .iter()
        .filter(|b| b.state == BlockState::Busy)
        .map(|b| b.user_size.unwrap())
        .sum();
    assert_eq!(t.busy_bytes, busy);
    let free = d.heaps[0].blocks.iter().filter(|b| b.state == BlockState::Free).count() as u64;
    assert_eq!(t.free_bytes, free * 0x40);
}

#[test]
fn the_filter_keeps_state_size_crt_and_text() {
    let busy = BlockFilter { state: StateFilter::Busy, ..BlockFilter::default() };
    let d = sample();
    let shown = order(&busy, None);
    assert!(!shown.is_empty());
    assert!(shown.iter().all(|&i| d.heaps[0].blocks[i as usize].state == BlockState::Busy));
    let internal =
        order(&BlockFilter { state: StateFilter::Internal, ..BlockFilter::default() }, None);
    assert_eq!(internal, [6, 13, 20, 27]);
    assert!(order(&BlockFilter { min_size: 0x41, ..BlockFilter::default() }, None).is_empty());
    let crt = order(&BlockFilter { crt_only: true, ..BlockFilter::default() }, None);
    assert!(!crt.is_empty());
    assert!(
        crt.iter().all(|&i| d.heaps[0].crt_debug_block(&d.heaps[0].blocks[i as usize]).is_some())
    );
    // Адрес блока или польз. адрес — по hex, с `0x` и без.
    let addr = format!("0x{:x}", d.heaps[0].blocks[4].address);
    assert_eq!(order(&BlockFilter { text: addr, ..BlockFilter::default() }, None), [4]);
    let words = order(&BlockFilter { text: "LFH_BITMAP".into(), ..BlockFilter::default() }, None);
    assert_eq!(words.len(), 15, "the proof word matches, ignoring case");
}

#[test]
fn sorting_is_external_and_stable() {
    let by_addr_desc = order(&BlockFilter::default(), Some((COL_ADDR, false)));
    assert_eq!(by_addr_desc.first(), Some(&29));
    let by_state = order(&BlockFilter::default(), Some((COL_STATE, true)));
    let d = sample();
    let first_free =
        by_state.iter().position(|&i| d.heaps[0].blocks[i as usize].state == BlockState::Free);
    assert!(
        by_state[..first_free.unwrap()]
            .iter()
            .all(|&i| d.heaps[0].blocks[i as usize].state == BlockState::Busy)
    );
    let by_user = order(&BlockFilter::default(), Some((COL_USER, true)));
    assert_eq!(d.heaps[0].blocks[by_user[0] as usize].user_size, None, "no user range first");
    assert_eq!(order(&BlockFilter::default(), Some((COL_SIZE, true))).len(), 30);
    assert_eq!(order(&BlockFilter::default(), Some((COL_WHERE, true))).len(), 30);
}

#[test]
fn cells_speak_the_interface_language_and_rdex_words() {
    let d = sample();
    let cx = BlockCtx { heap: &d.heaps[0], bits: 64, loc: Locale::Ru };
    let mut out = String::new();
    BlockIx(0).cell(&cx, COL_STATE, &mut out);
    assert_eq!(out, "занят");
    BlockIx(6).cell(&cx, COL_STATE, &mut out);
    assert_eq!(out, "внутренний (allocator)");
    BlockIx(6).cell(&cx, COL_USER, &mut out);
    assert_eq!(out, "—", "no user range is a dash, not a guess");
    BlockIx(0).cell(&cx, COL_WHERE, &mut out);
    assert_eq!(out, "backend #0 · CRT");
    BlockIx(1).cell(&cx, COL_WHERE, &mut out);
    assert!(out.starts_with("lfh @"), "{out}");
}

#[test]
fn the_tree_names_every_refusal_by_its_code() {
    let d = sample();
    let mut tree = tree::HeapTree::default();
    tree.ensure(&d);
    let cx = TreeCtx { heaps: &d, loc: Locale::En };
    let mut texts = Vec::new();
    let mut all = Vec::new();
    for &root in tree.arena.roots() {
        all.push(root);
        all.extend(tree.arena.get(root).unwrap().children().iter().copied());
    }
    for id in all {
        let node = *tree.arena.get(id).unwrap().data();
        let (mut a, mut b) = (String::new(), String::new());
        node.cell(&cx, 0, &mut a);
        node.cell(&cx, 1, &mut b);
        texts.push(format!("{a} | {b}"));
    }
    let joined = texts.join("\n");
    for r in d.refusals.iter().map(|(_, r)| r).chain(d.heaps.iter().flat_map(|h| &h.refusals)) {
        assert!(joined.contains(r.code()), "{} missing:\n{joined}", r.code());
    }
    assert!(joined.contains("found, on no heap list"), "{joined}");
    assert!(joined.contains("unwalkable"), "an unproven gap is named:\n{joined}");
    // Куча с отказом раскрыта — отказ виден без клика.
    let scanned = tree
        .arena
        .roots()
        .iter()
        .copied()
        .find(|&id| *tree.arena.get(id).unwrap().data() == HeapNode::Heap(1));
    assert!(tree.arena.get(scanned.unwrap()).unwrap().expanded());
}

#[test]
fn place_at_answers_block_gap_refused_and_outside() {
    let d = sample();
    let b = &d.heaps[0].blocks[3];
    assert!(
        matches!(d.place_at(b.address + 0x12), HeapPlace::Block(_, x) if x.address == b.address)
    );
    let gap_end = d.heaps[0].gaps[2].start + 4;
    assert!(matches!(d.place_at(gap_end), HeapPlace::Gap(..)));
    assert!(matches!(d.place_at(BASE + 0x40_0000), HeapPlace::RefusedHeap(..)));
    assert!(matches!(d.place_at(0x10), HeapPlace::Outside));
}

#[test]
fn focus_selects_the_heap_and_the_block_row_resetting_a_hiding_filter() {
    let d = sample();
    let mut w = HeapsWindow::default();
    w.filter.state = StateFilter::Free;
    let target = d.heaps[0].blocks[4].address + 0x18;
    assert!(w.focus_block(&d, target));
    assert_eq!(w.heap, Some(0));
    assert_eq!(w.block, Some(4));
    assert_eq!(w.filter, BlockFilter::default(), "block 4 is busy: the free filter would hide it");
    let shown = w.shown_order().unwrap();
    let pos = shown.iter().position(|&i| i == 4).unwrap();
    assert!(w.table.is_selected(pos));
    assert!(!w.focus_block(&d, 0x10), "an address in no block");
}

#[test]
fn a_big_heap_is_ordered_off_the_ui_thread() {
    let d = Arc::new(super::synthetic::heaps(BASE, SYNC_LIMIT as u64 + 100));
    let mut w = HeapsWindow::default();
    w.heap = Some(0);
    w.sync_order(&d, || {});
    assert!(w.sorting(), "a big heap is ordered in the background");
    w.wait_order(&d);
    assert_eq!(w.shown_order().unwrap().len(), SYNC_LIMIT + 100);
}

/// Кадр окна в headless-контексте: время `run_ui` и тексты кадра.
fn frame(
    ctx: &egui::Context,
    fr: &HeapsFrame<'_>,
    win: &mut HeapsWindow,
) -> (Duration, Vec<HeapsAction>, Vec<String>) {
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 1000.0))),
        ..Default::default()
    };
    let t0 = Instant::now();
    let mut actions = Vec::new();
    let out = ctx.run_ui(input, |ui| actions = show(ui.ctx(), fr, win));
    let took = t0.elapsed();
    let mut texts = Vec::new();
    for s in &out.shapes {
        if let egui::epaint::Shape::Text(t) = &s.shape {
            texts.push(t.galley.text().to_owned());
        }
    }
    out.drop_without_applying_deltas();
    (took, actions, texts)
}

fn ctx() -> egui::Context {
    let ctx = egui::Context::default();
    vect_theme::install_fonts(&ctx);
    egui_icons::install(&ctx);
    vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
    ctx
}

#[test]
fn the_window_asks_for_the_walk_shows_totals_and_asks_for_the_object() {
    let ctx = ctx();
    let fr = HeapsFrame { image_id: 7, title: "Кучи — t", loc: Locale::Ru, bits: 64 };
    let mut w = open_window();
    let (_, actions, _) = frame(&ctx, &fr, &mut w);
    assert_eq!(actions, [HeapsAction::Walk], "the first frame asks for the walk");
    w.data = HeapsData::Done(HeapsReply::Walked(sample(), Duration::from_millis(5)));
    let mut texts = Vec::new();
    for _ in 0..3 {
        texts = frame(&ctx, &fr, &mut w).2;
    }
    let all = texts.join("\n");
    assert!(all.contains("2 куч · 30 блоков"), "{all}");
    assert!(all.contains("отказов: 2 — ответ частичный"), "{all}");
    // Выбрать занятый блок — окно просит его объект.
    w.block = Some(0);
    let (_, actions, _) = frame(&ctx, &fr, &mut w);
    let user = sample().heaps[0].blocks[0].user_address.unwrap();
    assert!(actions.contains(&HeapsAction::Object { addr: user, width: 8 }), "{actions:?}");
    // Ответ пришёл — строка объекта с модулем, классом и ступенью.
    w.objects.insert(
        user,
        HeapObject {
            word: Some(0x1400_0000),
            answer: ObjectAnswer::Class {
                module: "Engine.dll".into(),
                class: "UObject".into(),
                vtable: 0x1400_0000,
                tier: ObjectTier::Vptr { complete: true },
            },
        },
    );
    let all = frame(&ctx, &fr, &mut w).2.join("\n");
    assert!(all.contains("объект: Engine.dll!UObject"), "{all}");
    assert!(all.contains("без переписи — кандидат"), "{all}");
}

#[test]
fn not_a_dump_and_a_stopped_walk_say_so() {
    let ctx = ctx();
    let fr = HeapsFrame { image_id: 7, title: "Heaps — t", loc: Locale::En, bits: 64 };
    let mut w = open_window();
    w.data = HeapsData::Done(HeapsReply::NotADump);
    let _ = frame(&ctx, &fr, &mut w);
    let all = frame(&ctx, &fr, &mut w).2.join("\n");
    assert!(all.contains("this image is a PE file"), "{all}");
    w.data = HeapsData::Done(HeapsReply::Cancelled);
    let all = frame(&ctx, &fr, &mut w).2.join("\n");
    assert!(all.contains("no partial answer"), "{all}");
}

fn ms(d: Duration) -> String {
    format!("{:.2} ms", d.as_secs_f64() * 1e3)
}

/// Замер UI-5 (без порогов): большой дамп через пул — открытие, обход куч
/// (`Job::Heaps`), повтор из memo, перепись (`VECTRE_HEAPS_CENSUS=1`) — и
/// кадр окна со всеми блоками самой большой кучи (покой и прокрутка).
/// Дамп — ключ `VECTRE_HEAPS_DUMP` (`vect_image::test_input::local_input`; у
/// владельца — L2Reborn `L2.bin_2268_state.dmp`).
/// `cargo test -p vect-ui --release --lib heaps_window_measure -- --ignored --nocapture`
#[test]
#[ignore = "measurement"]
fn heaps_window_measure() {
    use crate::worker::{Job, Msg, Worker};
    let Some(dump) =
        vect_image::test_input::local_input_or_missing("VECTRE_HEAPS_DUMP", "process dump")
    else {
        return;
    };
    if !std::path::Path::new(&dump).is_file() {
        println!("no dump at {dump}");
        return;
    }
    let worker = Worker::spawn(|| {});
    let id = crate::SCRATCH_IMAGE_ID;
    let recv = |want: &dyn Fn(&Msg) -> bool| loop {
        let (_, m) = worker.recv_tagged_within(Duration::from_secs(1800)).expect("reply");
        if want(&m) {
            return m;
        }
    };
    let t0 = Instant::now();
    worker.send(Job::LoadFunctions {
        image_id: id,
        path: dump.clone().into(),
        pdb: None,
        overlay: std::collections::BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    let _ = recv(&|m| matches!(m, Msg::Opened { .. }));
    println!("open: {}", ms(t0.elapsed()));
    let mut walked = None;
    for pass in ["first walk", "again (memo)"] {
        let t0 = Instant::now();
        worker.send(Job::Heaps { image_id: id, stop: vect_db::QueryStop::new() });
        let Msg::Heaps { walk, .. } = recv(&|m| matches!(m, Msg::Heaps { .. })) else {
            unreachable!()
        };
        let HeapsReply::Walked(heaps, took) = walk else { panic!("{walk:?}") };
        let t = Totals::of(&heaps);
        println!(
            "Job::Heaps {pass}: {} (in job {}); {} heaps, {} blocks, {} refusals, busy {} free {}",
            ms(t0.elapsed()),
            ms(took),
            t.heaps,
            t.blocks,
            t.refusals,
            body::mb(t.busy_bytes),
            body::mb(t.free_bytes)
        );
        walked = Some(heaps);
    }
    let heaps = walked.unwrap();
    // Остановка: поднятая до начала — ответ «остановлено», не частичный.
    let stop = vect_db::QueryStop::new();
    stop.stop();
    worker.send(Job::Heaps { image_id: id, stop });
    let Msg::Heaps { walk, .. } = recv(&|m| matches!(m, Msg::Heaps { .. })) else { unreachable!() };
    println!("a stopped walk answers: {walk:?}", walk = matches!(walk, HeapsReply::Walked(..)));
    if std::env::var("VECTRE_HEAPS_CENSUS").is_ok() {
        let t0 = Instant::now();
        worker.send(Job::HeapCensus {
            image_id: id,
            heaps: Arc::clone(&heaps),
            stop: vect_db::QueryStop::new(),
        });
        if let Msg::HeapCensus { census: Ok((c, _)), .. } =
            recv(&|m| matches!(m, Msg::HeapCensus { .. }))
        {
            println!("census: {} — {} objects", ms(t0.elapsed()), c.objects.len());
        }
    }
    let biggest = (0..heaps.heaps.len()).max_by_key(|&i| heaps.heaps[i].blocks.len()).unwrap();
    // Объект первого занятого блока самой большой кучи: время ответа.
    if let Some(b) = heaps.heaps[biggest].blocks.iter().find(|b| b.state == BlockState::Busy) {
        let t0 = Instant::now();
        let addr = b.user_address.unwrap_or(b.address);
        let width = vect_image::width_bits(heaps.heaps[biggest].width) / 8;
        worker.send(Job::HeapObject { image_id: id, addr, width, census: None });
        let m = recv(&|m| matches!(m, Msg::HeapObject { .. }));
        if let Msg::HeapObject { object, .. } = m {
            println!("Job::HeapObject: {} — {:?}", ms(t0.elapsed()), object.answer);
        }
    }
    let ctx = ctx();
    let fr = HeapsFrame { image_id: 1, title: "Кучи — measure", loc: Locale::Ru, bits: 32 };
    let mut win = open_window();
    win.data = HeapsData::Done(HeapsReply::Walked(Arc::clone(&heaps), Duration::ZERO));
    win.heap = Some(biggest as u32);
    win.tree.ensure(&heaps);
    let t0 = Instant::now();
    win.wait_order(&heaps);
    println!(
        "order of heap #{biggest} ({} blocks): {}",
        heaps.heaps[biggest].blocks.len(),
        ms(t0.elapsed())
    );
    for _ in 0..5 {
        let _ = frame(&ctx, &fr, &mut win);
    }
    let frames = 60u32;
    let idle: Duration = (0..frames).map(|_| frame(&ctx, &fr, &mut win).0).sum();
    let len = heaps.heaps[biggest].blocks.len() as f64;
    let scroll: Duration = (0..frames)
        .map(|k| {
            win.table.set_scroll_row(len * f64::from(k) / f64::from(frames));
            frame(&ctx, &fr, &mut win).0
        })
        .sum();
    println!(
        "frame with all blocks: idle {} / scrolling {} (mean of {frames})",
        ms(idle / frames),
        ms(scroll / frames)
    );
    for sort in [(COL_SIZE, false), (COL_WHERE, true)] {
        win.table.set_sort(Some(sort));
        let t0 = Instant::now();
        win.wait_order(&heaps);
        println!("re-sort by column {}: {}", sort.0, ms(t0.elapsed()));
    }
}

fn open_window() -> HeapsWindow {
    let mut w = HeapsWindow::default();
    w.open = true;
    w
}

/// UI-6: экспорт блоков — порядок показа (фильтр «занят», размер ↓), все
/// строки, ячейки таблицы; отметка — поколение порядка.
#[test]
fn the_blocks_export_takes_the_shown_order_and_cells() {
    let d = sample();
    let mut w = HeapsWindow::default();
    w.heap = Some(0);
    w.filter.state = StateFilter::Busy;
    w.table.set_sort(Some((COL_SIZE, false)));
    w.sync_order(&d, || {});
    let expect = order(&w.filter, Some((COL_SIZE, false)));
    let mut cells = Vec::new();
    let plan = export_frame(&mut w, 64, Locale::En, "Heaps", true, &mut |src, _| {
        let mut out = String::new();
        src.cell(0, COL_ADDR, &mut out);
        cells.push(out);
    })
    .expect("an order is shown")
    .expect("a plan was asked");
    let got: Vec<u32> = plan.order.iter().map(|&i| expect_ix(&w, i)).collect();
    assert_eq!(got, expect, "the view order, every row under the filter");
    assert_eq!(plan.columns.len(), 6, "all six columns are visible");
    assert_eq!(cells[0], format!("{:016X}", d.heaps[0].blocks[expect[0] as usize].address));
}

/// Позиция в порядке показа → индекс блока.
fn expect_ix(w: &HeapsWindow, pos: usize) -> u32 {
    w.shown_order().expect("shown")[pos]
}
