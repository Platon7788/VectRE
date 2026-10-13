//! UI-4 (UIB-6): окно «Отладка» на компонентах — все строки дампа в
//! таблицах и дереве, переходы, кадр на 10⁴ дескрипторах.

use std::time::{Duration, Instant};

use egui_vtable::TableRowCtx;
use rdex::facts::{ExceptionRecord, Frame, FrameKind, HandleEntry};
use vect_image::DumpMeta;

use super::tables::{DbgCtx, Ix, Section};
use super::*;

fn frame(rip: u64) -> Frame {
    Frame { rip, rsp: 0, module: None, function: None, how: FrameKind::Unwound, stop: None }
}

fn meta(handles: usize, threads: u32, frames: u32) -> DumpMeta {
    DumpMeta {
        exception: Some(ExceptionRecord {
            thread_id: 7,
            code: 0xC000_0005,
            flags: 0,
            address: 0x1400_0100,
            parameters: vec![1, 0xdead],
        }),
        thread_ids: (0..threads).map(|i| i + 7).collect(),
        thread_names: vec![(7, "main".into())],
        call_stacks: (0..threads)
            .map(|i| {
                (i + 7, (0..frames).map(|f| frame(0x1000 * u64::from(i) + u64::from(f))).collect())
            })
            .collect(),
        handles: (0..handles as u64)
            .map(|h| HandleEntry {
                handle: h * 4,
                type_name: if h % 2 == 0 { "Event".into() } else { "File".into() },
                object_name: format!("\\BaseNamedObjects\\obj{h}"),
                attributes: 0,
                granted_access: 0x1F_0003,
            })
            .collect(),
        ..DumpMeta::default()
    }
}

fn ctx() -> egui::Context {
    let ctx = egui::Context::default();
    vect_theme::install_fonts(&ctx);
    egui_material_icons::initialize(&ctx);
    vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
    ctx
}

fn frame_of(ctx: &egui::Context, m: &DumpMeta, st: &mut DebugTables) -> Duration {
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 700.0))),
        ..Default::default()
    };
    let syms = SymbolIndex::new();
    let t0 = Instant::now();
    let out = ctx.run_ui(input, |ui| {
        let _ = show(ui, 1, Locale::Ru, 64, m, &syms, st);
    });
    let took = t0.elapsed();
    out.drop_without_applying_deltas();
    took
}

#[test]
fn cells_are_localized_and_rows_jump_where_they_say() {
    let m = meta(3, 2, 4);
    let syms = SymbolIndex::new();
    let cx =
        DbgCtx { meta: &m, section: Section::Exception, bits: 64, loc: Locale::Ru, symbols: &syms };
    assert_eq!(Section::Exception.len(&m), 5, "four fields and the parameters");
    let mut out = String::new();
    Ix(1).cell(&cx, 0, &mut out);
    assert_eq!(out, Locale::Ru.t(Key::DebugFieldAddress));
    Ix(3).cell(&cx, 1, &mut out);
    assert!(out.ends_with(&format!("({})", Locale::Ru.t(Key::DebugContinuable))), "{out}");
    Ix(4).cell(&cx, 1, &mut out);
    assert_eq!(out, "0x1, 0xDEAD");
    assert_eq!(cx.jump_of(Ix(1)), Some(0x1400_0100), "the address row jumps");
    assert_eq!(cx.jump_of(Ix(0)), None);
    let cx = DbgCtx { section: Section::Handles, ..cx };
    Ix(2).cell(&cx, 4, &mut out);
    assert_eq!(out, "\\BaseNamedObjects\\obj2");
    let cols = tables::columns(Section::Handles, Locale::En);
    assert_eq!(cols[0].name, "Handle");
    assert_eq!(cols[2].name, "Access");
}

#[test]
fn the_threads_tree_has_every_frame_and_the_faulting_thread_open() {
    let m = meta(0, 3, 5);
    let mut t = threads::ThreadsTree::default();
    t.ensure(&m);
    assert_eq!(t.arena.roots().len(), 3);
    assert_eq!(t.arena.len(), 3 + 3 * 5);
    let fault = t.arena.get(t.arena.roots()[0]).unwrap();
    assert!(fault.expanded(), "the faulting thread is open");
    assert!(!t.arena.get(t.arena.roots()[1]).unwrap().expanded());
    let child = fault.children()[2];
    assert_eq!(t.arena.get(child).unwrap().data().rip(&m), Some(2));
    // Тот же дамп — дерево не пересобирается.
    let id = t.arena.instance_id();
    t.ensure(&m);
    assert_eq!(t.arena.instance_id(), id);
}

/// 10⁴ дескрипторов и 200 нитей по 30 кадров: всё в таблице и дереве (без
/// среза), кадр окна — виртуальный (только видимые строки).
#[test]
fn ten_thousand_handles_are_all_rows_and_the_frame_stays_cheap() {
    let m = meta(10_000, 200, 30);
    let ctx = ctx();
    let mut st = DebugTables { section: Some(Section::Handles), ..DebugTables::default() };
    let _ = frame_of(&ctx, &m, &mut st);
    let syms = SymbolIndex::new();
    let cx =
        DbgCtx { meta: &m, section: Section::Handles, bits: 64, loc: Locale::Ru, symbols: &syms };
    let cols = tables::columns(Section::Handles, Locale::Ru);
    let slot = Section::Handles.slot();
    assert_eq!(st.tables[slot].filtered_len_with(&st.idx[..10_000], &cx, 0, &cols), 10_000);
    assert!(st.tables[slot].is_column_hidden(tables::H_ATTRS), "all-zero attributes are hidden");
    let mut times: Vec<Duration> = (0..20).map(|_| frame_of(&ctx, &m, &mut st)).collect();
    times.sort();
    let median = times[times.len() / 2];
    eprintln!("debug window, 10^4 handles: median frame {median:?}");
    let limit =
        if cfg!(debug_assertions) { Duration::from_millis(10) } else { Duration::from_millis(1) };
    assert!(median < limit, "{median:?}");

    st.section = Some(Section::Threads);
    let _ = frame_of(&ctx, &m, &mut st);
    assert_eq!(st.threads.arena.len(), 200 + 200 * 30);
    let mut times: Vec<Duration> = (0..20).map(|_| frame_of(&ctx, &m, &mut st)).collect();
    times.sort();
    eprintln!("debug window, 200 threads x 30 frames: median frame {:?}", times[10]);
    assert!(times[10] < limit, "{:?}", times[10]);
}

/// ADOPT-1: «N из M» дерева нитей — совпавшие узлы (`matched_len`), без
/// нити-предка, показанной ради совпавшего кадра, и при свёрнутой нити.
#[test]
fn the_threads_filter_counts_matches_not_their_ancestors() {
    let m = meta(0, 3, 5);
    let ctx = ctx();
    let mut st = DebugTables { section: Some(Section::Threads), ..DebugTables::default() };
    st.filters[Section::Threads.slot()] = "2003".into();
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 700.0))),
        ..Default::default()
    };
    let syms = SymbolIndex::new();
    let mut painted = Vec::new();
    for _ in 0..2 {
        let out = ctx.run_ui(input.clone(), |ui| {
            let _ = show(ui, 1, Locale::Ru, 64, &m, &syms, &mut st);
        });
        painted = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
    }
    let total = 3 + 3 * 5;
    let want = Locale::Ru
        .t(Key::TableShownOf)
        .replace("{shown}", "1")
        .replace("{total}", &total.to_string());
    assert!(painted.contains(&want), "{want:?} in {painted:?}");
}
