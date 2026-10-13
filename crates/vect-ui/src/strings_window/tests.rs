use egui_vtable::TableRowCtx;

use super::filter::escape_text;
use super::table::StrCtx;
use super::*;
use crate::i18n::Key;

fn row(addr: u64, kind: StringKind, seg: &str, text: &str) -> StrRow {
    let unit = if kind == StringKind::Utf16 { 2 } else { 1 };
    StrRow {
        addr,
        segment: seg.into(),
        len: text.chars().count() as u64 * unit,
        kind,
        text: text.into(),
    }
}

fn sample() -> Vec<StrRow> {
    vec![
        row(0x1000, StringKind::Ascii, ".rdata", "Hello World"),
        row(0x1010, StringKind::Utf16, ".rdata", "kernel32.dll"),
        row(0x1040, StringKind::Ascii, ".data", "GetProcAddress"),
        row(0x1060, StringKind::Ascii, ".rdata", "abc\tdef"),
        row(0x1080, StringKind::Utf16, ".rsrc", "Привет, МИР"),
    ]
}

fn order(rows: &[StrRow], f: &StringsFilter, sort: Sort) -> Vec<u32> {
    compute_order(rows, None, f, sort, &|| false).expect("valid").expect("not cancelled")
}

fn text(t: &str) -> StringsFilter {
    StringsFilter { text: t.into(), ..StringsFilter::default() }
}

#[test]
fn substring_is_case_insensitive_and_literal() {
    let rows = sample();
    assert_eq!(order(&rows, &text("WORLD"), None), [0]);
    assert_eq!(order(&rows, &text("  dll "), None), [1], "the substring is trimmed");
    // Не выражение: точка — точка, а не «любой символ».
    assert_eq!(order(&rows, &text("l32."), None), [1]);
    assert_eq!(order(&rows, &text("32.d"), None), [1]);
    assert!(order(&rows, &text("l3."), None).is_empty());
    // Регистр — по Unicode, не только ASCII.
    assert_eq!(order(&rows, &text("мир"), None), [4]);
    assert_eq!(order(&rows, &text(""), None), [0, 1, 2, 3, 4]);
}

#[test]
fn regex_filters_and_a_bad_one_is_an_error_not_a_panic() {
    let rows = sample();
    let re = |t: &str| StringsFilter { text: t.into(), regex: true, ..StringsFilter::default() };
    assert_eq!(order(&rows, &re(r"^get\w+address$"), None), [2]);
    assert_eq!(order(&rows, &re(r"\.dll$|world"), None), [0, 1]);
    let err = compute_order(&rows, None, &re("(unclosed"), None, &|| false);
    assert!(err.is_err(), "{err:?}");
    // Огромное повторение — ошибка предела, не гигабайты.
    assert!(compute_order(&rows, None, &re("a{100000}{100000}"), None, &|| false).is_err());
}

#[test]
fn kind_and_min_length_filters_combine_with_the_text() {
    let rows = sample();
    let f = StringsFilter { hidden_kinds: vec![StringKind::Utf16], ..StringsFilter::default() };
    assert_eq!(order(&rows, &f, None), [0, 2, 3]);
    let f = StringsFilter { min_len: 12, ..StringsFilter::default() };
    assert_eq!(order(&rows, &f, None), [1, 2], "length in characters, not bytes");
    let f = StringsFilter { min_len: 11, hidden_kinds: vec![StringKind::Ascii], ..text("п") };
    assert_eq!(order(&rows, &f, None), [4]);
}

#[test]
fn every_column_sorts_both_ways_with_address_ties() {
    let rows = sample();
    let all = StringsFilter::default();
    assert_eq!(order(&rows, &all, Some((COL_ADDR, true))), [0, 1, 2, 3, 4]);
    assert_eq!(order(&rows, &all, Some((COL_ADDR, false))), [4, 3, 2, 1, 0]);
    assert_eq!(order(&rows, &all, Some((COL_SEG, true))), [2, 0, 1, 3, 4]);
    assert_eq!(order(&rows, &all, Some((COL_KIND, true))), [0, 2, 3, 1, 4]);
    assert_eq!(order(&rows, &all, Some((COL_KIND, false))), [4, 1, 3, 2, 0]);
    assert_eq!(order(&rows, &all, Some((COL_LEN, true))), [3, 0, 2, 4, 1]);
    assert_eq!(order(&rows, &all, Some((COL_TEXT, true))), [3, 2, 0, 1, 4]);
    let xrefs = [3, 0, 7, 0, 1];
    let by_x = |asc| {
        compute_order(&rows, Some(&xrefs), &all, Some((COL_XREFS, asc)), &|| false)
            .unwrap()
            .unwrap()
    };
    assert_eq!(by_x(true), [1, 3, 4, 0, 2]);
    assert_eq!(by_x(false), [2, 0, 4, 3, 1]);
}

#[test]
fn a_cancelled_computation_answers_nothing() {
    let rows = sample();
    let out = compute_order(&rows, None, &StringsFilter::default(), None, &|| true);
    assert_eq!(out, Ok(None));
}

#[test]
fn control_characters_are_escaped_and_long_text_is_cut() {
    assert_eq!(escape_text("a\tb\nc\r\0\u{7}", 100), "a\\tb\\nc\\r\\0\\x07");
    assert_eq!(escape_text("abcdef", 3), "abc…");
    assert_eq!(escape_text("Привет", 100), "Привет");
}

#[test]
fn cells_print_the_va_by_bits_and_the_kind_from_the_data() {
    let rows = sample();
    let xrefs = [5u32, 0, 0, 0, 0];
    let cx = StrCtx { rows: &rows, xrefs: Some(&xrefs), bits: 64, loc: Locale::En };
    let mut out = String::new();
    StrIx(0).cell(&cx, COL_ADDR, &mut out);
    assert_eq!(out, "0000000000001000");
    StrIx(1).cell(&cx, COL_KIND, &mut out);
    assert_eq!(out, Locale::En.t(Key::StringKindUtf16));
    StrIx(1).cell(&cx, COL_LEN, &mut out);
    assert_eq!(out, "18");
    StrIx(3).cell(&cx, COL_TEXT, &mut out);
    assert_eq!(out, "abc\\tdef");
    StrIx(0).cell(&cx, COL_XREFS, &mut out);
    assert_eq!(out, "5");
    let cx32 = StrCtx { rows: &rows, xrefs: None, bits: 32, loc: Locale::Ru };
    StrIx(0).cell(&cx32, COL_ADDR, &mut out);
    assert_eq!(out, "00001000");
    StrIx(0).cell(&cx32, COL_XREFS, &mut out);
    assert_eq!(out, "", "no count yet — an empty cell, not a zero");
    assert!(StrIx(3).hover_text(&cx, COL_TEXT).is_some(), "escaped text gets the tooltip");
    assert!(StrIx(0).hover_text(&cx, COL_TEXT).is_none());
}

#[test]
fn the_window_view_follows_filter_sort_and_new_rows() {
    let rows: Arc<[StrRow]> = sample().into();
    let mut w = StringsWindow::default();
    w.sync_view(&rows, None, || {});
    assert_eq!(w.shown_order().unwrap().len(), 5);
    w.filter.text = "dll".into();
    w.sync_view(&rows, None, || {});
    assert_eq!(w.shown_order().unwrap(), [StrIx(1)]);
    // Неверное выражение: ошибка, прежний порядок остаётся.
    w.filter = StringsFilter { text: "(".into(), regex: true, ..StringsFilter::default() };
    w.sync_view(&rows, None, || {});
    assert!(w.error().is_some());
    assert_eq!(w.shown_order().unwrap(), [StrIx(1)]);
    w.filter = StringsFilter::default();
    w.table.set_sort(Some((COL_ADDR, false)));
    w.sync_view(&rows, None, || {});
    assert!(w.error().is_none());
    assert_eq!(w.shown_order().unwrap()[0], StrIx(4));
    // Счёт ссылок меняет порядок, только когда сортируют по нему.
    let xrefs: Arc<[u32]> = vec![1, 2, 3, 4, 0].into();
    let generation = w.generation;
    w.sync_view(&rows, Some(&xrefs), || {});
    assert_eq!(w.generation, generation, "no re-sort for counts under an address sort");
    w.table.set_sort(Some((COL_XREFS, true)));
    w.sync_view(&rows, Some(&xrefs), || {});
    assert_eq!(w.shown_order().unwrap()[0], StrIx(4));
}

#[test]
fn a_big_image_is_filtered_off_the_ui_thread() {
    let rows: Arc<[StrRow]> = (0..SYNC_LIMIT as u64 + 10)
        .map(|i| row(i * 16, StringKind::Ascii, ".rdata", &format!("string number {i}")))
        .collect::<Vec<_>>()
        .into();
    let mut w = StringsWindow::default();
    w.filter.text = "number 7".into();
    w.sync_view(&rows, None, || {});
    assert!(w.filtering(), "a big set is computed in the background");
    w.wait_view(&rows, None, Duration::from_secs(60));
    assert!(!w.filtering());
    let shown = w.shown_order().unwrap();
    assert!(!shown.is_empty());
    assert!(shown.iter().all(|ix| rows[ix.0 as usize].text.contains("number 7")));
}

/// Кадр окна в headless-контексте: время `run_ui`.
fn frame_time(ctx: &egui::Context, fr: &StringsFrame<'_>, win: &mut StringsWindow) -> Duration {
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 1000.0))),
        ..Default::default()
    };
    let t0 = Instant::now();
    let mut out = ctx.run_ui(input, |ui| {
        let _ = show(ui.ctx(), fr, win);
    });
    let took = t0.elapsed();
    let _ = std::mem::take(&mut out.shapes);
    out.drop_without_applying_deltas();
    took
}

fn ms(d: Duration) -> String {
    format!("{:.2} ms", d.as_secs_f64() * 1e3)
}

/// Замер STR-UI (таблица, без порогов): строки настоящего большого
/// образа (`VECTRE_STRINGS_IMAGE`, по умолчанию `mshtml.dll`) через пул
/// — загрузка, счёт ссылок — и 10⁶ синтетических: порядок показа
/// (фильтры, сортировки) и кадр окна (покой и прокрутка).
/// `cargo test -p vect-ui --release --lib strings_window_measure -- --ignored --nocapture`
#[test]
#[ignore = "measurement"]
fn strings_window_measure() {
    use crate::worker::{Job, Msg, Worker};
    let image = std::env::var("VECTRE_STRINGS_IMAGE")
        .unwrap_or_else(|_| r"C:\Windows\System32\mshtml.dll".to_owned());
    // (имя, строки, счёт ссылок)
    type Set = (String, Arc<[StrRow]>, Option<Arc<[u32]>>);
    let mut sets: Vec<Set> = Vec::new();
    if std::path::Path::new(&image).is_file() {
        let worker = Worker::spawn(|| {});
        let id = crate::SCRATCH_IMAGE_ID;
        worker.send(Job::LoadFunctions {
            image_id: id,
            path: image.clone().into(),
            pdb: None,
            overlay: std::collections::BTreeMap::new(),
            project: None,
            sha: None,
        });
        let recv = |want: &dyn Fn(&Msg) -> bool| loop {
            let (_, m) = worker.recv_tagged_within(Duration::from_secs(1800)).expect("reply");
            if want(&m) {
                return m;
            }
        };
        let t0 = Instant::now();
        let _ = recv(&|m| matches!(m, Msg::Functions { .. }));
        println!("discovery {image}: {}", ms(t0.elapsed()));
        let t0 = Instant::now();
        worker.send(Job::LoadStrings { image_id: id });
        let Msg::Strings { rows, .. } = recv(&|m| matches!(m, Msg::Strings { .. })) else {
            unreachable!()
        };
        println!("Job::LoadStrings: {} rows, {}", rows.len(), ms(t0.elapsed()));
        let t0 = Instant::now();
        worker.send(Job::StringXrefs { image_id: id, functions_version: 0 });
        let Msg::StringXrefs { counts, .. } = recv(&|m| matches!(m, Msg::StringXrefs { .. }))
        else {
            unreachable!()
        };
        let counts = counts.expect("counts after discovery");
        let referenced = counts.iter().filter(|&&n| n > 0).count();
        println!(
            "Job::StringXrefs, first (builds data_refs memo): {} ({} of {} strings referenced)",
            ms(t0.elapsed()),
            referenced,
            counts.len()
        );
        // Второй раз: наборы ссылок уже в memo — цена самого счёта.
        let t0 = Instant::now();
        worker.send(Job::StringXrefs { image_id: id, functions_version: 0 });
        let _ = recv(&|m| matches!(m, Msg::StringXrefs { .. }));
        println!("Job::StringXrefs again (memoized ref sets): {}", ms(t0.elapsed()));
        sets.push((image.clone(), rows.into(), Some(counts.into())));
    } else {
        println!("{image}: not present — only the synthetic set");
    }
    let n = 1_000_000u64;
    let synth: Arc<[StrRow]> = (0..n)
        .map(|i| {
            let kind = if i % 3 == 0 { StringKind::Utf16 } else { StringKind::Ascii };
            row(
                0x1_4000_0000 + i * 24,
                kind,
                ".rdata",
                &format!("Synthetic string #{i} of the set"),
            )
        })
        .collect::<Vec<_>>()
        .into();
    let synth_x: Arc<[u32]> = (0..n).map(|i| (i % 7) as u32).collect::<Vec<_>>().into();
    sets.push(("synthetic 10^6".into(), synth, Some(synth_x)));

    let ctx = egui::Context::default();
    vect_theme::install_fonts(&ctx);
    egui_material_icons::initialize(&ctx);
    vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
    for (name, rows, xrefs) in &sets {
        println!("\n== {name}: {} rows", rows.len());
        let cases: [(&str, StringsFilter, Sort); 7] = [
            ("no filter, addr asc", StringsFilter::default(), Some((COL_ADDR, true))),
            ("substring 'string'", text("string"), Some((COL_ADDR, true))),
            ("substring 'zzqq' (none)", text("zzqq"), Some((COL_ADDR, true))),
            (
                "regex '^[a-z]+\\.dll$'",
                StringsFilter { text: r"^[a-z]+\.dll$".into(), regex: true, ..Default::default() },
                Some((COL_ADDR, true)),
            ),
            ("min len 20", StringsFilter { min_len: 20, ..Default::default() }, None),
            ("sort text asc", StringsFilter::default(), Some((COL_TEXT, true))),
            ("sort xrefs desc", StringsFilter::default(), Some((COL_XREFS, false))),
        ];
        for (label, f, sort) in cases {
            let t0 = Instant::now();
            let out = compute_order(rows, xrefs.as_deref(), &f, sort, &|| false).unwrap().unwrap();
            println!("  order {label:<28} {:>10}  shown {}", ms(t0.elapsed()), out.len());
        }
        let mut win = StringsWindow::default();
        win.open = true;
        let state = LoadState::Ready(Arc::clone(rows));
        let fr = StringsFrame {
            image_id: 1,
            title: "Строки — measure",
            loc: Locale::Ru,
            bits: 64,
            analysis_open: true,
            state: Some(&state),
            xrefs: xrefs.as_ref(),
            xrefs_note: None,
        };
        win.wait_view(rows, xrefs.as_ref(), Duration::from_secs(120));
        for _ in 0..5 {
            let _ = frame_time(&ctx, &fr, &mut win);
        }
        let frames = 60;
        let idle: Duration = (0..frames).map(|_| frame_time(&ctx, &fr, &mut win)).sum();
        let len = rows.len() as f64;
        let scroll: Duration = (0..frames)
            .map(|k| {
                win.table.set_scroll_row(len * f64::from(k) / f64::from(frames));
                frame_time(&ctx, &fr, &mut win)
            })
            .sum();
        println!(
            "  frame: idle {} / scrolling {} (mean of {frames})",
            ms(idle / frames),
            ms(scroll / frames)
        );
        // Кадр, в котором ключ сменился (набран фильтр): только запуск
        // фонового расчёта.
        win.filter.text = "string 12".into();
        let t = frame_time(&ctx, &fr, &mut win);
        println!("  frame with a new filter key: {} (background: {})", ms(t), win.filtering());
        win.wait_view(rows, xrefs.as_ref(), Duration::from_secs(120));
        println!("  background order took {}", win.last_took.map_or_else(String::new, ms));
    }
}

#[test]
fn kinds_for_the_checkboxes_come_from_the_rows() {
    let rows: Arc<[StrRow]> = sample().into();
    let mut w = StringsWindow::default();
    assert_eq!(w.kinds_of(&rows), [StringKind::Ascii, StringKind::Utf16]);
    let only: Arc<[StrRow]> = vec![row(1, StringKind::Utf16, ".x", "abcd")].into();
    assert_eq!(w.kinds_of(&only), [StringKind::Utf16]);
}
