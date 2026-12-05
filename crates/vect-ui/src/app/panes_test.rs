//! RV-H H7: панели C (`code-editor`) и Hex (`egui-hex`) в `App` — без
//! окна, на стенде `egui-test-rig`: что рисуется, сколько строится, куда
//! ведут события.

use std::path::PathBuf;
use std::sync::Arc;

use egui_listing::Cursor;
use egui_test_rig::Rig;
use vect_project::ImageKind;

use super::{App, Phase};
use crate::c_view::CEvents;
use crate::view::{CSpan, FunctionRow, FunctionSnapshot, ImageTab, XrefRow};

const ID: u64 = crate::SCRATCH_IMAGE_ID;
const BASE: u64 = 0x1_4000_0000;
const F: u64 = BASE + 0x1000;
const G: u64 = BASE + 0x2000;

fn tab(bits: u32, base: u64) -> ImageTab {
    ImageTab {
        image_id: ID,
        name: "panes.dll".into(),
        path: PathBuf::from("panes.dll"),
        kind: ImageKind::Pe,
        bits,
        base,
        entry: None,
        sha256: [0u8; 32],
    }
}

/// C функции `f`: вызов `g`, импорт, `extra` строк присваиваний.
fn snapshot(extra: u32, partial: bool) -> FunctionSnapshot {
    let mut c = format!(
        "panes.dll: 64-bit, decompile of {F:#x} ({})\nvoid f(void) {{\n    g();\n    KERNEL32.dll!Sleep(1);\n",
        if partial { "partial" } else { "complete" }
    );
    for i in 0..extra {
        c.push_str(&format!("    v{i} = {i};\n"));
    }
    c.push_str("}\n");
    let mut spans =
        vec![CSpan { line: 2, addrs: vec![F + 4] }, CSpan { line: 3, addrs: vec![F + 0x10] }];
    spans.extend(
        (0..extra).map(|i| CSpan { line: i + 4, addrs: vec![F + 0x20 + u64::from(i) * 4] }),
    );
    FunctionSnapshot {
        c,
        c_header_lines: 1,
        spans,
        xrefs_to: vec![XrefRow { addr: G, rva: G - BASE, name: "g".into() }],
        ..FunctionSnapshot::default()
    }
}

fn app_with_c(extra: u32) -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(ID);
    app.view.add_scratch(tab(64, BASE));
    app.view.mark_slot_open(ID);
    let rows = vec![
        FunctionRow::folded(F, BASE, Some("f"), None).with_bits(64),
        FunctionRow::folded(G, BASE, Some("g"), None).with_bits(64),
    ];
    app.view.set_functions(ID, rows, None);
    assert!(app.view.select_function(F - BASE));
    app.view.set_snapshot(ID, F - BASE, snapshot(extra, false));
    app
}

fn c_rig() -> Rig {
    let rig = Rig::new(egui::vec2(900.0, 600.0));
    crate::theme::install(rig.ctx(), &crate::theme::startup_tokens());
    rig
}

/// Кадры, пока не кончится плавная прокрутка редактора C.
fn c_settle(rig: &Rig, app: &mut App) {
    for _ in 0..40 {
        let _ = c_frame(rig, app);
    }
}

fn c_frame(rig: &Rig, app: &mut App) -> Vec<String> {
    rig.frame(Vec::new(), |ui| {
        egui::CentralPanel::default().show(ui, |ui| app.c_body(ui, ID));
    })
    .texts()
}

#[test]
fn the_c_pane_lays_out_only_visible_lines_and_models_a_snapshot_once() {
    let mut app = app_with_c(20_000);
    let rig = c_rig();
    let texts = c_frame(&rig, &mut app);
    assert!(texts.iter().any(|t| t.contains("void f(void) {")), "{texts:?}");
    assert!(texts.len() < 200, "a window of lines, not 20 000: {} galleys", texts.len());
    assert!(!texts.iter().any(|t| t.contains("v19999")), "the tail is not laid out");
    let key = app.tables[&ID].c_pane.model.key;
    for _ in 0..3 {
        let _ = c_frame(&rig, &mut app);
    }
    assert_eq!(app.tables[&ID].c_pane.model.key, key, "same snapshot — same model");
    // Перепечатанный снимок (новые имена) — новая модель.
    app.view.set_snapshot(ID, F - BASE, snapshot(20_000, false));
    let _ = c_frame(&rig, &mut app);
    assert_ne!(app.tables[&ID].c_pane.model.key, key);
}

#[test]
fn partial_and_truncated_states_show_above_the_text() {
    let mut app = app_with_c(4);
    let mut snap = snapshot(4, true);
    snap.c_truncated =
        Some(crate::c_view::CTruncated { shown_lines: 7, total_lines: 9, total_bytes: 999 });
    app.view.set_snapshot(ID, F - BASE, snap);
    let rig = c_rig();
    let texts = c_frame(&rig, &mut app);
    let loc = app.locale();
    assert!(texts.iter().any(|t| t == loc.t(crate::i18n::Key::CPartial)), "{texts:?}");
    let truncated = format!("{} 7 / 9", loc.t(crate::i18n::Key::CTruncated));
    assert!(texts.contains(&truncated), "{texts:?}");
}

#[test]
fn digits_that_may_differ_are_no_partial_function() {
    let mut app = app_with_c(4);
    let mut snap = snapshot(4, true);
    snap.c = snap.c.replacen("(partial)", "(approximate)", 1);
    app.view.set_snapshot(ID, F - BASE, snap);
    let rig = c_rig();
    let texts = c_frame(&rig, &mut app);
    let loc = app.locale();
    assert!(texts.iter().any(|t| t == loc.t(crate::i18n::Key::CApproximate)), "{texts:?}");
    assert!(!texts.iter().any(|t| t == loc.t(crate::i18n::Key::CPartial)), "{texts:?}");
}

#[test]
fn a_c_line_click_highlights_its_listing_addresses_and_leaves_the_listing() {
    let mut app = app_with_c(4);
    app.on_c_frame(ID, CEvents { clicked_line: Some(0), ..CEvents::default() });
    // Строка 1 тела — `void f(void) {` — без спана: ничего не подсвечено.
    assert!(app.view.highlighted_listing_addrs().is_empty());
    app.on_c_frame(ID, CEvents { clicked_line: Some(1), ..CEvents::default() });
    assert_eq!(app.view.highlighted_listing_addrs(), &[F + 4]);
    let goto = app.tables.get(&ID).and_then(|t| t.pending_goto);
    assert_eq!(goto, None, "the listing does not jump");
}

#[test]
fn the_listing_cursor_brings_its_c_line() {
    let mut app = app_with_c(40);
    let rig = c_rig();
    rig.set_size(egui::vec2(900.0, 300.0));
    let _ = c_frame(&rig, &mut app);
    let at = F + 0x20 + 30 * 4;
    app.tables.get_mut(&ID).unwrap().listing.cursor = Some(Cursor { line: 0, address: Some(at) });
    c_settle(&rig, &mut app);
    assert_eq!(app.tables[&ID].c_pane.editor.cursor().0, 33, "line of v30");
    // ADOPT-1 (`reveal_line`): строка уже видна — курсор C идёт на неё,
    // окно не прокручивается (прежде `scroll_to_line` центрировал).
    let window = app.tables[&ID].c_pane.editor.visible_line_range();
    assert!(window.contains(&33) && window.contains(&32), "{window:?}");
    app.tables.get_mut(&ID).unwrap().listing.cursor =
        Some(Cursor { line: 0, address: Some(at - 4) });
    c_settle(&rig, &mut app);
    assert_eq!(app.tables[&ID].c_pane.editor.cursor().0, 32, "line of v29");
    assert_eq!(app.tables[&ID].c_pane.editor.visible_line_range(), window, "no scroll");
}

#[test]
fn names_in_c_rename_and_lead_to_their_function() {
    let mut app = app_with_c(4);
    app.on_c_frame(ID, CEvents { rename: Some(G), ..CEvents::default() });
    let r = app.rename.as_mut().expect("the F2 dialog for the callee");
    assert_eq!((r.rva, r.text.as_str()), (G - BASE, "g"));
    r.text = "callee".into();
    let names = app.view.names_version(ID);
    app.commit_rename();
    assert_eq!(app.view.row_at_addr(ID, G).map(|r| r.name.as_str()), Some("callee"));
    assert_ne!(app.view.names_version(ID), names, "the C symbols are rebuilt with it");
    app.on_c_frame(ID, CEvents { follow: Some(G), ..CEvents::default() });
    assert_eq!(app.view.current_rva(), Some(G - BASE), "the callee is selected");
    assert_eq!(app.tables[&ID].pending_goto, Some(G));
    // Не начало функции — не диалог, а тост с причиной.
    app.on_c_frame(ID, CEvents { rename: Some(F + 4), ..CEvents::default() });
    assert!(app.rename.is_none());
}

#[test]
fn a_comment_from_c_lands_on_the_instruction_of_its_line() {
    let mut app = app_with_c(4);
    let v = app.view.comments_version();
    app.on_c_frame(ID, CEvents { comment: Some(F + 4), ..CEvents::default() });
    app.comment.as_mut().expect("the comment dialog").text = "calls g".into();
    app.commit_comment();
    assert_eq!(app.view.comment(ID, F + 4), Some("calls g"));
    assert_ne!(app.view.comments_version(), v);
    // Тот же адрес — диалог с нынешним текстом; имя закрывает комментарий.
    app.on_c_frame(ID, CEvents { comment: Some(F + 4), ..CEvents::default() });
    assert_eq!(app.comment.as_ref().map(|c| c.text.as_str()), Some("calls g"));
    app.on_c_frame(ID, CEvents { rename: Some(G), ..CEvents::default() });
    assert!(app.comment.is_none() && app.rename.is_some(), "one line prompt at a time");
}

#[test]
fn an_import_in_c_goes_to_its_iat_slot_when_the_module_is_not_in_the_project() {
    let mut app = app_with_c(4);
    let ev = CEvents {
        import: Some(("KERNEL32.dll!Sleep".into(), Some(F + 0x800))),
        ..CEvents::default()
    };
    app.on_c_frame(ID, ev);
    assert_eq!(app.tables[&ID].pending_goto, Some(F + 0x800));
}

// ── Hex ──────────────────────────────────────────────────────────────────

fn x86_image() -> Arc<vect_image::Image> {
    let bytes = crate::pe_fixture::x86().build();
    Arc::new(vect_image::Image::open_bytes(&bytes).expect("fixture opens"))
}

#[test]
fn image_bytes_agree_with_the_image_and_jump_holes() {
    use egui_hex::HexSource;
    let image = x86_image();
    let src = crate::hex_pane::ImageBytes::new(Arc::clone(&image));
    assert_eq!(src.base(), crate::pe_fixture::PREFERRED_BASE_32);
    let mut b = [0u8; 1];
    let mut holes = 0;
    for off in 0..src.len() {
        let addr = src.base() + off;
        let n = src.read(off, &mut b);
        match image.bytes_at(addr, 1) {
            Some(want) => assert_eq!((n, b[0]), (1, want[0]), "{addr:#x}"),
            None => {
                assert_eq!(n, 0, "{addr:#x}: a hole reads nothing, not a zero");
                holes += 1;
                if let Some(next) = src.next_readable(off) {
                    assert!(next > off && image.bytes_at(src.base() + next, 1).is_some());
                }
            }
        }
    }
    assert!(src.ranges().windows(2).all(|w| w[0].end < w[1].start), "merged and sorted");
    assert_eq!(holes == 0, src.ranges().len() <= 1);
    // ADOPT-1 (`collapse_holes`): конец отрезка — строго дальше смещения,
    // это начало дырки (или конец источника), в дырке ответа нет.
    for r in src.ranges() {
        let (start, end) = (r.start - src.base(), r.end - src.base());
        for off in [start, (start + end) / 2, end - 1] {
            assert_eq!(src.readable_end(off), Some(end), "{off:#x} in {r:x?}");
        }
        if end < src.len() {
            assert_eq!(src.read(end, &mut b), 0, "{end:#x} starts a hole");
            assert_eq!(src.readable_end(end), None, "{end:#x}: no end inside a hole");
        }
    }
    let again = crate::hex_pane::ImageBytes::new(Arc::clone(&image));
    assert_ne!(again.holes_version(), src.holes_version(), "a new source is a new map");
}

#[test]
fn the_hex_pane_shows_the_image_with_32_bit_addresses_and_follows_the_listing() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(ID);
    app.view.add_scratch(tab(32, crate::pe_fixture::PREFERRED_BASE_32));
    app.view.mark_slot_open(ID);
    let rig = Rig::new(egui::vec2(1000.0, 500.0));
    let frame = |app: &mut App| {
        rig.frame(Vec::new(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| app.hex_body(ui));
        })
        .texts()
    };
    // Слот ещё не открыт — образа нет: состояние, не пустой вид.
    let texts = frame(&mut app);
    assert!(texts.iter().any(|t| t == app.locale().t(crate::i18n::Key::StateComputing)));
    app.slot_images.insert(ID, x86_image());
    let texts = frame(&mut app);
    assert!(texts.iter().any(|t| t == "10000000"), "8 digits on x86: {texts:?}");
    assert!(!texts.iter().any(|t| t.contains("0000000010000000")), "not 16 digits");
    let at = crate::pe_fixture::PREFERRED_BASE_32 + u64::from(crate::pe_fixture::TEXT_RVA);
    app.tables.get_mut(&ID).unwrap().listing.cursor = Some(Cursor { line: 0, address: Some(at) });
    let _ = frame(&mut app);
    let hex = &app.tables[&ID].hex;
    let off = at - crate::pe_fixture::PREFERRED_BASE_32;
    assert_eq!(hex.state.cursor_offset(), off, "the hex cursor follows the listing");
    assert_eq!(hex.state.linked_offsets(), Some(off..off + 1), "no listing line yet — one byte");
}

#[test]
fn hex_from_the_strings_window_selects_the_string_and_keeps_it_under_the_listing() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(ID);
    app.view.add_scratch(tab(32, crate::pe_fixture::PREFERRED_BASE_32));
    app.view.mark_slot_open(ID);
    app.slot_images.insert(ID, x86_image());
    let rig = Rig::new(egui::vec2(1000.0, 500.0));
    let frame = |app: &mut App| {
        let _ = rig.frame(Vec::new(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| app.hex_body(ui));
        });
    };
    let base = crate::pe_fixture::PREFERRED_BASE_32;
    let at = base + u64::from(crate::pe_fixture::TEXT_RVA) + 0x10;
    app.tables.entry(ID).or_default().hex.pending = Some(at..at + 6);
    frame(&mut app);
    let off = at - base;
    assert_eq!(app.tables[&ID].hex.state.selection_offsets(), Some(off..off + 6));
    // Листинг пришёл на тот же адрес — выделение строки не снимается.
    app.tables.get_mut(&ID).unwrap().listing.cursor = Some(Cursor { line: 0, address: Some(at) });
    frame(&mut app);
    assert_eq!(app.tables[&ID].hex.state.selection_offsets(), Some(off..off + 6));
    assert_eq!(app.tables[&ID].hex.state.cursor_offset(), off);
}
