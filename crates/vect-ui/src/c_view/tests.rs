use super::tokens::{CTok, block_state_after, tokenize};
use super::*;
use crate::view::{CSpan, XrefRow};

fn kinds(line: &str, in_block: bool) -> Vec<(&str, CTok)> {
    let mut v = Vec::new();
    tokenize(line, in_block, &mut v);
    v.into_iter().map(|(s, e, k)| (&line[s..e], k)).collect()
}

#[test]
fn tokens_cover_the_line_and_classify_c() {
    use CTok::*;
    let line = "    if (v1 == 0x10) return sub_140001000(\"a\\\"b\", 'c'); // done";
    let toks = kinds(line, false);
    let joined: String = toks.iter().map(|(t, _)| *t).collect();
    assert_eq!(joined, line, "no gaps, no overlaps");
    for want in [
        ("if", Keyword),
        ("v1", Ident),
        ("0x10", Number),
        ("return", Keyword),
        ("sub_140001000", Ident),
        ("\"a\\\"b\"", Str),
        ("'c'", Str),
        ("(", Punct),
    ] {
        assert!(toks.contains(&want), "{want:?} in {toks:?}");
    }
    assert_eq!(toks.last(), Some(&("// done", Comment)));
    let t = kinds("uint32_t x = KERNEL32.dll!GetProcAddress(a0);", false);
    assert_eq!(t[0], ("uint32_t", Type));
    assert!(t.contains(&("KERNEL32.dll!GetProcAddress", Import)), "{t:?}");
    assert_eq!(kinds("#include <stdint.h>", false), vec![("#include <stdint.h>", Preproc)]);
    assert!(kinds("Foo::Bar(x)", false).contains(&("Foo::Bar", Ident)));
    assert_eq!(kinds("Привет", false).iter().map(|(t, _)| *t).collect::<String>(), "Привет");
}

#[test]
fn block_comments_carry_across_lines() {
    assert!(block_state_after("x = 1; /* open", false));
    assert!(!block_state_after("still */ y = 2;", true));
    assert!(!block_state_after("s = \"/*\";", false), "inside a string");
    assert!(!block_state_after("// /*", false));
    let t = kinds("still */ y", true);
    assert_eq!(t[0], ("still */", CTok::Comment));
}

fn snap() -> FunctionSnapshot {
    let c = "a.exe: 64-bit, decompile of 0x1000 (partial)\n\
                 void f(void) {\n\
                 \x20   g(); /* a\n\
                 \x20   b */\n\
                 }\n\
                 \x20 diagnostics: none\n"
        .to_owned();
    FunctionSnapshot {
        c,
        c_header_lines: 1,
        spans: vec![
            CSpan { line: 2, addrs: vec![0x1010, 0x1005] },
            CSpan { line: 4, addrs: vec![0x1020] },
        ],
        xrefs_to: vec![XrefRow { addr: 0x2000, rva: 0x1000, name: "g".into() }],
        ..FunctionSnapshot::default()
    }
}

#[test]
fn the_model_indexes_lines_addresses_and_states() {
    let s = snap();
    let m = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &s, 0x1000, "f");
    let body = m.body(&s.c);
    assert!(body.starts_with("void f(void) {"), "the banner is not in the document");
    assert_eq!(m.line_count(), 5);
    assert!(m.partial, "banner says partial");
    assert_eq!(m.line(body, 0), Some(("void f(void) {", false)));
    assert_eq!(m.line(body, 2), Some(("    b */", true)), "inside the block comment");
    assert_eq!(m.line(body, 4), Some(("  diagnostics: none", false)));
    assert_eq!(m.line_start(1), Some("void f(void) {\n".len()));
    assert_eq!(m.diag_from, Some(4));
    assert_eq!(m.line_addr(1), Some(0x1005), "the lower span address");
    assert_eq!(m.line_addr(0), None);
    assert!(m.can_comment(1) && !m.can_comment(0) && !m.can_comment(4));
    assert_eq!(m.line_of_addr(0x1010), Some(1));
    assert_eq!(m.line_of_addr(0x1012), Some(1), "inside the instruction");
    assert_eq!(m.line_of_addr(0x1020), Some(3));
    assert_eq!(m.line_of_addr(0x4000), None, "outside the function");
    assert_eq!(m.name_addr("g"), Some(0x2000));
    assert_eq!(m.name_addr("f"), Some(0x1000));
}

#[test]
fn the_print_limit_cuts_at_a_line_and_says_so() {
    let mut c = "header\n".to_owned() + &"line of c\n".repeat(100);
    let t = truncate_c(&mut c, 105).expect("over the limit");
    assert_eq!(t.total_lines, 101);
    assert!(t.shown_lines < 101 && c.contains("output truncated"));
    assert!(c.ends_with("*/\n"));
    let mut small = "a\nb\n".to_owned();
    assert_eq!(truncate_c(&mut small, 100), None);
}

fn lifecycle_view() -> ViewState {
    let mut view = ViewState::new();
    view.add_scratch(crate::view::ImageTab {
        image_id: crate::SCRATCH_IMAGE_ID,
        name: "c-lifecycle.exe".into(),
        path: "c-lifecycle.exe".into(),
        kind: vect_project::ImageKind::Pe,
        bits: 64,
        base: 0x1000,
        entry: None,
        sha256: [0; 32],
    });
    view.set_functions(
        crate::SCRATCH_IMAGE_ID,
        vec![
            crate::view::FunctionRow::folded(0x1000, 0x1000, Some("f"), None),
            crate::view::FunctionRow::folded(0x2000, 0x1000, Some("g"), None),
        ],
        None,
    );
    assert!(view.select_function(0));
    view.set_snapshot(crate::SCRATCH_IMAGE_ID, 0, snap());
    view
}

/// Стенд с темой и шрифтами программы (редактор кода рисует моноширинным).
fn rig() -> egui_test_rig::Rig {
    let rig = egui_test_rig::Rig::new([800.0, 600.0]);
    crate::theme::install(rig.ctx(), &crate::theme::startup_tokens());
    rig
}

fn lifecycle_frame(
    rig: &egui_test_rig::Rig,
    events: Vec<egui::Event>,
    view: &ViewState,
    pane: &mut CPane,
) -> (CEvents, egui_test_rig::FrameOutput) {
    let mut out = CEvents::default();
    let output = rig.frame(events, |ui| {
        out = show(
            ui,
            &CFrame {
                image_id: crate::SCRATCH_IMAGE_ID,
                view,
                locale: Locale::Ru,
                analysis_open: true,
                va_bits: 64,
                xrefs: &NO_XREFS,
                listing_cursor: None,
            },
            pane,
        );
    });
    (out, output)
}

#[test]
fn the_document_is_the_body_with_symbols_and_the_editor_is_read_only() {
    let view = lifecycle_view();
    let rig = rig();
    let mut pane = CPane::default();
    let (_, output) = lifecycle_frame(&rig, vec![], &view, &mut pane);
    let crate::view::LoadState::Ready(s) = view.current_snapshot().unwrap() else { panic!() };
    assert_eq!(pane.editor.text(), pane.model.body(&s.c));
    assert!(output.has_text("void f(void) {"), "{:?}", output.texts());
    assert!(pane.editor.config.read_only && pane.editor.config.language == Language::C);
    let g = s.c.find("g()").unwrap() - "a.exe: 64-bit, decompile of 0x1000 (partial)\n".len();
    let span = pane.editor.span_at(g).expect("the callee is a symbol");
    assert!(span.link);
    assert_eq!(pane.target(span.symbol.unwrap()), Some(CTarget::Addr(0x2000)));
    assert!(pane.editor.edit(0..0, "x").is_err(), "read-only refuses edits");
}

#[test]
fn changing_c_function_while_loading_drops_the_old_document() {
    let mut view = lifecycle_view();
    let rig = rig();
    let mut pane = CPane::default();
    lifecycle_frame(&rig, vec![], &view, &mut pane);
    pane.xrefs =
        Some(XrefsPopup { addr: 0x2000, pos: egui::Pos2::ZERO, opening: false, error: None });
    assert!(view.select_function(0x1000));
    let (events, output) = lifecycle_frame(&rig, vec![], &view, &mut pane);
    assert_eq!(events, CEvents::default());
    assert!(pane.model.key.is_none(), "старый документ не рисуется во время Loading");
    assert!(pane.editor.text().is_empty() && pane.xrefs.is_none());
    assert!(!output.has_text("void f(void) {"));
}

#[test]
fn refreshed_snapshot_of_the_same_c_function_keeps_the_caret_and_addresses() {
    let mut view = lifecycle_view();
    let rig = rig();
    let mut pane = CPane::default();
    lifecycle_frame(&rig, vec![], &view, &mut pane);
    let old = pane.model.key;
    pane.editor.set_cursor(2, 3);
    pane.show_addr = true;
    view.set_snapshot(crate::SCRATCH_IMAGE_ID, 0, snap());
    lifecycle_frame(&rig, vec![], &view, &mut pane);
    assert_ne!(pane.model.key, old, "seq действительно изменился");
    assert_eq!(pane.editor.cursor(), (2, 3), "seq refresh не является новым документом");
    assert!(pane.show_addr);
    assert_eq!(pane.editor.gutter_labels().len(), 2, "addresses of the two spanned lines");
    assert!(!pane.editor.spans().is_empty(), "symbols re-supplied after the reload");
}

#[test]
fn host_keys_rename_comment_and_ask_for_xrefs_at_the_caret() {
    let view = lifecycle_view();
    let rig = rig();
    let mut pane = CPane::default();
    lifecycle_frame(&rig, vec![], &view, &mut pane);
    lifecycle_frame(&rig, vec![], &view, &mut pane);
    // Клик по `g` — фокус и каретка на имени.
    let at = pane.editor.text().find("g()").unwrap();
    let rect = pane.editor.geometry().offset_to_rect(at).expect("g is visible");
    let click = egui_test_rig::ev::click(rect.center(), Modifiers::NONE);
    let (events, _) = lifecycle_frame(&rig, click, &view, &mut pane);
    assert_eq!(events.clicked_line, Some(1), "a click on a line selects it");
    let key = |k| egui_test_rig::ev::key(k, Modifiers::NONE);
    let (events, _) = lifecycle_frame(&rig, key(EKey::N), &view, &mut pane);
    assert_eq!(events.rename, Some(0x2000), "N on a function name");
    let (events, _) = lifecycle_frame(&rig, key(EKey::Semicolon), &view, &mut pane);
    assert_eq!(events.comment, Some(0x1005), "; — the instruction of the line");
    let (events, _) = lifecycle_frame(&rig, key(EKey::X), &view, &mut pane);
    assert_eq!(events.xrefs, Some(0x2000), "X on a name — its cross-references");
    assert_eq!(pane.xrefs.as_ref().map(|p| p.addr), Some(0x2000), "the list opens");
    let (events, output) = lifecycle_frame(&rig, vec![], &view, &mut pane);
    assert_eq!(events, CEvents::default());
    assert!(
        output.has_text(Locale::Ru.t(crate::i18n::Key::StateComputing)),
        "waiting for the worker"
    );
    // Двойной клик по имени — переход.
    let dbl = egui_test_rig::ev::double_click(rect.center(), Modifiers::NONE);
    let (events, _) = lifecycle_frame(&rig, dbl, &view, &mut pane);
    assert_eq!(events.follow, Some(0x2000));
}
