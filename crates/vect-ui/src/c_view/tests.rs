use super::*;
use crate::view::{CSpan, XrefRow};
use egui_listing::EditableRole;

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
    let m = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &snap(), 0x1000, "f");
    let s = snap();
    assert_eq!(m.line_count(), 5);
    assert!(m.partial, "banner says partial");
    assert_eq!(m.line(&s.c, 0), Some(("void f(void) {", false)));
    assert_eq!(m.line(&s.c, 2), Some(("    b */", true)), "inside the block comment");
    assert_eq!(m.line(&s.c, 4), Some(("  diagnostics: none", false)));
    assert_eq!(m.diag_from, Some(4));
    assert_eq!(m.line_addr(1), Some(0x1005), "the lower span address");
    assert_eq!(m.line_addr(0), None);
    assert_eq!(m.line_of_addr(0x1010), Some(1));
    assert_eq!(m.line_of_addr(0x1012), Some(1), "inside the instruction");
    assert_eq!(m.line_of_addr(0x1020), Some(3));
    assert_eq!(m.line_of_addr(0x4000), None, "outside the function");
    assert_eq!(m.name_addr("g"), Some(0x2000));
    assert_eq!(m.name_addr("f"), Some(0x1000));
}

#[test]
fn lines_link_callees_and_auto_names_and_the_version_moves() {
    let s = snap();
    let m = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &s, 0x1000, "f");
    let xrefs = XrefCache::new();
    let mut comments = BTreeMap::new();
    comments.insert(0x1005u64, "note".to_owned());
    let src = CSource {
        c: &s.c,
        model: &m,
        data_names: None,
        comments: Some(&comments),
        xrefs: &xrefs,
        highlighted: &[2],
        names_version: 1,
        comments_version: 1,
        data_names_version: 0,
        functions: &[],
        names: crate::listing_source::NameTips::default(),
    };
    let mut line = egui_listing::Line::default();
    src.build_line(1, &mut LineBuilder::new(&mut line));
    let g = line.operands.iter().find(|t| t.text == "g").expect("callee token");
    assert_eq!(g.symbol, Some(SymbolId(0x2000)));
    assert_eq!(line.address, Some(0x1005));
    assert_eq!(line.comment.as_ref().map(|c| c.text.as_str()), Some("note"));
    assert!(src.line_mark(1).is_some() && src.line_mark(0).is_none());
    assert_eq!(src.resolve_symbol("dword_1400A000"), Some(0x1400_A000));
    let v = src.version();
    let renamed = CSource { names_version: 2, ..src };
    assert_ne!(renamed.version(), v, "a rename moves the version");
    let commented = CSource { comments_version: 2, ..renamed };
    assert_ne!(commented.version(), renamed.version(), "a comment moves the version");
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

fn lifecycle_frame(
    rig: &egui_test_rig::Rig,
    view: &ViewState,
    pane: &mut CPane,
) -> (Option<egui_listing::ListingEvents>, egui_test_rig::FrameOutput) {
    let mut events = None;
    let output = rig.frame(vec![], |ui| {
        events = show(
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
    (events, output)
}

#[test]
fn changing_c_function_while_loading_resets_state_and_returns_actual_editor_draft_once() {
    let mut view = lifecycle_view();
    let rig = egui_test_rig::Rig::new([800.0, 600.0]);
    let mut pane = CPane::default();
    lifecycle_frame(&rig, &view, &mut pane);
    let crate::view::LoadState::Ready(snapshot) = view.current_snapshot().unwrap() else {
        panic!()
    };
    let source = CSource {
        c: &snapshot.c,
        model: &pane.model,
        data_names: None,
        comments: None,
        xrefs: &NO_XREFS,
        highlighted: &[],
        names_version: view.names_version(crate::SCRATCH_IMAGE_ID),
        comments_version: view.comments_version(),
        data_names_version: 0,
        functions: &[],
        names: crate::listing_source::NameTips::default(),
    };
    assert!(pane.state.begin_edit(&source, &config(64), 1, EditableRole::Comment, None));
    *pane.state.edit_buffer_mut().unwrap() = "  draft 界😀 e\u{301}  ".into();
    pane.state.font_size = Some(17.0);
    pane.state.hide_addr = false;
    pane.state.selection.replace_ranges(std::iter::once(1..3));
    assert!(view.select_function(0x1000));
    let (events, output) = lifecycle_frame(&rig, &view, &mut pane);
    let interrupted = events.unwrap().edit_interrupted.unwrap();
    assert_eq!(interrupted.reason, egui_listing::EditInterruptionReason::IdentityChanged);
    assert_eq!(interrupted.draft.buffer, "  draft 界😀 e\u{301}  ");
    assert!(pane.state.edit_context().is_none());
    assert!(pane.state.selection.is_empty());
    assert!(pane.state.char_selection().is_none() && pane.state.xrefs_popup().is_none());
    assert_eq!(pane.state.font_size, Some(17.0));
    assert!(!pane.state.hide_addr && pane.state.hide_bytes);
    assert!(pane.model.key.is_none(), "старый документ не рисуется во время Loading");
    assert!(!output.has_text("void f(void) {"));
    assert!(lifecycle_frame(&rig, &view, &mut pane).0.is_none(), "draft отдан ровно один раз");
}

#[test]
fn refreshed_snapshot_of_the_same_c_function_keeps_document_state() {
    let mut view = lifecycle_view();
    let rig = egui_test_rig::Rig::new([800.0, 600.0]);
    let mut pane = CPane::default();
    lifecycle_frame(&rig, &view, &mut pane);
    let old = pane.model.key;
    pane.state.font_size = Some(17.0);
    pane.state.hide_addr = false;
    pane.state.selection.replace_ranges(std::iter::once(1..2));
    view.set_snapshot(crate::SCRATCH_IMAGE_ID, 0, snap());
    let (events, _) = lifecycle_frame(&rig, &view, &mut pane);
    assert_ne!(pane.model.key, old, "seq действительно изменился");
    assert!(events.unwrap().edit_interrupted.is_none());
    assert!(!pane.state.selection.is_empty(), "seq refresh не является новым документом");
    assert_eq!(pane.state.font_size, Some(17.0));
    assert!(!pane.state.hide_addr);
}

#[test]
fn switching_c_function_keeps_marks_bookmarks_and_history() {
    let mut view = lifecycle_view();
    let rig = egui_test_rig::Rig::new([800.0, 600.0]);
    let mut pane = CPane::default();
    lifecycle_frame(&rig, &view, &mut pane);
    let mark = egui_listing::Mark { color: egui::Color32::RED, label: "seen".into() };
    pane.state.marks.set(0x1010, mark.clone());
    assert!(pane.state.bookmarks.toggle(0x1020, "loop"));
    pane.state.history.push(egui_listing::Anchor { address: 0x1005, viewport_offset: 3 });
    pane.state.bookmark_popup = true;
    pane.state.selection.replace_ranges(std::iter::once(1..2));
    assert!(view.select_function(0x1000));
    let (events, _) = lifecycle_frame(&rig, &view, &mut pane);
    assert!(events.is_none(), "без редактора смена функции событий не даёт");
    assert_eq!(pane.state.marks.get(0x1010), Some(&mark), "маркер по адресу пережил смену");
    assert!(pane.state.bookmarks.contains(0x1020), "закладка пережила смену");
    assert_eq!(pane.state.history.len(), 1, "история переходов пережила смену");
    assert!(pane.state.history.can_back());
    assert!(!pane.state.bookmark_popup, "всплывающие окна прежнего текста закрыты");
    assert!(pane.state.selection.is_empty(), "выделение строк прежнего текста снято");
}
