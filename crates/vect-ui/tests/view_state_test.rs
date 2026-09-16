//! ViewState без окна и GPU: две вкладки, Functions текущего образа,
//! клик меняет RVA, overlay по `(image_id, rva)`.

use std::path::PathBuf;

use vect_project::ImageKind;
use vect_ui::{
    CSpan, FunctionRow, FunctionSnapshot, ImageTab, ListingInsn, LoadState, ViewState, rva_of,
};

fn tab(id: u64, name: &str, base: u64) -> ImageTab {
    ImageTab {
        image_id: id,
        name: name.into(),
        path: PathBuf::from(name),
        kind: ImageKind::Pe,
        bits: 64,
        base,
    }
}

fn row(addr: u64, base: u64, overlay: Option<&str>) -> FunctionRow {
    FunctionRow::folded(addr, base, overlay, None, None)
}

#[test]
fn two_images_two_tabs_functions_scoped_to_current() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.set_project(
        PathBuf::from("foo.vectre"),
        vec![tab(1, "foo.exe", base), tab(2, "bar.dll", base)],
    );
    assert_eq!(view.images().len(), 2);
    assert_eq!(view.current_tab(), Some(1));
    assert!(!view.library_collapsed());

    view.set_functions(
        1,
        vec![
            row(base + 0x1000, base, Some("DllMain")),
            row(base + 0x2000, base, Some("foo_export")),
        ],
    );
    view.set_functions(2, vec![row(base + 0x1000, base, Some("DllMain"))]);

    let LoadState::Ready(rows) = view.current_functions().unwrap() else {
        panic!("functions of tab 1");
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].name, "DllMain");
    assert_eq!(rows[0].rva, 0x1000);

    assert!(view.select_tab(2));
    let LoadState::Ready(rows) = view.current_functions().unwrap() else {
        panic!("functions of tab 2");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "DllMain");
    assert_eq!(view.current_tab(), Some(2));
}

#[test]
fn click_changes_current_rva() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.set_scratch(tab(1, "foo.exe", base));
    view.set_functions(1, vec![row(base + 0x1000, base, None), row(base + 0x2A00, base, None)]);
    assert_eq!(view.current_rva(), Some(0x1000));
    assert!(view.select_function(0x2A00));
    assert_eq!(view.current_rva(), Some(0x2A00));
    assert_eq!(view.current_row().unwrap().addr, base + 0x2A00);
    assert!(!view.select_function(0xDEAD));
    assert_eq!(view.current_rva(), Some(0x2A00));
}

#[test]
fn overlay_names_are_per_image_id_and_rva_not_va() {
    let base_a = 0x1400_0000;
    let base_b = 0x1800_0000;
    let mut view = ViewState::new();
    view.set_project(
        PathBuf::from("foo.vectre"),
        vec![tab(1, "a.exe", base_a), tab(2, "b.dll", base_b)],
    );
    view.set_overlay_name(1, 0x1000, "alpha");
    view.set_overlay_name(2, 0x1000, "beta");

    let va_a = base_a + 0x1000;
    let va_b = base_b + 0x1000;
    assert_eq!(rva_of(va_a, base_a), 0x1000);
    assert_eq!(rva_of(va_b, base_b), 0x1000);

    let a = FunctionRow::folded(va_a, base_a, view.overlay_name(1, 0x1000), None, None);
    let b = FunctionRow::folded(va_b, base_b, view.overlay_name(2, 0x1000), None, None);
    assert_eq!(a.name, "alpha");
    assert_eq!(b.name, "beta");
    assert_eq!(a.rva, b.rva);
    assert_ne!(view.overlay_name(1, 0x1000), view.overlay_name(2, 0x1000));
    // Тот же номер, что VA, на образе A не ищется как overlay-ключ.
    assert_eq!(view.overlay_name(1, va_a), None);

    view.set_functions(1, vec![a]);
    view.set_functions(2, vec![b]);
    view.select_tab(1);
    assert_eq!(view.current_row().unwrap().name, "alpha");
    view.select_tab(2);
    assert_eq!(view.current_row().unwrap().name, "beta");
}

#[test]
fn snapshot_follows_current_function() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.set_scratch(tab(1, "foo.exe", base));
    view.set_functions(
        1,
        vec![row(base + 0x1000, base, Some("one")), row(base + 0x2000, base, Some("two"))],
    );
    view.set_snapshot(
        1,
        0x1000,
        FunctionSnapshot { listing: "list one".into(), c: "c one".into(), ..Default::default() },
    );
    let LoadState::Ready(snap) = view.current_snapshot().unwrap() else {
        panic!("snap 1000");
    };
    assert_eq!(snap.listing, "list one");
    view.select_function(0x2000);
    assert!(view.current_snapshot().is_none());
    view.set_snapshot_loading(1, 0x2000);
    assert!(matches!(view.current_snapshot(), Some(LoadState::Loading)));
}

#[test]
fn scratch_collapses_library() {
    let mut view = ViewState::new();
    view.set_scratch(tab(0, "solo.exe", 0x400000));
    assert!(view.library_collapsed());
    assert_eq!(view.images().len(), 1);
    assert_eq!(view.current_tab(), Some(0));
}

fn snap_with_spans(spans: Vec<CSpan>) -> FunctionSnapshot {
    FunctionSnapshot {
        listing: "list".into(),
        listing_insns: vec![
            ListingInsn { addr: 0x1400_1244, bytes: "90".into(), text: "nop".into() },
            ListingInsn { addr: 0x1400_1248, bytes: "90".into(), text: "nop".into() },
        ],
        c: "#include\nint sub() {\n    return a0;\n}\n".into(),
        c_header_lines: 0,
        spans,
        hex: String::new(),
    }
}

fn view_with_snap(snap: FunctionSnapshot) -> ViewState {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.set_scratch(tab(1, "foo.exe", base));
    view.set_functions(1, vec![row(base + 0x1000, base, Some("one"))]);
    view.set_snapshot(1, 0x1000, snap);
    view
}

#[test]
fn select_c_line_highlights_listing_addrs_from_spans() {
    let mut view = view_with_snap(snap_with_spans(vec![
        CSpan { line: 3, addrs: vec![0x1400_1244, 0x1400_1248] },
        CSpan { line: 5, addrs: vec![0x1400_1250] },
    ]));
    assert_eq!(view.select_c_line(3), vec![0x1400_1244, 0x1400_1248]);
    assert_eq!(view.highlighted_listing_addrs(), &[0x1400_1244, 0x1400_1248]);
    assert_eq!(view.highlighted_c_lines(), &[3]);
}

#[test]
fn select_listing_highlights_c_lines_from_spans() {
    let mut view = view_with_snap(snap_with_spans(vec![
        CSpan { line: 3, addrs: vec![0x1400_1244] },
        CSpan { line: 4, addrs: vec![0x1400_1248] },
        CSpan { line: 7, addrs: vec![0x1400_1244] },
    ]));
    assert_eq!(view.select_listing(0x1400_1244), vec![3, 7]);
    assert_eq!(view.highlighted_c_lines(), &[3, 7]);
    assert_eq!(view.highlighted_listing_addrs(), &[0x1400_1244]);
}

#[test]
fn empty_span_addrs_do_not_invent_a_map() {
    let snap = snap_with_spans(vec![CSpan { line: 3, addrs: vec![] }]);
    assert!(!snap.listing.is_empty());
    assert!(!snap.c.is_empty());
    let mut view = view_with_snap(snap);
    assert!(view.select_c_line(3).is_empty());
    assert!(view.highlighted_listing_addrs().is_empty());
    assert_eq!(view.highlighted_c_lines(), &[3]);
    assert!(view.select_listing(0x1400_1244).is_empty());
    assert!(view.highlighted_c_lines().is_empty());
    assert_eq!(view.highlighted_listing_addrs(), &[0x1400_1244]);
}

#[test]
fn selecting_another_function_clears_span_highlight() {
    let base = 0x1400_0000;
    let mut view =
        view_with_snap(snap_with_spans(vec![CSpan { line: 3, addrs: vec![0x1400_1244] }]));
    view.set_functions(
        1,
        vec![row(base + 0x1000, base, Some("one")), row(base + 0x2000, base, Some("two"))],
    );
    assert_eq!(view.select_c_line(3), vec![0x1400_1244]);
    assert!(view.select_function(0x2000));
    assert!(view.highlighted_listing_addrs().is_empty());
    assert!(view.highlighted_c_lines().is_empty());
}
