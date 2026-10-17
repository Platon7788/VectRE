//! ViewState без окна и GPU: две вкладки, Functions текущего образа,
//! клик меняет RVA, overlay по `(image_id, rva)`.

use std::path::PathBuf;

use vect_project::ImageKind;
use vect_ui::{
    CSpan, CfgBlock, CfgEdgeKind, ExportRow, FunctionRow, FunctionSnapshot, ImageTab, ImportRow,
    ListingInsn, LoadState, LocalTypeKind, SearchHit, TypeRow, ViewState, ViewStatus, XrefRow,
    layout_cfg, parse_import_ref, rva_of,
};

fn tab(id: u64, name: &str, base: u64) -> ImageTab {
    ImageTab {
        image_id: id,
        name: name.into(),
        path: PathBuf::from(name),
        kind: ImageKind::Pe,
        bits: 64,
        base,
        entry: None,
        sha256: [0u8; 32],
    }
}

fn row(addr: u64, base: u64, overlay: Option<&str>) -> FunctionRow {
    FunctionRow::folded(addr, base, overlay, None)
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
        None,
    );
    view.set_functions(2, vec![row(base + 0x1000, base, Some("DllMain"))], None);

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
    view.add_scratch(tab(1, "foo.exe", base));
    view.set_functions(
        1,
        vec![row(base + 0x1000, base, None), row(base + 0x2A00, base, None)],
        None,
    );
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

    let a = FunctionRow::folded(va_a, base_a, view.overlay_name(1, 0x1000), None);
    let b = FunctionRow::folded(va_b, base_b, view.overlay_name(2, 0x1000), None);
    assert_eq!(a.name, "alpha");
    assert_eq!(b.name, "beta");
    assert_eq!(a.rva, b.rva);
    assert_ne!(view.overlay_name(1, 0x1000), view.overlay_name(2, 0x1000));
    // Тот же номер, что VA, на образе A не ищется как overlay-ключ.
    assert_eq!(view.overlay_name(1, va_a), None);

    view.set_functions(1, vec![a], None);
    view.set_functions(2, vec![b], None);
    view.select_tab(1);
    assert_eq!(view.current_row().unwrap().name, "alpha");
    view.select_tab(2);
    assert_eq!(view.current_row().unwrap().name, "beta");
}

#[test]
fn snapshot_follows_current_function() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", base));
    view.set_functions(
        1,
        vec![row(base + 0x1000, base, Some("one")), row(base + 0x2000, base, Some("two"))],
        None,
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
    view.add_scratch(tab(0, "solo.exe", 0x400000));
    assert!(view.library_collapsed());
    assert_eq!(view.images().len(), 1);
    assert_eq!(view.current_tab(), Some(0));
}

fn snap_with_spans(spans: Vec<CSpan>) -> FunctionSnapshot {
    FunctionSnapshot {
        light: false,
        listing: "list".into(),
        listing_insns: vec![
            ListingInsn { addr: 0x1400_1244, bytes: "90".into(), text: "nop".into(), line: None },
            ListingInsn { addr: 0x1400_1248, bytes: "90".into(), text: "nop".into(), line: None },
        ],
        listing_prev: Vec::new(),
        listing_prev_name: String::new(),
        listing_next: Vec::new(),
        listing_next_name: String::new(),
        c: "#include\nint sub() {\n    return a0;\n}\n".into(),
        c_header_lines: 0,
        spans,
        c_symbols: Vec::new(),
        c_truncated: None,
        cfg: Vec::new(),
        cfg_conditional: Default::default(),
        cfg_entry: None,
        xrefs_from: Vec::new(),
        xrefs_to: Vec::new(),
        suspicious_kinds: 0,
        names_version: 0,
        seq: 0,
    }
}

fn view_with_snap(snap: FunctionSnapshot) -> ViewState {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", base));
    view.set_functions(1, vec![row(base + 0x1000, base, Some("one"))], None);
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
        None,
    );
    assert_eq!(view.select_c_line(3), vec![0x1400_1244]);
    assert!(view.select_function(0x2000));
    assert!(view.highlighted_listing_addrs().is_empty());
    assert!(view.highlighted_c_lines().is_empty());
}

fn block(id: u32, start: u64, succs: Vec<u32>) -> CfgBlock {
    CfgBlock { id, start, end: start + 0x10, succs }
}

fn snap_with_cfg(entry: Option<u32>, cfg: Vec<CfgBlock>) -> FunctionSnapshot {
    FunctionSnapshot {
        listing: "list".into(),
        listing_insns: cfg
            .iter()
            .map(|b| ListingInsn {
                addr: b.start,
                bytes: "90".into(),
                text: "nop".into(),
                line: None,
            })
            .collect(),
        c: String::new(),
        cfg,
        cfg_entry: entry,
        ..Default::default()
    }
}

#[test]
fn cfg_snapshot_has_edges() {
    let snap = snap_with_cfg(
        Some(0),
        vec![
            block(0, 0x1400_1000, vec![1, 2]),
            block(1, 0x1400_1010, vec![3]),
            block(2, 0x1400_1020, vec![3]),
            block(3, 0x1400_1030, vec![]),
        ],
    );
    assert!(snap.cfg.iter().any(|b| !b.succs.is_empty()), "snapshot has edges");
    let layout = layout_cfg(&snap.cfg, snap.cfg_entry);
    assert!(!layout.edges.is_empty(), "layout has edges");
    assert_eq!(layout.nodes.len(), 4);
}

#[test]
fn empty_cfg_is_placeholder_not_a_fake_graph() {
    let layout = layout_cfg(&[], None);
    assert!(layout.nodes.is_empty());
    assert!(layout.edges.is_empty());
}

#[test]
fn layered_layout_y_is_rpo_and_branch_kinds() {
    // succs[0] taken, succs[1] fall. DFS visits taken first.
    // postorder: 3, 1, 2, 0 → RPO: 0, 2, 1, 3.
    let cfg = vec![
        block(0, 0x1000, vec![1, 2]),
        block(1, 0x1010, vec![3]),
        block(2, 0x1020, vec![3]),
        block(3, 0x1030, vec![]),
    ];
    let layout = vect_ui::layout_cfg_with_conditionals(&cfg, Some(0), &[0].into());
    let node = |id: u32| layout.nodes.iter().find(|n| n.id == id).expect("node");
    assert_eq!(node(0).y, 0);
    // Binary branch: taken+fall share one layer under the parent.
    assert_eq!(node(1).y, node(2).y);
    assert_eq!(node(1).y, 1);
    assert!(node(3).y > node(1).y);
    assert_ne!(node(1).x, node(2).x, "taken/fall side by side");
    let mut seen = std::collections::BTreeSet::new();
    for n in &layout.nodes {
        assert!(seen.insert((n.y, n.x)), "overlap at layer {} slot {}", n.y, n.x);
    }
    let kind = |f: u32, to: u32| {
        layout.edges.iter().find(|e| e.from == f && e.to == to).map(|e| e.kind).expect("edge")
    };
    assert_eq!(kind(0, 1), CfgEdgeKind::Taken);
    assert_eq!(kind(0, 2), CfgEdgeKind::Fall);
    assert_eq!(kind(1, 3), CfgEdgeKind::Uncond);
    assert_eq!(kind(2, 3), CfgEdgeKind::Uncond);
}

#[test]
fn back_edge_when_succ_rpo_leq_from_rpo() {
    let cfg =
        vec![block(0, 0x1000, vec![1]), block(1, 0x1010, vec![0, 2]), block(2, 0x1020, vec![])];
    let layout = layout_cfg(&cfg, Some(0));
    let back = layout.edges.iter().find(|e| e.from == 1 && e.to == 0).expect("back-edge");
    assert_eq!(back.kind, CfgEdgeKind::Back);
    let fall = layout.edges.iter().find(|e| e.from == 1 && e.to == 2).expect("fall");
    assert_eq!(fall.kind, CfgEdgeKind::Uncond);
}

#[test]
fn click_code_xref_selects_that_function_same_image() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", base));
    view.set_functions(
        1,
        vec![row(base + 0x1000, base, Some("busy")), row(base + 0x2000, base, Some("one"))],
        None,
    );
    view.set_snapshot(
        1,
        0x1000,
        FunctionSnapshot {
            listing: "list".into(),
            listing_prev: Vec::new(),
            listing_prev_name: String::new(),
            listing_next: Vec::new(),
            listing_next_name: String::new(),
            xrefs_to: vec![XrefRow { addr: base + 0x2000, rva: 0x2000, name: "one".into() }],
            ..Default::default()
        },
    );
    assert_eq!(view.current_rva(), Some(0x1000));
    let LoadState::Ready(snap) = view.current_snapshot().unwrap() else {
        panic!("snap");
    };
    let xref = snap.xrefs_to[0].clone();
    assert_eq!(xref.name, "one");
    assert_eq!(xref.rva, 0x2000);
    assert!(view.select_function(xref.rva), "click xref selects the callee");
    assert_eq!(view.current_rva(), Some(0x2000));
    assert_eq!(view.current_row().unwrap().name, "one");
    assert_eq!(view.current_tab(), Some(1));
}

#[test]
fn select_graph_block_sets_listing_highlight_to_block_start() {
    let mut view = view_with_snap(snap_with_cfg(
        Some(0),
        vec![block(0, 0x1400_1000, vec![1]), block(1, 0x1400_1010, vec![])],
    ));
    assert!(view.select_graph_block(0x1400_1000).is_empty());
    assert_eq!(view.highlighted_listing_addrs(), &[0x1400_1000]);
}

#[test]
fn click_search_hit_selects_containing_function_and_listing() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", base));
    view.set_functions(
        1,
        vec![row(base + 0x1000, base, Some("busy")), row(base + 0x2000, base, Some("one"))],
        None,
    );
    view.set_snapshot(1, 0x1000, FunctionSnapshot { listing: "list".into(), ..Default::default() });
    let hit = SearchHit {
        addr: base + 0x2010,
        rva: 0x2010,
        kind: vect_db::HitKind::Insn,
        section: ".text".into(),
        text: "xor eax, eax".into(),
        func_rva: Some(0x2000),
    };
    view.select_search_hit(&hit);
    assert_eq!(view.current_rva(), Some(0x2000));
    assert_eq!(view.current_row().unwrap().name, "one");
    assert_eq!(view.highlighted_listing_addrs(), &[base + 0x2010]);
}

#[test]
fn click_import_of_sibling_selects_that_tab_and_function() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.set_project(
        PathBuf::from("foo.vectre"),
        vec![tab(1, "foo.exe", base), tab(2, "bar.dll", base)],
    );
    view.set_functions(1, vec![row(base + 0x1000, base, Some("main"))], None);
    view.set_functions(
        2,
        vec![
            row(base + 0x1000, base, Some("DllMain")),
            row(base + 0x2000, base, Some("foo_export")),
        ],
        None,
    );
    assert_eq!(view.current_tab(), Some(1));
    assert!(view.click_import("bar.dll!foo_export"));
    assert_eq!(view.current_tab(), Some(2));
    assert_eq!(view.current_rva(), Some(0x2000));
    assert_eq!(view.current_row().unwrap().name, "foo_export");
    assert!(view.status().is_none());
}

#[test]
fn click_import_ordn_selects_ordinal_export() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.set_project(
        PathBuf::from("foo.vectre"),
        vec![tab(1, "foo.exe", base), tab(2, "bar.dll", base)],
    );
    view.set_functions(1, vec![row(base + 0x1000, base, Some("main"))], None);
    view.set_functions(
        2,
        vec![FunctionRow::folded(base + 0x4000, base, None, Some("ord_4"))],
        None,
    );
    assert!(view.click_import("bar.dll!Ord4"));
    assert_eq!(view.current_tab(), Some(2));
    assert_eq!(view.current_rva(), Some(0x4000));
    assert_eq!(view.current_row().unwrap().name, "ord_4");
}

#[test]
fn click_import_not_in_project_sets_status_and_does_not_open_system32() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.set_project(
        PathBuf::from("foo.vectre"),
        vec![tab(1, "foo.exe", base), tab(2, "bar.dll", base)],
    );
    view.set_functions(1, vec![row(base + 0x1000, base, Some("main"))], None);
    view.set_functions(2, vec![row(base + 0x2000, base, Some("foo_export"))], None);
    assert!(!view.click_import("KERNEL32.dll!GetProcAddress"));
    assert_eq!(view.status(), Some(ViewStatus::NotInProject));
    assert_eq!(view.current_tab(), Some(1));
    assert_eq!(view.current_rva(), Some(0x1000));
}

#[test]
fn click_import_in_c_line_of_sibling_switches_tab() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.set_project(
        PathBuf::from("foo.vectre"),
        vec![tab(1, "foo.exe", base), tab(2, "bar.dll", base)],
    );
    view.set_functions(1, vec![row(base + 0x1000, base, Some("main"))], None);
    view.set_functions(2, vec![row(base + 0x2000, base, Some("foo_export"))], None);
    view.set_snapshot(
        1,
        0x1000,
        FunctionSnapshot {
            listing: "list".into(),
            listing_insns: vec![ListingInsn {
                addr: base + 0x1010,
                bytes: "FF 15".into(),
                text: "call qword [rip+..]  bar.dll!foo_export".into(),
                line: None,
            }],
            c: "int main() {\n    bar.dll!foo_export();\n}\n".into(),
            c_header_lines: 0,
            ..Default::default()
        },
    );
    assert!(view.click_import_in_c_line(2));
    assert_eq!(view.current_tab(), Some(2));
    assert_eq!(view.current_row().unwrap().name, "foo_export");

    view.select_tab(1);
    assert!(view.click_import_in_listing(base + 0x1010));
    assert_eq!(view.current_tab(), Some(2));
}

#[test]
fn parse_import_ref_accepts_mod_name_and_ordn_not_c_operators() {
    assert_eq!(
        parse_import_ref("    bar.dll!foo_export();"),
        Some(("bar.dll".into(), "foo_export".into()))
    );
    assert_eq!(parse_import_ref("call bar.dll!Ord4"), Some(("bar.dll".into(), "Ord4".into())));
    assert_eq!(parse_import_ref("if (!flag)"), None);
    assert_eq!(parse_import_ref("a != b"), None);
}

#[test]
fn catalog_is_per_image_and_a_new_scratch_tab_has_none_yet() {
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", 0x1400_0000));
    assert!(view.needs_catalog_load(1));
    assert_eq!(view.catalog_version(1), 0, "never requested");
    view.set_catalog_loading(1);
    assert!(!view.needs_catalog_load(1));
    assert_eq!(view.catalog_version(1), 1, "every catalog state bumps the version");
    view.set_catalog(
        1,
        vec![ImportRow {
            iat_addr: 0x1400_3000,
            ordinal: None,
            name: "GetProcAddress".into(),
            library: "KERNEL32.dll".into(),
            delay: false,
            importer: None,
        }],
        vec![ExportRow {
            name: "DriverEntry".into(),
            aliases: Vec::new(),
            addr: 0x1400_1000,
            ordinal: 1,
            is_entry: true,
        }],
        Ok(vec![TypeRow {
            id: 3,
            name: "point".into(),
            size: 8,
            kind: LocalTypeKind::Struct,
            definition: "struct point".into(),
        }]),
    );
    match view.current_imports() {
        Some(LoadState::Ready(rows)) => {
            assert_eq!(rows[0].name, "GetProcAddress");
            assert_eq!(rows[0].library, "KERNEL32.dll");
        }
        other => panic!("{other:?}"),
    }
    match view.current_exports() {
        Some(LoadState::Ready(rows)) => assert!(rows[0].is_entry),
        other => panic!("{other:?}"),
    }
    match view.current_types() {
        Some(LoadState::Ready(rows)) => assert_eq!(rows[0].name, "point"),
        other => panic!("{other:?}"),
    }
    assert_eq!(view.catalog_version(1), 2);
    view.set_catalog(1, vec![], vec![], Err("pdb: truncated".into()));
    assert!(matches!(view.current_types(), Some(LoadState::Failed(_))));
    assert!(matches!(view.current_imports(), Some(LoadState::Ready(r)) if r.is_empty()));
    assert_eq!(view.catalog_version(1), 3);
    view.set_catalog_failed(1, "boom");
    assert_eq!(view.catalog_version(1), 4);
    view.add_scratch(tab(2, "bar.exe", 0x1800_0000));
    assert!(view.current_imports().is_none());
    assert!(view.needs_catalog_load(2));
    assert_eq!(view.catalog_version(2), 0, "per image");
}

#[test]
fn snapshots_version_bumps_on_every_map_change_and_not_on_selection() {
    // Навигатор кэширует статусы колонок по этой версии: любое изменение
    // карты снимков или списка функций обязано её поднять, выбор функции — нет.
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", base));
    let v0 = view.snapshots_version();
    view.set_functions(
        1,
        vec![row(base + 0x1000, base, Some("one")), row(base + 0x2000, base, Some("two"))],
        None,
    );
    let v1 = view.snapshots_version();
    assert!(v1 > v0, "functions list is part of the map");

    view.select_function(0x2000);
    assert_eq!(view.snapshots_version(), v1, "selection does not touch the map");

    view.set_snapshot_loading(1, 0x1000);
    let v2 = view.snapshots_version();
    assert!(v2 > v1);
    view.set_snapshot(1, 0x1000, FunctionSnapshot { listing: "l".into(), ..Default::default() });
    let v3 = view.snapshots_version();
    assert!(v3 > v2);
    view.set_snapshot_failed(1, 0x2000, "nope");
    let v4 = view.snapshots_version();
    assert!(v4 > v3);
    view.set_snapshot_loading(1, 0x2000);
    view.clear_snapshot_if_loading(1, 0x2000);
    let v5 = view.snapshots_version();
    assert!(v5 > v4);
    view.remove_image_tab(1);
    assert!(view.snapshots_version() > v5);
}

#[test]
fn no_snapshot_is_asked_while_the_function_list_is_still_partial() {
    // Гонка пула: discovery ещё идёт на одном потоке воркера, образ ещё не в
    // `opened`, а UI уже выбрал первую функцию из частичного списка и просил
    // снимок → «image is not loaded» навсегда. Пока список частичный —
    // снимков не просим; финальный список снимает запрет.
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", base));
    view.set_functions_partial(1, vec![row(base + 0x1000, base, Some("one"))]);
    assert_eq!(view.current_rva(), Some(0x1000), "the live fill still selects a function");
    assert_eq!(view.needs_snapshot(), None, "…but does not ask for its snapshot yet");

    view.set_functions(
        1,
        vec![row(base + 0x1000, base, Some("one")), row(base + 0x2000, base, Some("two"))],
        None,
    );
    assert_eq!(view.needs_snapshot().map(|(_, _, rva)| rva), Some(0x1000));
}

#[test]
fn a_transient_not_loaded_failure_is_forgotten_when_the_list_becomes_final() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", base));
    view.set_functions_partial(1, vec![row(base + 0x1000, base, Some("one"))]);
    view.set_snapshot_failed(1, 0x1000, "image is not loaded");
    view.set_functions(1, vec![row(base + 0x1000, base, Some("one"))], None);
    assert_eq!(
        view.needs_snapshot().map(|(_, _, rva)| rva),
        Some(0x1000),
        "a failure caused by the race is not terminal"
    );
}

#[test]
fn renaming_a_function_updates_its_row_overlay_and_reprints_its_snapshot() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", base));
    view.set_functions(1, vec![row(base + 0x1000, base, None)], None);
    let printed = FunctionSnapshot {
        listing: "old".into(),
        names_version: view.names_version(1),
        ..Default::default()
    };
    view.set_snapshot(1, 0x1000, printed);
    assert_eq!(view.current_row().unwrap().name, "sub_14001000");
    assert_eq!(view.needs_snapshot(), None);

    assert!(view.rename_function(1, 0x1000, "parse_header"));
    assert_eq!(view.current_row().unwrap().name, "parse_header");
    assert_eq!(view.overlay_name(1, 0x1000), Some("parse_header"));
    assert_eq!(
        view.needs_snapshot().map(|(_, _, rva)| rva),
        Some(0x1000),
        "the snapshot carried the old name; it is re-asked (RV-H H3)"
    );
    assert!(view.has_displayable_snapshot(1, 0x1000), "and shown until the reprint arrives");
    assert!(!view.rename_function(1, 0x9999, "nope"), "unknown rva is refused");
}

#[test]
fn comments_are_per_image_by_address_and_an_empty_text_removes_one() {
    // Комментарий из листинга (`;`): хранится на образ по VA, пустой текст
    // снимает его; карта образа уходит воркеру целиком, как имена; закрытие
    // вкладки её отпускает.
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", base));
    view.add_scratch(tab(2, "bar.dll", base));
    assert!(view.comments_of(1).is_empty());
    assert!(view.set_comment(1, base + 0x1000, "init"));
    assert!(view.set_comment(1, base + 0x1010, "loop head"));
    assert!(!view.set_comment(1, base + 0x1000, "init"), "the same text changes nothing");
    assert!(view.set_comment(2, base + 0x1000, "other image"));
    assert_eq!(view.comment(1, base + 0x1000), Some("init"));
    assert_eq!(view.comment(2, base + 0x1000), Some("other image"));
    assert_eq!(view.comment(1, base + 0x1004), None);
    let map = view.comments_of(1);
    assert_eq!(map.len(), 2);
    assert_eq!(map.get(&(base + 0x1010)).map(String::as_str), Some("loop head"));

    assert!(view.set_comment(1, base + 0x1000, "  "), "blank text removes the comment");
    assert_eq!(view.comment(1, base + 0x1000), None);
    assert!(!view.set_comment(1, base + 0x1000, ""), "removing a missing one is a no-op");
    assert_eq!(view.comments_of(1).len(), 1);

    view.remove_image_tab(2);
    assert!(view.comments_of(2).is_empty(), "closing the tab drops its comments");
    assert_eq!(view.comments_of(1).len(), 1, "the other image keeps its own");
}

/// B9a+: `queue_pending_comments` держит RVA-карту до открытия образа;
/// `set_image_meta` разгружает свою часть через VA = base + rva. Другие
/// image_id остаются в очереди; повторное открытие того же image_id ничего
/// не меняет — записи уже перенесены.
#[test]
fn pending_comments_drain_into_view_on_set_image_meta() {
    use std::collections::BTreeMap;
    let id_a = 1u64;
    let id_b = 2u64;
    let base_a = 0x1400_0000u64;
    let base_b = 0x0040_0000u64;
    let mut view = ViewState::new();
    view.add_scratch(tab(id_a, "a.exe", 0));
    view.add_scratch(tab(id_b, "b.exe", 0));

    let mut pending: BTreeMap<(u64, u64), String> = BTreeMap::new();
    pending.insert((id_a, 0x1000), "entry check".into());
    pending.insert((id_a, 0x1010), "loop head".into());
    pending.insert((id_b, 0x2000), "vtable ptr".into());
    pending.insert((99, 0x3000), "unknown image".into()); // никогда не откроется в этой сессии
    view.queue_pending_comments(pending);
    assert_eq!(view.pending_comments_len(), 4);

    // Открытие A: две записи A уходят в VA-карту, B и 99 остаются.
    view.set_image_meta(id_a, 64, base_a);
    assert_eq!(view.comment(id_a, base_a + 0x1000), Some("entry check"));
    assert_eq!(view.comment(id_a, base_a + 0x1010), Some("loop head"));
    assert_eq!(view.pending_comments_len(), 2);
    assert_eq!(view.comment(id_b, base_b + 0x2000), None, "B ещё не открыт");

    // Открытие B: его запись уходит; 99 остаётся.
    view.set_image_meta(id_b, 64, base_b);
    assert_eq!(view.comment(id_b, base_b + 0x2000), Some("vtable ptr"));
    assert_eq!(view.pending_comments_len(), 1);

    // Повторный set_image_meta A ничего не сдвигает — pending A уже пуст.
    view.set_image_meta(id_a, 64, base_a);
    assert_eq!(view.pending_comments_len(), 1);
}

/// B9a+ / MP-1: ожидающие комментарии проекта живут, пока он открыт:
/// открытие другого проекта рядом их не трогает, закрытие их проекта —
/// снимает.
#[test]
fn set_project_clears_pending_comments_of_the_previous_project() {
    use std::collections::BTreeMap;
    let id = 7u64;
    let mut view = ViewState::new();
    view.set_project(PathBuf::from("old.vectre"), Vec::new());
    let mut pending: BTreeMap<(u64, u64), String> = BTreeMap::new();
    pending.insert((id, 0x1000), "will die".into());
    view.queue_pending_comments(pending);
    assert_eq!(view.pending_comments_len(), 1);

    view.set_project(PathBuf::from("new.vectre"), Vec::new());
    assert_eq!(view.pending_comments_len(), 1, "another project open next to it keeps them");
    view.close_project(std::path::Path::new("old.vectre"));
    assert_eq!(view.pending_comments_len(), 0, "pending закрытого проекта не переносится");
}

/// UI-V-13: строки держатся по адресу, поиск строки — бинарный: список в
/// произвольном порядке приходит отсортированным, соседи и владелец адреса
/// находятся без прохода по всем строкам.
#[test]
fn rows_are_kept_by_address_and_found_by_rva_and_address() {
    let base = 0x1400_0000;
    let mut view = ViewState::new();
    view.add_scratch(tab(1, "foo.exe", base));
    view.set_functions(
        1,
        vec![
            row(base + 0x3000, base, Some("c")),
            row(base + 0x1000, base, Some("a")),
            row(base + 0x2000, base, Some("b")),
        ],
        None,
    );
    let LoadState::Ready(rows) = view.functions_of(1).unwrap() else { panic!() };
    let addrs: Vec<u64> = rows.iter().map(|r| r.addr).collect();
    assert_eq!(addrs, vec![base + 0x1000, base + 0x2000, base + 0x3000]);
    assert!(view.select_function(0x2000));
    assert_eq!(view.current_row().unwrap().name, "b");
    assert_eq!(view.neighbor_function_addrs(), (Some(base + 0x1000), Some(base + 0x3000)));
    assert_eq!(view.function_row_for_addr(base + 0x2fff).unwrap().name, "b");
    assert_eq!(view.function_row_for_addr(base + 0x0fff), None);
    assert_eq!(view.row_index(1, 0x3000), Some(2));
    assert_eq!(view.row_index(1, 0x2500), None);
    assert!(!view.select_function(0x2500));
}
