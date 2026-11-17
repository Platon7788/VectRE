use std::sync::Arc;

use vect_db::{ClassRow, ClassSource, VtableRow, VtableSlot, VtableSource};

use super::*;

const BASE_VT: u64 = 0x1_4005_0000;
const LEFT_VT: u64 = 0x1_4005_0100;
const RIGHT_VT: u64 = 0x1_4005_0200;
const BOTH_VT: u64 = 0x1_4005_0300;

fn slot(target: u64) -> VtableSlot {
    VtableSlot { target, kind: "function_entry".into(), symbol: None }
}

fn table(addr: u64, slots: &[u64]) -> VtableRow {
    VtableRow {
        addr,
        source: VtableSource::Rtti,
        tier: "proven".into(),
        classes: Vec::new(),
        symbols: Vec::new(),
        demangled: None,
        slots: slots.iter().copied().map(slot).collect(),
        ended_by: "next_header".into(),
        section: ".rdata".into(),
    }
}

fn class(name: &str, vt: &[u64], bases: &[usize], derived: &[usize]) -> ClassRow {
    ClassRow {
        key: Some(format!("k{name}")),
        key_refusal: None,
        name: name.into(),
        raw_name: Some(format!(".?AV{name}@@")),
        tier: "proven".into(),
        source: ClassSource::Rtti,
        abi: Some("msvc".into()),
        vtables: vt.to_vec(),
        bases: bases.to_vec(),
        derived: derived.to_vec(),
    }
}

/// `Base` ← `Left`, `Right`; `Both : Left, Right`; `Lone` без таблицы.
fn answer() -> Arc<VtablesAnswer> {
    Arc::new(VtablesAnswer {
        base: 0x1_4000_0000,
        end: 0x1_4010_0000,
        module: "a.exe".into(),
        rows: vec![
            table(BASE_VT, &[0x1_4000_1000]),
            table(LEFT_VT, &[0x1_4000_1000, 0x1_4000_2000]),
            table(RIGHT_VT, &[0x1_4000_3000]),
            table(BOTH_VT, &[0x1_4000_2000, 0x1_4000_4000, 0x1_4000_5000]),
        ],
        classes: vec![
            class("Base", &[BASE_VT], &[], &[1, 2]),
            class("Left", &[LEFT_VT], &[0], &[3]),
            class("Right", &[RIGHT_VT], &[0], &[3]),
            class("Both", &[BOTH_VT], &[1, 2], &[]),
            class("Lone", &[], &[], &[]),
        ],
        diagnostics: Vec::new(),
    })
}

fn names(a: u64) -> Option<String> {
    (a == 0x1_4000_1000).then(|| "Base::f".to_owned())
}

fn tree(needle: &str) -> ClsTree {
    let a = answer();
    let mut t = ClsTree::default();
    let input =
        TreeInput { answer: &a, names_version: 1, name_of: &names, bits: 64, loc: Locale::En };
    t.ensure(&input, needle);
    t
}

fn cell(n: &ClsNode, col: usize) -> String {
    let mut s = String::new();
    n.cell(col, &mut s);
    s
}

fn name_of(t: &ClsTree, id: NodeId) -> String {
    cell(t.arena.get(id).unwrap().data(), COL_NAME)
}

fn children(t: &ClsTree, id: NodeId) -> Vec<String> {
    t.arena.get(id).unwrap().children().iter().map(|&c| name_of(t, c)).collect()
}

#[test]
fn classes_form_an_inheritance_forest_with_tables_and_slots() {
    let t = tree("");
    let roots: Vec<String> = t.arena.roots().iter().map(|&r| name_of(&t, r)).collect();
    assert_eq!(roots, vec!["Base", "Lone"], "classes without bases, by name");
    assert_eq!(t.shown(), 2);
    let base = t.arena.roots()[0];
    assert_eq!(children(&t, base), vec!["vftable .rdata", "Left", "Right"]);
    let vt = t.arena.get(base).unwrap().children()[0];
    assert_eq!(children(&t, vt), vec!["[0] Base::f"], "the slot by its function name");
    let node = t.arena.get(base).unwrap().data();
    assert_eq!(cell(node, COL_ADDR), "0000000140050000");
    assert_eq!(cell(node, COL_SLOTS), "1");
    assert_eq!(cell(node, COL_SOURCE), "RTTI \u{00B7} msvc");
    assert_eq!(node.target(), Some(BASE_VT));
    let lone = t.arena.get(t.arena.roots()[1]).unwrap().data();
    assert_eq!(lone.target(), None, "no table, nowhere to go");
}

#[test]
fn multiple_inheritance_expands_under_the_first_base_only() {
    let t = tree("");
    let base = t.arena.roots()[0];
    let kids = t.arena.get(base).unwrap().children().to_vec();
    let (left, right) = (kids[1], kids[2]);
    assert_eq!(children(&t, left), vec!["vftable .rdata", "Both"]);
    assert_eq!(children(&t, right), vec!["vftable .rdata", "Both"]);
    let both_left = *t.arena.get(left).unwrap().children().last().unwrap();
    let both_right = *t.arena.get(right).unwrap().children().last().unwrap();
    assert_eq!(children(&t, both_left), vec!["vftable .rdata"], "whole under Left");
    assert!(children(&t, both_right).is_empty(), "a leaf under Right");
    let node = t.arena.get(both_right).unwrap().data();
    assert_eq!(cell(node, COL_BASES), "Left, Right");
    let tip = node.hover_text(COL_NAME).unwrap();
    assert!(tip.contains("expanded under its first base: Left"), "{tip}");
}

#[test]
fn the_class_keyword_of_a_demangled_name_is_not_shown() {
    assert_eq!(display_name("class std::exception"), "std::exception");
    assert_eq!(display_name("struct std::_Crt_new_delete"), "std::_Crt_new_delete");
    assert_eq!(display_name("union U"), "U");
    assert_eq!(display_name("classy"), "classy");
}

#[test]
fn the_filter_lists_matching_classes_flat() {
    let t = tree("both");
    let roots: Vec<String> = t.arena.roots().iter().map(|&r| name_of(&t, r)).collect();
    assert_eq!(roots, vec!["Both"]);
    assert_eq!(children(&t, t.arena.roots()[0]), vec!["vftable .rdata"]);
    let t = tree("140050100");
    let roots: Vec<String> = t.arena.roots().iter().map(|&r| name_of(&t, r)).collect();
    assert_eq!(roots, vec!["Left"], "a table address by hex");
    assert_eq!(tree("left").shown(), 2, "by name and by base: Left, Both");
    assert_eq!(tree("nothing").shown(), 0);
}

#[test]
fn expansion_survives_a_rebuild() {
    let a = answer();
    let mut t = ClsTree::default();
    let input =
        TreeInput { answer: &a, names_version: 1, name_of: &names, bits: 64, loc: Locale::En };
    t.ensure(&input, "");
    let base = t.arena.roots()[0];
    let _ = t.arena.set_expanded(base, true);
    t.record_expand(base);
    t.state.set_sort(Some((COL_NAME, false)));
    t.ensure(&input, "");
    let roots: Vec<String> = t.arena.roots().iter().map(|&r| name_of(&t, r)).collect();
    assert_eq!(roots, vec!["Lone", "Base"], "descending by name");
    assert!(t.arena.get(t.arena.roots()[1]).unwrap().expanded(), "Base stays open");
}

#[test]
fn the_pane_draws_the_classes_and_a_double_click_goes_to_the_table() {
    let rig = egui_test_rig::Rig::new([900.0, 500.0]);
    crate::theme::install(rig.ctx(), &crate::theme::startup_tokens());
    let data = VtablesData::Ready(answer());
    let mut w = ClassesWindow::default();
    let fr = ClsFrame {
        image_id: 1,
        loc: Locale::En,
        bits: 64,
        analysis_open: true,
        names_version: 1,
        name_of: &names,
    };
    let mut go = None;
    let out = rig.frame(vec![], |ui| go = pane(ui, &fr, Some(&data), &mut w));
    assert!(out.has_text("Base"), "{:?}", out.texts());
    assert!(out.has_text("a.exe: 5 classes"), "{:?}", out.texts());
    assert_eq!(go, None);
    let hit = out.find_text("Base").expect("the row is drawn");
    let rect = egui::Rect::from_min_size(hit.pos, hit.galley.size());
    let dbl = egui_test_rig::ev::double_click(rect.center(), egui::Modifiers::NONE);
    let _ = rig.frame(dbl, |ui| go = pane(ui, &fr, Some(&data), &mut w));
    assert_eq!(go, Some(BASE_VT));
}
