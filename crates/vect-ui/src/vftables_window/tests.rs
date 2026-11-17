use std::sync::Arc;

use vect_db::{VtableRow, VtableSlot, VtableSource};

use super::*;

fn slot(target: u64, symbol: Option<&str>) -> VtableSlot {
    VtableSlot { target, kind: "function_entry".into(), symbol: symbol.map(str::to_owned) }
}

fn answer() -> Arc<VtablesAnswer> {
    Arc::new(VtablesAnswer {
        base: 0x1_4000_0000,
        end: 0x1_4010_0000,
        module: "a.exe".into(),
        rows: vec![
            VtableRow {
                addr: 0x1_4005_0000,
                source: VtableSource::Rtti,
                tier: "proven".into(),
                classes: vec!["Derived".into()],
                symbols: vec!["??_7Derived@@6B@".into()],
                demangled: Some("const Derived::`vftable'".into()),
                slots: vec![slot(0x1_4000_1000, None), slot(0x1_4000_2000, Some("Derived::f"))],
                ended_by: "next_header".into(),
                section: ".rdata".into(),
            },
            VtableRow {
                addr: 0x1_4004_0000,
                source: VtableSource::Rttiless,
                tier: "inferred".into(),
                classes: Vec::new(),
                symbols: Vec::new(),
                demangled: None,
                slots: vec![slot(0x1_4000_3000, None)],
                ended_by: "not_read".into(),
                section: ".rdata".into(),
            },
        ],
        classes: Vec::new(),
        diagnostics: Vec::new(),
    })
}

fn names(a: u64) -> Option<String> {
    (a == 0x1_4000_1000).then(|| "Base::g".to_owned())
}

fn tree(needle: &str) -> VftTree {
    let a = answer();
    let mut t = VftTree::default();
    let input =
        TreeInput { answer: &a, names_version: 1, name_of: &names, bits: 64, loc: Locale::En };
    t.ensure(&input, needle);
    t
}

/// Корни арены: `(адрес, имя, раскрыт)`.
fn roots(t: &VftTree) -> Vec<(u64, String, bool)> {
    t.arena
        .roots()
        .iter()
        .map(|&id| {
            let n = t.arena.get(id).unwrap();
            let VftNode::Table { addr, name, .. } = n.data() else { panic!() };
            (*addr, name.clone(), n.expanded())
        })
        .collect()
}

fn cell(n: &VftNode, col: usize) -> String {
    let mut s = String::new();
    n.cell(col, &mut s);
    s
}

#[test]
fn tables_are_listed_by_address_with_their_slots_named() {
    let t = tree("");
    assert_eq!(
        roots(&t),
        vec![
            (0x1_4004_0000, "vftable_140040000".into(), false),
            (0x1_4005_0000, "Derived".into(), false),
        ]
    );
    assert_eq!(t.shown(), 2);
    let derived = t.arena.roots()[1];
    let slots: Vec<String> = t
        .arena
        .get(derived)
        .unwrap()
        .children()
        .iter()
        .map(|&c| cell(t.arena.get(c).unwrap().data(), COL_NAME))
        .collect();
    assert_eq!(slots, vec!["[0] Base::g", "[1] Derived::f"], "function name, then PDB symbol");
    let table = t.arena.get(derived).unwrap().data();
    assert_eq!(cell(table, COL_ADDR), "0000000140050000");
    assert_eq!(cell(table, COL_SLOTS), "2");
    assert_eq!(cell(table, COL_SOURCE), "RTTI");
    let p2 = t.arena.get(t.arena.roots()[0]).unwrap().data();
    assert_eq!(cell(p2, COL_SOURCE), "no RTTI \u{00B7} inferred");
    let tip = p2.hover_text(COL_NAME).unwrap();
    assert!(tip.contains("the page is not in the dump"), "{tip}");
}

#[test]
fn the_filter_finds_tables_by_class_and_by_slot_and_opens_the_slot_match() {
    let t = tree("derived");
    assert_eq!(roots(&t), vec![(0x1_4005_0000, "Derived".into(), false)]);
    let t = tree("base::g");
    assert_eq!(roots(&t), vec![(0x1_4005_0000, "Derived".into(), true)], "a slot matched");
    let t = tree("140003000");
    assert_eq!(roots(&t).len(), 1, "a slot target by hex");
    assert_eq!(tree("nothing").shown(), 0);
}

#[test]
fn sorting_by_name_and_expansion_survive_a_rebuild() {
    let a = answer();
    let mut t = VftTree::default();
    let input =
        TreeInput { answer: &a, names_version: 1, name_of: &names, bits: 64, loc: Locale::En };
    t.ensure(&input, "");
    let derived = t.arena.roots()[1];
    let _ = t.arena.set_expanded(derived, true);
    t.record_expand(derived);
    t.state.set_sort(Some((COL_NAME, true)));
    t.ensure(&input, "");
    assert_eq!(
        roots(&t),
        vec![
            (0x1_4005_0000, "Derived".into(), true),
            (0x1_4004_0000, "vftable_140040000".into(), false),
        ]
    );
}

#[test]
fn the_window_asks_once_per_module_and_drops_a_stale_answer() {
    let mut w = VftablesWindow::default();
    assert_eq!(w.wants(0x1_4000_1000), Some(0x1_4000_1000));
    w.data = Some(VtablesData::Loading(0x1_4000_1000));
    assert_eq!(w.wants(0x1_4000_1000), None, "already asked");
    assert_eq!(w.wants(0x7FF0_0000), None, "wait for the answer in flight");
    w.answer(0x5, Ok((*answer()).clone()));
    assert!(matches!(w.data, Some(VtablesData::Loading(_))), "a stale answer is dropped");
    w.answer(0x1_4000_1000, Ok((*answer()).clone()));
    assert!(matches!(w.data, Some(VtablesData::Ready(_))));
    assert_eq!(w.wants(0x1_4008_0000), None, "the same module");
    assert_eq!(w.wants(0x7FF0_0000), Some(0x7FF0_0000), "another module");
    w.data = Some(VtablesData::Loading(0x7FF0_0000));
    w.answer(0x7FF0_0000, Err("no module at 0x7ff00000".into()));
    assert_eq!(w.wants(0x7FF0_0000), None, "a refusal is not asked again for the same place");
}

#[test]
fn the_pane_draws_the_tree_and_a_double_click_goes_to_the_table() {
    let rig = egui_test_rig::Rig::new([900.0, 500.0]);
    crate::theme::install(rig.ctx(), &crate::theme::startup_tokens());
    let mut w = VftablesWindow { data: Some(VtablesData::Ready(answer())), ..Default::default() };
    let fr = VftFrame {
        image_id: 1,
        loc: Locale::En,
        bits: 64,
        analysis_open: true,
        names_version: 1,
        name_of: &names,
    };
    let mut go = None;
    let out = rig.frame(vec![], |ui| go = pane(ui, &fr, &mut w));
    assert!(out.has_text("Derived"), "{:?}", out.texts());
    assert!(out.has_text("a.exe: 2 vftables"), "{:?}", out.texts());
    assert_eq!(go, None);
    let hit = out.find_text("Derived").expect("the row is drawn");
    let rect = egui::Rect::from_min_size(hit.pos, hit.galley.size());
    let dbl = egui_test_rig::ev::double_click(rect.center(), egui::Modifiers::NONE);
    let _ = rig.frame(dbl, |ui| go = pane(ui, &fr, &mut w));
    assert_eq!(go, Some(0x1_4005_0000));
}
