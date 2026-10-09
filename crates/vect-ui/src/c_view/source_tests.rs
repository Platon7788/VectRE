//! Контракты Source панели C отдельно от жизненного цикла CPane.

use super::*;
use crate::listing_source::Xrefs;
use crate::view::CSpan;

#[test]
fn source_tracks_catalog_replacements_and_locale_but_not_xref_completion() {
    let snap = FunctionSnapshot {
        c: "void f() {}\n".into(),
        spans: vec![CSpan { line: 1, addrs: vec![0x1000] }],
        ..Default::default()
    };
    let model = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &snap, 0x1000, "f");
    let cache = XrefCache::new();
    let data = DataNames::new(Vec::new(), Vec::new());
    let mut src = CSource {
        c: &snap.c,
        model: &model,
        data_names: Some(&data),
        data_names_version: 1,
        comments: None,
        xrefs: &cache,
        highlighted: &[],
        names_version: 1,
        comments_version: 1,
        functions: &[],
        names: crate::listing_source::NameTips::default(),
    };
    let first = src.version();
    src.data_names_version = 2;
    assert_ne!(src.version(), first, "Some to Some catalog replacement");
    let second = src.version();
    src.names.loc = Locale::En;
    assert_ne!(src.version(), second);
    assert_eq!(src.xrefs_availability(0x1000), egui_listing::XrefAvailability::Pending);
    let mut ready = XrefCache::new();
    ready.insert(0x1000, Xrefs::default());
    let before = src.version();
    src.xrefs = &ready;
    assert_eq!(src.version(), before);
    assert_eq!(src.xrefs_availability(0x1000), egui_listing::XrefAvailability::Ready);
    assert!(src.can_edit_comment(0));
    assert!(!src.can_edit_comment(1));
}

#[test]
fn addressless_code_and_diagnostic_spans_cannot_edit_machine_comments() {
    let snap = FunctionSnapshot {
        c: "void f() {\n body();\n  diagnostics: none\n".into(),
        spans: vec![CSpan { line: 2, addrs: vec![0x1000] }, CSpan { line: 3, addrs: vec![0x1001] }],
        ..Default::default()
    };
    let model = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &snap, 0x1000, "f");
    let cache = XrefCache::new();
    let src = CSource {
        c: &snap.c,
        model: &model,
        data_names: None,
        data_names_version: 0,
        comments: None,
        xrefs: &cache,
        highlighted: &[],
        names_version: 1,
        comments_version: 1,
        functions: &[],
        names: crate::listing_source::NameTips::default(),
    };
    assert!(!src.can_edit_comment(0));
    assert!(src.can_edit_comment(1));
    assert!(!src.can_edit_comment(2));
    assert_eq!(src.line_id(1), None);
    assert_eq!(src.row_revision(1), None);
}

#[test]
fn c_data_identifiers_keep_links_but_only_function_starts_can_rename() {
    let snap = FunctionSnapshot {
        c: "f(); aData; dword_3000;\n".into(),
        spans: vec![CSpan { line: 1, addrs: vec![0x1000] }],
        ..Default::default()
    };
    let model = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &snap, 0x1000, "f");
    let data = DataNames::new(vec![("aData".into(), 0x2000)], Vec::new());
    let functions = [crate::view::FunctionRow::folded(0x1000, 0x1000, Some("f"), None)];
    let src = CSource {
        c: &snap.c,
        model: &model,
        data_names: Some(&data),
        data_names_version: 1,
        comments: None,
        xrefs: &NO_XREFS,
        highlighted: &[],
        names_version: 1,
        comments_version: 1,
        functions: &functions,
        names: crate::listing_source::NameTips::default(),
    };
    let mut line = egui_listing::Line::default();
    src.build_line(0, &mut LineBuilder::new(&mut line));
    for (name, address, role) in [
        ("f", 0x1000, egui_listing::EditableRole::Label),
        ("aData", 0x2000, egui_listing::EditableRole::None),
        ("dword_3000", 0x3000, egui_listing::EditableRole::None),
    ] {
        let token = line.operands.iter().find(|token| token.text == name).unwrap();
        assert_eq!(token.editable, role);
        assert_eq!(token.symbol, Some(SymbolId(address)));
        assert_eq!(token.link, Some(egui_listing::LinkTarget::Address(address)));
    }
}
