use super::*;

#[test]
fn header_items_get_the_msvc_crt_names_and_winnt_types() {
    let tls = ItemKind::Structure(HeaderStructure::TlsDirectory);
    assert_eq!(conventional_name(&tls), Some("_tls_used"));
    assert_eq!(structure_type(&tls).as_deref(), Some("IMAGE_TLS_DIRECTORY"));
    let export = ItemKind::Structure(HeaderStructure::ExportDirectory);
    assert_eq!(conventional_name(&export), None, "no CRT symbol: the type speaks");
    assert_eq!(structure_type(&export).as_deref(), Some("IMAGE_EXPORT_DIRECTORY"));
    assert_eq!(debug_payload_type(2), "CV_INFO_PDB70");
    assert_eq!(debug_payload_type(99), "IMAGE_DEBUG_TYPE_99");
}

#[test]
fn a_long_proof_is_clipped_on_a_char_boundary() {
    let long = "ж".repeat(PROOF_CHARS + 3);
    let clipped = clip(&long);
    assert_eq!(clipped.chars().count(), PROOF_CHARS + 1);
    assert!(clipped.ends_with('…'));
    assert_eq!(clip("short"), "short");
}

#[test]
fn rows_answer_by_start_and_by_containing_top_level_item() {
    let r = |start, end, depth, ty: Option<&str>| DataTypeRow {
        start,
        end,
        depth,
        kind: "global",
        ty: ty.map(str::to_owned),
        name: None,
        conventional: None,
        tier: "proven".into(),
        proof: String::new(),
        proof_kinds: Vec::new(),
        proofs_more: 0,
        stated: true,
        value: "file",
        word: None,
        contested: 0,
    };
    let t = DataTypes {
        rows: vec![r(0x10, 0x30, 0, None), r(0x10, 0x18, 1, Some("void*")), r(0x40, 0x44, 0, None)],
        top: vec![0, 2],
        ..DataTypes::default()
    };
    assert_eq!(t.starting_at(0x10).len(), 2);
    assert_eq!(t.typed_at(0x10).map(|x| x.depth), Some(1), "the outer row has no type");
    assert_eq!(t.top_containing(0x2f).map(|x| x.start), Some(0x10));
    assert!(t.top_containing(0x30).is_none(), "the end is exclusive");
    assert_eq!(t.top_containing(0x40).map(|x| x.start), Some(0x40));
    assert!(t.top_containing(0x0f).is_none());
}
