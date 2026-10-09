//! Формат `types` — по значению, собранному руками.

use vect_decomp::{Diagnostic, DiagnosticKind, Partial};
use vect_types::{Field, Type, TypeStore};

fn a_store() -> TypeStore {
    let mut s = TypeStore::new();
    let i32 = s.intern(Type::Int { signed: true, size: 4 });
    s.intern(Type::Struct {
        name: "point".to_owned(),
        size: 8,
        fields: vec![
            Field { name: "x".to_owned(), offset: 0, ty: i32 },
            Field { name: "y".to_owned(), offset: 4, ty: i32 },
        ],
    });
    s
}

#[test]
fn types_prints_user_structs_and_skips_crt_names() {
    let mut s = a_store();
    s.intern(Type::Struct { name: "_ldiv_t".to_owned(), size: 8, fields: Vec::new() });
    let text = vect_print::types("a.exe", 64, 0x1_4000_1000, &Partial::complete(s));
    assert_eq!(
        text,
        "a.exe: 64-bit, types of 0x140001000 (complete)\n\
         \x20 structs: 1\n\
         \x20   struct point size 8 { x @0 int32_t; y @4 int32_t }\n\
         \x20 diagnostics: none\n"
    );
}

#[test]
fn type_c_definition_prints_offsets_and_honest_padding() {
    let mut s = TypeStore::new();
    let i32 = s.intern(Type::Int { signed: true, size: 4 });
    let id = s.intern(Type::Struct {
        name: "gap".to_owned(),
        size: 12,
        fields: vec![
            Field { name: "x".to_owned(), offset: 0, ty: i32 },
            Field { name: "y".to_owned(), offset: 8, ty: i32 },
        ],
    });
    let text = vect_print::type_c_definition(&s, id).expect("struct");
    assert!(text.contains("00000000 struct gap  // sizeof=0xc"), "{text}");
    assert!(text.contains("00000000   int32_t x;"), "{text}");
    assert!(text.contains("00000004   // padding 4 bytes"), "{text}");
    assert!(text.contains("00000008   int32_t y;"), "{text}");
    assert!(!text.contains("XREF"), "no invented xrefs: {text}");
    let rows = vect_print::local_type_entries(&s);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, "gap");
    assert_eq!(rows[0].2, 12);
}

#[test]
fn local_type_entries_skip_unnamed_and_non_structs() {
    let mut s = TypeStore::new();
    s.intern(Type::Int { signed: true, size: 4 });
    s.intern(Type::Struct { name: String::new(), size: 4, fields: Vec::new() });
    assert!(vect_print::local_type_entries(&s).is_empty());
}

#[test]
fn a_refusal_is_partial_and_names_the_reason() {
    let s = Partial::partial(
        TypeStore::new(),
        Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: 0x1_4000_1000,
            message: "функция поднята не целиком".to_owned(),
        },
    );
    let text = vect_print::types("a.exe", 64, 0x1_4000_1000, &s);
    assert!(text.starts_with("a.exe: 64-bit, types of 0x140001000 (partial)\n"), "{text}");
    assert!(text.contains("  structs: 0\n"), "{text}");
    assert!(text.contains("    Refusal @0x140001000: функция поднята не целиком\n"), "{text}");
}

#[test]
fn union_members_overlap_and_malformed_type_cycles_are_bounded() {
    let mut s = TypeStore::new();
    let word = s.intern(Type::Int { signed: false, size: 4 });
    let id = s.intern(Type::Union {
        name: "Value".into(),
        size: 8,
        fields: vec![Field { name: "word".into(), offset: 0, ty: word }],
    });
    let text = vect_print::type_c_definition(&s, id).unwrap();
    assert!(text.contains("union Value"), "{text}");
    assert!(!text.contains("padding"), "{text}");
    assert!(vect_print::type_struct_line(&s, id).unwrap().starts_with("union Value"));
    let cycle = s.intern(Type::Unknown { size: 0 });
    s.set(cycle, Type::Array { elem: cycle, count: Some(2) });
    assert_eq!(vect_print::type_byte_size(&s, cycle), 0);
    let bad = s.intern(Type::Struct {
        name: "Bad".into(),
        size: 4,
        fields: vec![Field { name: "recursive".into(), offset: 0, ty: cycle }],
    });
    assert!(vect_print::type_c_definition(&s, bad).unwrap().contains("<recursive-or-deep-type>"));
}
