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
