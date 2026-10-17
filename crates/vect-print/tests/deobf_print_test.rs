//! Формат `deobf_text` — диагностики recovered и краткий C, не слова дерева.

use vect_decomp::{Decompiled, Diagnostic, DiagnosticKind, Partial};

fn recovered_flatten() -> Partial<Decompiled> {
    Partial {
        value: Decompiled {
            text: "int32_t sub_140001000(int32_t a0) {\n    return a0 * 3 + 1;\n}\n".to_owned(),
            spans: Vec::new(),
            symbols: Vec::new(),
            diagnostics: Vec::new(),
        },
        done: true,
        diagnostics: vec![Diagnostic {
            kind: DiagnosticKind::Flattening,
            addr: 0x1_4000_1000,
            message: "recovered".to_owned(),
        }],
    }
}

#[test]
fn deobf_text_prints_recovered_then_brief_c() {
    let text = vect_print::deobf_text("a.exe", 64, 0x1_4000_1000, &recovered_flatten());
    assert_eq!(
        text,
        "a.exe: 64-bit, deobf of 0x140001000 (complete)\n\
         \x20 diagnostics: 1\n\
         \x20   Flattening @0x140001000: recovered\n\
         int32_t sub_140001000(int32_t a0) {\n\
         \x20   return a0 * 3 + 1;\n\
         }\n"
    );
    assert_eq!(vect_print::deobf_recovered(&recovered_flatten().diagnostics), ["Flattening"]);
    assert!(!text.contains("then:"), "{text}");
}

#[test]
fn a_refusal_is_partial_and_names_the_reason() {
    let d = Partial::partial(
        Decompiled::empty(),
        Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: 0x1_4000_1000,
            message: "функция поднята не целиком".to_owned(),
        },
    );
    let text = vect_print::deobf_text("a.exe", 64, 0x1_4000_1000, &d);
    assert!(text.starts_with("a.exe: 64-bit, deobf of 0x140001000 (partial)\n"), "{text}");
    assert!(text.contains("    Refusal @0x140001000: функция поднята не целиком\n"), "{text}");
    assert!(vect_print::deobf_recovered(&d.diagnostics).is_empty());
}
