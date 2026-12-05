//! Формат `decompile_text` — заголовок CLI плюс C, не слова дерева B3.
//!
//! Печать проверяется здесь, а не на образе: значение можно собрать таким,
//! чтобы в нём встретился золотой `if` спека, и тест не зависит от корпуса.
//! Что CLI и MCP печатают эти же байты на настоящем образе, проверяет
//! `mirror_test` в `vect-mcp`. Спаны в stdout не валятся.

use vect_decomp::{Decompiled, Diagnostic, DiagnosticKind, Partial};

fn a_if_c() -> Partial<Decompiled> {
    Partial::complete(Decompiled {
        text: "\
#include <stdint.h>
uint8_t sub_140001000(uint8_t a0) {
    uint8_t v1;
    uint8_t v2;
    if (a0) {
        return v1;
    } else {
        return v2;
    }
}
"
        .to_owned(),
        spans: Vec::new(),
        symbols: Vec::new(),
        diagnostics: Vec::new(),
    })
}

#[test]
fn decompile_text_prints_a_header_then_c_not_tree_words() {
    let text = vect_print::decompile_text("a.exe", 64, 0x1_4000_1000, &a_if_c());
    assert_eq!(
        text,
        "a.exe: 64-bit, decompile of 0x140001000 (complete)\n\
         #include <stdint.h>\n\
         uint8_t sub_140001000(uint8_t a0) {\n\
         \x20   uint8_t v1;\n\
         \x20   uint8_t v2;\n\
         \x20   if (a0) {\n\
         \x20       return v1;\n\
         \x20   } else {\n\
         \x20       return v2;\n\
         \x20   }\n\
         }\n\
         \x20 diagnostics: none\n"
    );
    assert!(text.contains("if ("));
    assert!(text.contains("#include <stdint.h>"));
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
    let text = vect_print::decompile_text("a.exe", 64, 0x1_4000_1000, &d);
    assert!(text.starts_with("a.exe: 64-bit, decompile of 0x140001000 (partial)\n"), "{text}");
    assert!(text.contains("  diagnostics: 1\n"), "{text}");
    assert!(text.contains("    Refusal @0x140001000: функция поднята не целиком\n"), "{text}");
    assert!(!text.contains("then:"), "{text}");
}

#[test]
fn digits_that_may_differ_make_no_partial_function() {
    let precision = Diagnostic {
        kind: DiagnosticKind::Precision,
        addr: 0x1_4000_1000,
        message: "digits".to_owned(),
    };
    let mut d = Partial::partial(Decompiled::empty(), precision);
    let word = |d: &Partial<Decompiled>| {
        let text = vect_print::decompile_text("a.exe", 64, 0x1_4000_1000, d);
        text.lines().next().unwrap().to_owned()
    };
    assert!(word(&d).ends_with("(approximate)"), "{}", word(&d));
    let refusal = DiagnosticKind::Refusal;
    d.diagnostics.push(Diagnostic { kind: refusal, addr: 0, message: String::new() });
    assert!(word(&d).ends_with("(partial)"), "{}", word(&d));
}
