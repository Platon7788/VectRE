//! Ограда «документация идёт с пушем» (AGENTS.md «Docs travel with the
//! push»): страницы, которые называют текущую версию фасада rdex, называют
//! ту же, что закреплена в коде (`rdex::facts::FACTS_VERSION`, утверждение
//! в `vect-image/src/lib.rs`).
//!
//! Каждая запись [`MARKS`] — файл и якорь, сразу за которым стоит номер
//! FACTS. Якорь должен найтись ровно один раз: убранная или раздвоенная
//! отметка — тоже провал, иначе ограда молча перестала бы что-то проверять.
//! Исторические упоминания («с FACTS 41») не проверяются: они не утверждают
//! текущую версию.

use std::path::Path;

/// Файл от корня репозитория и текст, за которым идёт номер.
const MARKS: &[(&str, &str)] = &[
    ("AGENTS.md", "### Using remu64 / rdex (synced at remu64 `"),
    // Без имени крейта перед `::facts`: ограда фасада (`rdex_facade_only`)
    // читает и строки тестов.
    ("docs/VectRE-Concept-v2.4.md", "::facts` (FACTS "),
];

/// Номер FACTS после якоря: для AGENTS.md за sha идёт «`, FACTS N)», для
/// остальных номер стоит прямо за якорем.
fn facts_after(rest: &str) -> Option<u32> {
    let rest = match rest.find("FACTS ") {
        Some(i) if i < 32 => &rest[i + "FACTS ".len()..],
        _ => rest,
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

#[test]
fn docs_name_the_pinned_facts_version() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pinned = rdex::facts::FACTS_VERSION;
    let mut wrong = Vec::new();
    for &(file, anchor) in MARKS {
        let text =
            std::fs::read_to_string(root.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        let found: Vec<_> = text.match_indices(anchor).collect();
        if found.len() != 1 {
            wrong.push(format!("{file}: anchor `{anchor}` found {} times, want 1", found.len()));
            continue;
        }
        let rest = &text[found[0].0 + anchor.len()..];
        match facts_after(rest) {
            Some(n) if n == pinned => {}
            Some(n) => wrong.push(format!("{file}: says FACTS {n}, code pins {pinned}")),
            None => wrong.push(format!("{file}: no FACTS number after `{anchor}`")),
        }
    }
    assert!(
        wrong.is_empty(),
        "docs lag the FACTS pin (refresh them in this push):\n{}",
        wrong.join("\n")
    );
}

#[test]
fn the_number_is_read_after_the_sha_or_at_once() {
    assert_eq!(facts_after("03e3f1d5`, FACTS 53)"), Some(53));
    assert_eq!(facts_after("53, `../remu64`"), Some(53));
    assert_eq!(facts_after("abc`)"), None);
}
