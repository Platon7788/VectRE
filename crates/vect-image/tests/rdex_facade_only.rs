//! Ограда R11: VectRE называет rdex только через `rdex::facts` — фасад с
//! версией (`FACTS_VERSION`), который rdex обещает держать. Путь мимо него
//! (`rdex::pe_image::…`, `rdex::Frame`) сломался бы без объявления.
//!
//! Обходит `crates/*/src/**/*.rs` и `crates/*/tests/**/*.rs` (без `target/`
//! и временных `zz_*`), выбрасывает комментарии и падает на каждом `rdex::`,
//! за которым не идёт `facts::`, — с файлом и строкой.
//!
//! Исключений нет. Переходник мимо фасада (`vect-image/src/rdex_gap.rs`)
//! удалён, когда блок 10 закрыл последнюю просьбу (R18); с ним ушло и
//! исключение ограды. Нужен rdex вне фасада — просьба в
//! `docs/handoff/2026-09-23-remu64-requests.md` и ожидание блока, а не
//! обход (план rdex-интеграции, R11).
//! `remu64::` (движок в оракулах) не проверяется: это не rdex.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if name != "target" {
                rust_files(&p, out);
            }
        } else if name.ends_with(".rs") && !name.starts_with("zz_") {
            out.push(p);
        }
    }
}

/// Строка без комментария `//…` (строковых литералов с `//` рядом с
/// путями rdex в коде нет; ложное срабатывание было бы видно по строке).
fn code_of(line: &str) -> &str {
    line.find("//").map_or(line, |i| &line[..i])
}

/// Искомый префикс, собранный из частей: иначе ограда нашла бы саму себя.
const NEEDLE: &str = concat!("rd", "ex", "::");
const FACADE: &str = concat!("rd", "ex", "::", "facts::");

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[test]
fn vectre_names_rdex_only_through_the_facade() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for krate in std::fs::read_dir(&crates).expect("crates/").flatten() {
        for sub in ["src", "tests"] {
            rust_files(&krate.path().join(sub), &mut files);
        }
    }
    assert!(files.len() > 50, "walked only {} files under {}", files.len(), crates.display());
    let mut offenders = Vec::new();
    for file in &files {
        let Ok(text) = std::fs::read_to_string(file) else { continue };
        for (n, line) in text.lines().enumerate() {
            let code = code_of(line);
            let bytes = code.as_bytes();
            let mut from = 0;
            while let Some(i) = code[from..].find(NEEDLE) {
                let at = from + i;
                let whole_word = at == 0 || !is_ident_byte(bytes[at - 1]);
                if whole_word && !code[at..].starts_with(FACADE) {
                    offenders.push(format!("{}:{}: {}", file.display(), n + 1, line.trim()));
                }
                from = at + NEEDLE.len();
            }
        }
    }
    assert!(offenders.is_empty(), "rdex named outside its facade:\n{}", offenders.join("\n"));
}
