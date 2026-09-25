//! Ограда R11: VectRE называет rdex только через `rdex::facts` — фасад с
//! версией (`FACTS_VERSION`), который rdex обещает держать. Путь мимо него
//! (`rdex::pe_image::…`, `rdex::Frame`) сломался бы без объявления.
//!
//! Обходит `crates/*/src/**/*.rs` и `crates/*/tests/**/*.rs` (без `target/`
//! и временных `zz_*`), выбрасывает комментарии и падает на каждом `rdex::`,
//! за которым не идёт `facts::`, — с файлом и строкой.
//!
//! Исключение одно и названное: `vect-image/src/rdex_gap.rs` — переходник
//! на то, чего в фасаде ещё нет (сейчас его нет: последняя просьба, R18,
//! закрыта блоком 10). Там путь мимо фасада допустим только в
//! строке, где стоит номер просьбы (`// R18: …`), и эта просьба обязана быть
//! в `docs/handoff/2026-09-23-remu64-requests.md` заголовком `## R18.`;
//! строк таких — не больше [`GAP_MAX`].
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

/// Переходник на то, чего нет в фасаде (см. модульный комментарий).
const GAP_FILE: &str = "rdex_gap.rs";
/// Сколько строк мимо фасада в нём может быть — рост виден в ревью.
const GAP_MAX: usize = 2;

/// Номер просьбы из комментария строки: `// R18: …` → `R18`.
fn request_of(line: &str) -> Option<String> {
    let i = line.find("// R")? + 4;
    let digits: String = line[i..].chars().take_while(char::is_ascii_digit).collect();
    (!digits.is_empty()).then(|| format!("R{digits}"))
}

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
    let requests =
        std::fs::read_to_string(crates.join("../docs/handoff/2026-09-23-remu64-requests.md"))
            .expect("the requests document");
    let mut offenders = Vec::new();
    let mut gap_lines = 0usize;
    for file in &files {
        let Ok(text) = std::fs::read_to_string(file) else { continue };
        let gap = file.ends_with(Path::new("vect-image").join("src").join(GAP_FILE));
        for (n, line) in text.lines().enumerate() {
            let code = code_of(line);
            if gap && code.contains(NEEDLE) && !code.contains(FACADE) {
                // Переходник: строка обязана назвать поданную просьбу.
                match request_of(line) {
                    Some(r) if requests.contains(&format!("## {r}.")) => gap_lines += 1,
                    _ => offenders.push(format!(
                        "{}:{}: a facade gap without a filed request: {}",
                        file.display(),
                        n + 1,
                        line.trim()
                    )),
                }
                continue;
            }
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
    assert!(
        gap_lines <= GAP_MAX,
        "the facade gap grew to {gap_lines} lines: file requests instead"
    );
}
