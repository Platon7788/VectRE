//! Ссылка на импорт в тексте (`mod!name`, `mod!OrdN`) и сопоставление с образом и экспортом.

use super::ImageTab;

/// Первый `mod!name` / `mod!OrdN` в тексте. Модуль — имя файла с точкой
/// (`bar.dll`), чтобы `if (!x)` и `a != b` не считались импортом.
pub fn parse_import_ref(text: &str) -> Option<(String, String)> {
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'!' {
            continue;
        }
        let Some(module) = module_suffix(&text[..i]) else {
            continue;
        };
        let Some(symbol) = symbol_prefix(&text[i + 1..]) else {
            continue;
        };
        return Some((module, symbol));
    }
    None
}

fn module_suffix(left: &str) -> Option<String> {
    let start = left
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .last()
        .map(|(i, _)| i)?;
    let module = &left[start..];
    (module.contains('.') && module.len() > 1).then(|| module.to_owned())
}

fn symbol_prefix(right: &str) -> Option<String> {
    if let Some(n) = parse_ord_token(right) {
        return Some(format!("Ord{n}"));
    }
    let word = |s: &str| {
        s.char_indices()
            .take_while(|(_, c)| {
                c.is_ascii_alphanumeric() || *c == '_' || *c == '?' || *c == '@' || *c == '$'
            })
            .last()
            .map_or(0, |(i, c)| i + c.len_utf8())
    };
    // LST-1: демангл — слова через `::` (`~` у деструктора); короткую и
    // полную форму с параметрами вызывающий ищет по хвосту текста.
    let mut end = word(right);
    while end > 0 && right[end..].starts_with("::") {
        let next = end + 2 + usize::from(right[end + 2..].starts_with('~'));
        let n = word(&right[next..]);
        if n == 0 {
            break;
        }
        end = next + n;
    }
    let s = &right[..end];
    (!s.is_empty()).then(|| s.to_owned())
}

fn parse_ord_token(s: &str) -> Option<u16> {
    let rest = s
        .strip_prefix("Ord")
        .or_else(|| s.strip_prefix("ORD"))
        .or_else(|| s.strip_prefix("ord"))?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let after = &rest[digits.len()..];
    let next_is_id = after
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '?' || c == '@' || c == '$');
    if next_is_id {
        return None;
    }
    digits.parse().ok()
}

pub(super) fn image_file_matches(img: &ImageTab, module: &str) -> bool {
    if img.name.eq_ignore_ascii_case(module) {
        return true;
    }
    img.path.file_name().is_some_and(|n| n.eq_ignore_ascii_case(module))
}

/// Имя строки Функций — то, на что ссылается импорт `symbol`: сырое имя
/// (и `OrdN`) или имя без параметров (LST-1: так импорт печатает C).
pub(super) fn row_matches(row: &super::FunctionRow, symbol: &str) -> bool {
    symbol_matches(&row.name, symbol)
        || row.forms.as_deref().is_some_and(|f| f.bare.eq_ignore_ascii_case(symbol))
}

pub(super) fn symbol_matches(name: &str, symbol: &str) -> bool {
    if name.eq_ignore_ascii_case(symbol) {
        return true;
    }
    match (ord_number(name), ord_number(symbol)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn ord_number(s: &str) -> Option<u16> {
    let rest = s
        .strip_prefix("Ord")
        .or_else(|| s.strip_prefix("ORD"))
        .or_else(|| s.strip_prefix("ord"))?;
    let rest = rest.strip_prefix('_').unwrap_or(rest);
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}
