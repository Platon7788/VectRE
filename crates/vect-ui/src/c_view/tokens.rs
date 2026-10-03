//! Токены строки C: классы, ключевые слова и типы, идентификаторы с `::`, импорты `mod!name`, блочные комментарии.

/// Блочный комментарий открыт в конце строки, если был открыт в начале
/// `in_block`. Строки и символьные литералы его не открывают.
pub(super) fn block_state_after(line: &str, mut in_block: bool) -> bool {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if in_block {
            if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => return false,
            b'/' if b.get(i + 1) == Some(&b'*') => {
                in_block = true;
                i += 2;
            }
            q @ (b'"' | b'\'') => i = skip_quoted(b, i, q),
            _ => i += 1,
        }
    }
    in_block
}

/// Конец литерала в кавычках `q`, начатого в `i` (за закрывающей).
fn skip_quoted(b: &[u8], i: usize, q: u8) -> usize {
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            c if c == q => return j + 1,
            _ => j += 1,
        }
    }
    b.len()
}

/// Класс токена строки C.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CTok {
    Space,
    Ident,
    Keyword,
    Type,
    Number,
    Str,
    Comment,
    Punct,
    Preproc,
    /// `KERNEL32.dll!GetProcAddress` — переход по импорту кликом по строке.
    Import,
}

const KEYWORDS: [&str; 20] = [
    "break", "case", "const", "continue", "default", "do", "else", "enum", "extern", "for", "goto",
    "if", "return", "sizeof", "static", "struct", "switch", "typedef", "union", "while",
];

const TYPES: [&str; 26] = [
    "bool",
    "char",
    "double",
    "float",
    "int",
    "int16_t",
    "int32_t",
    "int64_t",
    "int8_t",
    "intptr_t",
    "long",
    "short",
    "signed",
    "size_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "uint8_t",
    "uintptr_t",
    "unsigned",
    "void",
    "volatile",
    "wchar_t",
    "BOOL",
    "DWORD",
    "HANDLE",
];

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'?' || c == b'$'
}

pub(super) fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'?' || c == b'@' || c == b'$'
}

/// Разбить строку C на токены: `(начало, конец, класс)` байтами, подряд,
/// без дыр. `in_block` — строка начинается внутри `/* */`.
pub(crate) fn tokenize(line: &str, in_block: bool, out: &mut Vec<(usize, usize, CTok)>) {
    out.clear();
    let b = line.as_bytes();
    if !in_block && line.trim_start().starts_with('#') {
        out.push((0, b.len(), CTok::Preproc));
        return;
    }
    let mut i = 0;
    if in_block {
        let end = line.find("*/").map_or(b.len(), |p| p + 2);
        out.push((0, end, CTok::Comment));
        i = end;
    }
    while i < b.len() {
        let c = b[i];
        let (end, kind) = if c == b' ' || c == b'\t' {
            (i + b[i..].iter().take_while(|&&x| x == b' ' || x == b'\t').count(), CTok::Space)
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            (b.len(), CTok::Comment)
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            (line[i + 2..].find("*/").map_or(b.len(), |p| i + 2 + p + 2), CTok::Comment)
        } else if c == b'"' || c == b'\'' {
            (skip_quoted(b, i, c).min(b.len()), CTok::Str)
        } else if c.is_ascii_digit() {
            let n = b[i..]
                .iter()
                .take_while(|&&x| x.is_ascii_alphanumeric() || x == b'.' || x == b'_')
                .count();
            (i + n, CTok::Number)
        } else if is_ident_start(c) || c.is_ascii_digit() {
            ident_or_import(b, i)
        } else {
            // Многобайтовый символ UTF-8 — целиком.
            let n = line[i..].chars().next().map_or(1, char::len_utf8);
            (i + n, CTok::Punct)
        };
        let kind = match kind {
            CTok::Ident => {
                let w = &line[i..end];
                if KEYWORDS.contains(&w) {
                    CTok::Keyword
                } else if TYPES.contains(&w) {
                    CTok::Type
                } else {
                    CTok::Ident
                }
            }
            k => k,
        };
        out.push((i, end, kind));
        i = end;
    }
}

/// Идентификатор (с `::` демангленных имён) или импорт `mod.dll!name`.
fn ident_or_import(b: &[u8], i: usize) -> (usize, CTok) {
    // Модуль импорта: буквы, цифры, `_ . -`, за ним `!` и имя.
    let module = b[i..]
        .iter()
        .take_while(|&&x| x.is_ascii_alphanumeric() || x == b'_' || x == b'.' || x == b'-')
        .count();
    if b.get(i + module) == Some(&b'!')
        && b[i..i + module].contains(&b'.')
        && b.get(i + module + 1).is_some_and(|&x| is_ident(x))
    {
        return (qualified_end(b, i + module + 1), CTok::Import);
    }
    (qualified_end(b, i).max(i + 1), CTok::Ident)
}

/// Конец имени с `::` демангла от `i` (и `::~` деструктора, LST-1).
fn qualified_end(b: &[u8], i: usize) -> usize {
    let mut j = i;
    loop {
        j += b[j..].iter().take_while(|&&x| is_ident(x)).count();
        let tilde = usize::from(b.get(j + 2) == Some(&b'~'));
        if b.get(j) == Some(&b':')
            && b.get(j + 1) == Some(&b':')
            && b.get(j + 2 + tilde).is_some_and(|&x| is_ident_start(x))
        {
            j += 2 + tilde;
        } else {
            break;
        }
    }
    j
}
