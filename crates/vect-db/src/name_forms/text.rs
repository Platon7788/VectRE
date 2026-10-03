//! Правила IDA над текстом демангла — для имён без структуры (RTTI,
//! `vftable`, отказ rdex) и для типов, которые rdex печатает сам.

/// Правила IDA над текстом демангла: без доступа и `static`/`virtual` в
/// начале, без слов `class`/`struct`/`union`/`enum`, `unsigned int` →
/// `uint` (и `char`/`short`/`long`), `> >` → `>>`, `, ` → `,`.
pub(crate) fn from_text(text: &str) -> String {
    let mut s = text;
    for access in ["public: ", "protected: ", "private: "] {
        if let Some(rest) = s.strip_prefix(access) {
            s = rest;
            break;
        }
    }
    for word in ["static ", "virtual "] {
        if let Some(rest) = s.strip_prefix(word) {
            s = rest;
        }
    }
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    'scan: while i < b.len() {
        if i == 0 || !is_ident(b[i - 1]) {
            for word in ["class ", "struct ", "union ", "enum "] {
                if s[i..].starts_with(word) {
                    i += word.len();
                    continue 'scan;
                }
            }
            for (long, short) in [
                ("unsigned char", "uchar"),
                ("unsigned short", "ushort"),
                ("unsigned int", "uint"),
                ("unsigned long", "ulong"),
            ] {
                if s[i..].starts_with(long) && !b.get(i + long.len()).is_some_and(|&c| is_ident(c))
                {
                    out.push_str(short);
                    i += long.len();
                    continue 'scan;
                }
            }
        }
        if b[i] == b'`'
            && let Some(end) = scope_end(b, i)
            && s[end + 1..].starts_with("::`")
        {
            // Область внутри функции: функция — короткой, как у IDA.
            out.push('`');
            out.push_str(&scope_short(&s[i + 1..end]));
            out.push('\'');
            i = end + 1;
            continue;
        }
        if out.ends_with('(')
            && let Some(cc) = CONVENTIONS.iter().find(|cc| {
                s[i..].starts_with(**cc) && !b.get(i + cc.len()).is_some_and(|&c| is_ident(c))
            })
        {
            // Указатель на функцию: `(__cdecl*)` → `(*)`, как у IDA.
            i += cc.len();
            if b.get(i) == Some(&b' ') {
                i += 1;
            }
            continue;
        }
        if s[i..].starts_with(", ") || s[i..].starts_with("> >") {
            // `, ` → `,`; `> >` → `>` и дальше `>` своим ходом.
            out.push(char::from(b[i]));
            i += 2;
            continue;
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Слова соглашений о вызове в тексте rdex (`calling_convention`).
const CONVENTIONS: [&str; 10] = [
    "__cdecl",
    "__pascal",
    "__thiscall",
    "__stdcall",
    "__fastcall",
    "__clrcall",
    "__eabi",
    "__vectorcall",
    "__swift_1",
    "__swift_3",
];

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

/// Имя без последней группы скобок верхнего уровня (`ns::f(int)` →
/// `ns::f`); без неё — как есть.
pub(crate) fn strip_parameters(text: &str) -> &str {
    let t = text.trim_end();
    let Some(body) = t.strip_suffix(')') else {
        // `(int) const` и подобное у Itanium — не трогаем.
        return text;
    };
    let mut depth = 1usize;
    for (i, c) in body.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    let head = body[..i].trim_end();
                    return if head.is_empty() { text } else { head };
                }
            }
            _ => {}
        }
    }
    text
}

/// Конец области `` `…' ``, открытой на `open`: индекс её `'` (вложенные
/// `` `…' `` считаются).
fn scope_end(b: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, &c) in b.iter().enumerate().skip(open) {
        match c {
            b'`' => depth += 1,
            b'\'' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Функция, внутри которой область (`` `public: void __thiscall
/// F::g(int)'::`2' ``), — короткой: без доступа, возвращаемого типа,
/// соглашения и `const` у `this`.
fn scope_short(text: &str) -> String {
    let t = from_text(text);
    let b = t.as_bytes();
    let mut depth = 0i32;
    let mut start = 0;
    for i in 0..b.len() {
        match b[i] {
            b'<' | b'(' => depth += 1,
            b'>' | b')' => depth -= 1,
            _ if depth == 0 && (i == 0 || b[i - 1] == b' ') => {
                if let Some(cc) = CONVENTIONS.iter().find(|cc| {
                    t[i..].starts_with(**cc) && !b.get(i + cc.len()).is_some_and(|&c| is_ident(c))
                }) {
                    start = (i + cc.len()).min(t.len());
                    break;
                }
            }
            _ => {}
        }
    }
    let mut s = t[start..].trim_start();
    if let Some(close) = s.rfind(')') {
        let tail = s[close + 1..].trim();
        if matches!(tail, "const" | "volatile" | "const volatile") {
            s = &s[..=close];
        }
    }
    s.to_owned()
}
