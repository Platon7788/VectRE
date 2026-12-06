//! Exact line hunks with conservative C-token labels, never semantic equivalence.
use std::collections::BTreeMap;
use std::ops::Range;

// A u32 LCS row per input line: at most 1 MiB. Intern text once so the
// quadratic part compares integer IDs, not pairs of possibly long lines.
const MATCH_CELLS: usize = 1 << 18;
const MATCH_BYTES: usize = 8 << 20;
const LEX_BYTES: usize = 2 << 20;
const LEX_LINES: usize = 1 << 16;
const LEX_TOKENS: usize = 1 << 17;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Hunk {
    pub(super) old: Range<usize>,
    pub(super) new: Range<usize>,
    pub(super) kind: Kind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Parens,
    Names,
    Shape,
    Type,
    Other,
}

pub(super) fn hunks(old: &[String], new: &[String]) -> Vec<Hunk> {
    let prefix = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let old_end = old.len() - suffix;
    let new_end = new.len() - suffix;
    let (a, b) = (&old[prefix..old_end], &new[prefix..new_end]);
    if a.is_empty() && b.is_empty() {
        return Vec::new();
    }
    let middle = || Hunk { old: prefix..old_end, new: prefix..new_end, kind: Kind::Other };
    let mut result = if a.is_empty() || b.is_empty() {
        vec![middle()]
    } else {
        let cells = (a.len() + 1).checked_mul(b.len() + 1);
        let Some(cells) = cells.filter(|&n| n <= MATCH_CELLS) else { return vec![middle()] };
        if !fits(a.iter().chain(b), MATCH_BYTES) {
            return vec![middle()];
        }
        align(a, b, prefix, cells)
    };
    if let (Some(a), Some(b)) = (lex(old), lex(new)) {
        for h in &mut result {
            h.kind = classify(a.slice(&h.old), b.slice(&h.new));
        }
    }
    result
}

fn fits<'a>(lines: impl Iterator<Item = &'a String>, cap: usize) -> bool {
    lines.map(String::len).try_fold(cap, usize::checked_sub).is_some()
}

fn align(old: &[String], new: &[String], prefix: usize, cells: usize) -> Vec<Hunk> {
    let mut known = BTreeMap::<&str, u32>::new();
    let mut next = 0;
    let ids: Vec<_> = old
        .iter()
        .chain(new)
        .map(|line| {
            *known.entry(line.as_str()).or_insert_with(|| {
                next += 1;
                next
            })
        })
        .collect();
    let (a, b) = ids.split_at(old.len());
    let stride = b.len() + 1;
    let at = |i, j| i * stride + j;
    let mut dp = vec![0u32; cells];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            dp[at(i, j)] = if a[i] == b[j] {
                1 + dp[at(i + 1, j + 1)]
            } else {
                dp[at(i + 1, j)].max(dp[at(i, j + 1)])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    let (mut start_a, mut start_b) = (0, 0);
    let mut flush = |a, b, i, j| {
        if a != i || b != j {
            out.push(Hunk {
                old: prefix + a..prefix + i,
                new: prefix + b..prefix + j,
                kind: Kind::Other,
            });
        }
    };
    while i < a.len() && j < b.len() {
        if a[i] == b[j] {
            flush(start_a, start_b, i, j);
            i += 1;
            j += 1;
            (start_a, start_b) = (i, j);
        } else if dp[at(i + 1, j)] >= dp[at(i, j + 1)] {
            // Stable ties prefer deleting an old line.
            i += 1;
        } else {
            j += 1;
        }
    }
    flush(start_a, start_b, a.len(), b.len());
    out
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LexKind {
    Ident,
    AmbiguousIdent,
    Fixed,
    Type,
    Tag,
    Shape,
    Code,
    Group,
    Number,
    Text,
    Directive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Token<'a> {
    text: &'a str,
    kind: LexKind,
}

struct Lexed<'a> {
    tokens: Vec<Token<'a>>,
    starts: Vec<usize>,
}

impl<'a> Lexed<'a> {
    fn slice(&self, lines: &Range<usize>) -> &[Token<'a>] {
        &self.tokens[self.starts[lines.start]..self.starts[lines.end]]
    }
}

fn lex(lines: &[String]) -> Option<Lexed<'_>> {
    if lines.len() > LEX_LINES || !fits(lines.iter(), LEX_BYTES) {
        return None;
    }
    let mut out = Lexed { tokens: Vec::new(), starts: Vec::with_capacity(lines.len() + 1) };
    let mut block = false;
    for line in lines {
        // Do not guess C translation-phase splicing (including trigraphs),
        // or lex malformed line framing supplied by a caller.
        if line.ends_with('\\') || line.contains("??") || line.contains(['\n', '\r']) {
            return None;
        }
        out.starts.push(out.tokens.len());
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let start = i;
            let tail = &line[i..];
            let kind = if block || tail.starts_with("/*") {
                let begin = i + if block { 0 } else { 2 };
                if let Some(end) = line[begin..].find("*/") {
                    i = begin + end + 2;
                    block = false;
                } else {
                    i = bytes.len();
                    block = true;
                }
                LexKind::Text
            } else if tail.starts_with("//") {
                i = bytes.len();
                LexKind::Text
            } else if bytes[i].is_ascii_whitespace() {
                i += 1;
                continue;
            } else if tail.starts_with('#') || tail.starts_with("%:") {
                i = bytes.len();
                LexKind::Directive
            } else if let Some(prefix) = literal(tail) {
                let q = bytes[i + prefix];
                i += prefix + 1;
                loop {
                    let c = *bytes.get(i)?;
                    i += 1;
                    if c == q {
                        break;
                    }
                    if c == b'\\' {
                        bytes.get(i)?;
                        i += 1;
                    }
                }
                LexKind::Text
            } else if is_ident_start(bytes[i]) {
                i += 1;
                while bytes.get(i).is_some_and(|&c| is_ident(c)) {
                    i += 1;
                }
                word(&line[start..i])
            } else if bytes[i].is_ascii_digit()
                || (bytes[i] == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
            {
                i += 1;
                while bytes.get(i).is_some_and(|&c| {
                    is_ident(c)
                        || c == b'.'
                        || (matches!(c, b'+' | b'-')
                            && matches!(bytes[i - 1], b'e' | b'E' | b'p' | b'P'))
                }) {
                    i += 1;
                }
                LexKind::Number
            } else {
                let op = punct(tail)?;
                i += op.len();
                if matches!(op, "{" | "}" | "?" | "&&" | "||") {
                    LexKind::Shape
                } else {
                    LexKind::Code
                }
            };
            if out.tokens.len() == LEX_TOKENS {
                return None;
            }
            out.tokens.push(Token { text: &line[start..i], kind });
        }
    }
    if block {
        return None;
    }
    out.starts.push(out.tokens.len());
    protect_types_and_parens(&mut out.tokens);
    Some(out)
}

fn literal(tail: &str) -> Option<usize> {
    ["", "u8", "L", "u", "U"].into_iter().find_map(|prefix| {
        tail.strip_prefix(prefix)
            .is_some_and(|s| s.starts_with(['\'', '"']))
            .then_some(prefix.len())
    })
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_ident(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

fn word(text: &str) -> LexKind {
    match text {
        "if" | "else" | "for" | "while" | "do" | "switch" | "case" | "default" | "goto"
        | "break" | "continue" | "return" => LexKind::Shape,
        "void" | "char" | "short" | "int" | "long" | "float" | "double" | "signed" | "unsigned"
        | "_Bool" | "bool" | "_Complex" | "const" | "volatile" | "restrict" | "struct"
        | "union" | "enum" | "int8_t" | "uint8_t" | "int16_t" | "uint16_t" | "int32_t"
        | "uint32_t" | "int64_t" | "uint64_t" | "size_t" | "ssize_t" | "ptrdiff_t"
        | "uintptr_t" | "intptr_t" | "__int8" | "__int16" | "__int32" | "__int64" | "__int128"
        | "__m128" | "__m128i" | "__m128d" => LexKind::Type,
        "alignas" | "alignof" | "auto" | "constexpr" | "extern" | "inline" | "register"
        | "sizeof" | "static" | "static_assert" | "thread_local" | "typedef" | "typeof"
        | "typeof_unqual" | "_Alignas" | "_Alignof" | "_Atomic" | "_BitInt" | "_Decimal32"
        | "_Decimal64" | "_Decimal128" | "_Generic" | "_Imaginary" | "_Noreturn"
        | "_Static_assert" | "_Thread_local" | "true" | "false" | "nullptr" | "NULL" => {
            LexKind::Fixed
        }
        _ if text.starts_with(['_', '$']) || text.ends_with("_t") => LexKind::Fixed,
        _ => LexKind::Ident,
    }
}

fn punct(tail: &str) -> Option<&str> {
    // Longest match first so ++ versus + + (etc.) is not ignored.
    const OPS: &[&str] = &[
        "<<=", ">>=", "...", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||",
        "*=", "/=", "%=", "+=", "-=", "&=", "^=", "|=", "<:", ":>", "<%", "%>", "::",
    ];
    OPS.iter().copied().find(|op| tail.starts_with(op)).or_else(|| {
        b"[](){}.,&*+-~!/%<>^|?:;=".contains(tail.as_bytes().first()?).then(|| &tail[..1])
    })
}

fn protect_types_and_parens(tokens: &mut [Token<'_>]) {
    for i in 0..tokens.len() {
        if !matches!(tokens[i].kind, LexKind::Ident | LexKind::Fixed) {
            continue;
        }
        let prev = i.checked_sub(1).map(|p| tokens[p].text);
        let next = tokens.get(i + 1).copied();
        if matches!(prev, Some("struct" | "union" | "enum")) {
            tokens[i].kind = LexKind::Tag;
        } else if tokens[i].kind == LexKind::Ident
            && (possible_type_in_parens(tokens, i)
                || next.is_some_and(|t| t.kind == LexKind::Ident)
                || (next.is_some_and(|t| t.text == "*")
                    && matches!(
                        prev,
                        None | Some(
                            ";" | "{"
                                | "}"
                                | "("
                                | ","
                                | "typedef"
                                | "auto"
                                | "extern"
                                | "register"
                                | "static"
                                | "inline"
                                | "_Thread_local"
                                | "thread_local"
                                | "const"
                                | "volatile"
                                | "restrict"
                        )
                    )))
        {
            // An unrecognized typedef-like declaration is not safe to label a rename.
            tokens[i].kind = LexKind::AmbiguousIdent;
        }
    }
    let mut open = Vec::new();
    for i in 0..tokens.len() {
        match (tokens[i].kind, tokens[i].text) {
            (LexKind::Code, "(") => open.push(i),
            (LexKind::Code, ")") => {
                if let Some(start) = open.pop()
                    && grouping(tokens, start, i)
                {
                    tokens[start].kind = LexKind::Group;
                    tokens[i].kind = LexKind::Group;
                }
            }
            _ => {}
        }
    }
}

/// `(UserType *) expression` and `sizeof(UserType)` may be type operands,
/// even without a typedef table. Do not silently call their tokens names.
fn possible_type_in_parens(tokens: &[Token<'_>], i: usize) -> bool {
    if i == 0 || tokens[i - 1].text != "(" {
        return false;
    }
    let mut end = i + 1;
    while tokens.get(end).is_some_and(|t| matches!(t.text, "*" | "const" | "volatile" | "restrict"))
    {
        end += 1;
    }
    if !tokens.get(end).is_some_and(|t| t.text == ")") {
        return false;
    }
    i.checked_sub(2).is_some_and(|p| {
        matches!(tokens[p].text, "sizeof" | "alignof" | "_Alignof" | "typeof" | "typeof_unqual")
    }) || tokens.get(end + 1).is_some_and(|t| {
        matches!(t.kind, LexKind::Ident | LexKind::AmbiguousIdent | LexKind::Number | LexKind::Text)
            || matches!(t.text, "(" | "!" | "~" | "+" | "-" | "*" | "&" | "++" | "--")
    })
}

fn grouping(tokens: &[Token<'_>], open: usize, close: usize) -> bool {
    if close <= open + 1 {
        return false;
    }
    let before = open.checked_sub(1).map(|p| tokens[p]);
    let first = tokens[open + 1];
    let after = tokens.get(close + 1).copied();
    // Calls, declarations, control conditions and explicit casts are not
    // grouping edits. A typedef cast with unknown type is also ambiguous.
    let protected = before.is_some_and(|t| {
        t.text != "return"
            && (matches!(
                t.kind,
                LexKind::Ident
                    | LexKind::AmbiguousIdent
                    | LexKind::Fixed
                    | LexKind::Type
                    | LexKind::Tag
                    | LexKind::Text
                    | LexKind::Number
            ) || matches!(t.text, ")" | "]" | "if" | "while" | "for" | "switch"))
    }) || matches!(first.kind, LexKind::Type | LexKind::Tag)
        || after.is_some_and(|t| {
            matches!(
                t.kind,
                LexKind::Ident | LexKind::AmbiguousIdent | LexKind::Text | LexKind::Number
            ) || matches!(t.text, "(" | "!" | "~")
                || (close == open + 2
                    && first.kind == LexKind::Ident
                    && matches!(t.text, "+" | "-" | "*" | "&" | "++" | "--"))
        });
    !protected
}

fn classify(old: &[Token<'_>], new: &[Token<'_>]) -> Kind {
    if old.iter().map(|t| t.text).eq(new.iter().map(|t| t.text))
        || old.iter().chain(new).any(|t| t.kind == LexKind::Directive)
    {
        return Kind::Other;
    }
    if old
        .iter()
        .filter(|t| t.kind != LexKind::Group)
        .eq(new.iter().filter(|t| t.kind != LexKind::Group))
    {
        return Kind::Parens;
    }
    if names(old, new) {
        return Kind::Names;
    }
    if type_atoms(old).eq(type_atoms(new)) {
        return Kind::Type;
    }
    if old
        .iter()
        .filter(|t| t.kind == LexKind::Text)
        .eq(new.iter().filter(|t| t.kind == LexKind::Text))
        && !old
            .iter()
            .filter(|t| t.kind == LexKind::Shape)
            .eq(new.iter().filter(|t| t.kind == LexKind::Shape))
    {
        return Kind::Shape;
    }
    Kind::Other
}

fn names(old: &[Token<'_>], new: &[Token<'_>]) -> bool {
    if old.len() != new.len() {
        return false;
    }
    let mut forward = BTreeMap::new();
    let mut reverse = BTreeMap::new();
    let mut changed = false;
    for (a, b) in old.iter().zip(new) {
        if a.kind == LexKind::Ident && b.kind == LexKind::Ident {
            // The identical names also constrain the bijection: a+b -> b+b
            // is not a rename even though only one spelling changed.
            if forward.insert(a.text, b.text).is_some_and(|v| v != b.text)
                || reverse.insert(b.text, a.text).is_some_and(|v| v != a.text)
            {
                return false;
            }
            changed |= a.text != b.text;
        } else if a != b {
            return false;
        }
    }
    changed
}

#[derive(Eq, PartialEq)]
enum TypeAtom<'a> {
    Type,
    Other(Token<'a>),
}

fn type_atoms<'a>(tokens: &'a [Token<'a>]) -> impl Iterator<Item = TypeAtom<'a>> {
    let mut tokens = tokens.iter().copied().peekable();
    std::iter::from_fn(move || {
        let first = tokens.next()?;
        if first.kind == LexKind::Type {
            // Only stars contiguous with explicit specifiers can be part of
            // this token class. A numeric/identifier expression's * stays an op.
            while tokens
                .peek()
                .is_some_and(|t| matches!(t.kind, LexKind::Type | LexKind::Tag) || t.text == "*")
            {
                tokens.next();
            }
            Some(TypeAtom::Type)
        } else {
            Some(TypeAtom::Other(first))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_owned).collect()
    }

    fn one(old: &str, new: &str) -> Kind {
        let hs = hunks(&lines(old), &lines(new));
        assert_eq!(hs.len(), 1, "{old:?} -> {new:?}: {hs:?}");
        hs[0].kind
    }

    fn replay(old: &[String], new: &[String], hs: &[Hunk]) {
        let (mut o, mut n) = (0, 0);
        let mut reconstructed = Vec::new();
        for h in hs {
            assert!(o <= h.old.start && n <= h.new.start);
            assert_ne!(old[h.old.clone()], new[h.new.clone()]);
            assert_eq!(old[o..h.old.start], new[n..h.new.start]);
            reconstructed.extend_from_slice(&old[o..h.old.start]);
            reconstructed.extend_from_slice(&new[h.new.clone()]);
            (o, n) = (h.old.end, h.new.end);
        }
        assert_eq!(old[o..], new[n..]);
        reconstructed.extend_from_slice(&old[o..]);
        assert_eq!(reconstructed, new);
    }

    #[test]
    fn identity_is_empty_and_disjoint_edits_keep_exact_ranges() {
        let old = lines("#include <stdint.h>\nint f() {\nreturn a;\n} /* anchor */\nint x;\n");
        let new = lines("#include <stdint.h>\nint f() {\nreturn (a);\n} /* anchor */\nlong x;\n");
        assert!(hunks(&old, &old).is_empty());
        let hs = hunks(&old, &new);
        assert_eq!(
            hs,
            [
                Hunk { old: 2..3, new: 2..3, kind: Kind::Parens },
                Hunk { old: 4..5, new: 4..5, kind: Kind::Type }
            ]
        );
        replay(&old, &new, &hs);
    }

    #[test]
    fn classes_require_positive_lexical_evidence() {
        for (old, new, kind) in [
            ("if (x) { f(); }", "if ((x)) { f(); }", Kind::Parens),
            ("return \"(\";", "return (\"(\");", Kind::Parens),
            ("return f();", "return f;", Kind::Other),
            ("return (int)x;", "return int x;", Kind::Other),
            ("int a0 = y; return a0 + y;", "int a1 = z; return a1 + z;", Kind::Names),
            ("return a+b;", "return c+c;", Kind::Other),
            ("return a+b;", "return b+b;", Kind::Other),
            ("widget *a;", "thing *a;", Kind::Other),
            ("extern widget *a;", "extern thing *a;", Kind::Other),
            ("return (Widget)x;", "return (Thing)x;", Kind::Other),
            ("return sizeof(Widget);", "return sizeof(Thing);", Kind::Other),
            ("if (x) a();", "while (2) a();", Kind::Shape),
            ("return (uint32_t)x;", "return (int32_t)x;", Kind::Type),
            ("const unsigned long *p;", "const uint64_t p;", Kind::Type),
            ("struct T_0 *p;", "union T_1 *p;", Kind::Type),
            ("return a*b;", "return a+b;", Kind::Other),
            ("if (x) a();", "while (x) a();", Kind::Shape),
            ("return a && b;", "return a || b;", Kind::Shape),
            ("if (x) a();", "if (2) a();", Kind::Other),
            ("return  x;", "return x;", Kind::Other),
            ("return i+++x;", "return i+ ++x;", Kind::Other),
        ] {
            assert_eq!(one(old, new), kind, "{old:?} -> {new:?}");
        }
    }

    #[test]
    fn quote_comment_and_directive_tokens_cannot_masquerade_as_edits_to_code() {
        for (old, new) in [
            ("return \"(if)\";", "return \"while\";"),
            ("x = '(';", "x = ')';"),
            ("L\"x\";", "u8\"x\";"),
            ("x(); // if", "x(); // for"),
            ("/*\n (x)\n */", "/*\n x\n */"),
            ("/*\n if(x)\n */", "/*\n switch(x)\n */"),
            ("return 1e-2f;", "return 1e-2l;"),
            ("#define F(x) (x)", "#define F(x) x"),
            ("// LINE\\\n(x)", "// LINE\\\nx"),
            ("return \"broken", "return \"braces{"),
        ] {
            assert_eq!(one(old, new), Kind::Other, "{old:?} -> {new:?}");
        }
    }

    #[test]
    fn repeated_line_alignment_is_ordered_deterministic_and_replays() {
        let mut seed = 0x1234_5678u32;
        let pool = ["int x;", "}", "{", "", "x = 0;", "return x;"];
        let mut start = || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) as usize
        };
        for _ in 0..180 {
            let old: Vec<_> =
                (0..start() % 25).map(|_| pool[start() % pool.len()].to_owned()).collect();
            let new: Vec<_> =
                (0..start() % 25).map(|_| pool[start() % pool.len()].to_owned()).collect();
            let hs = hunks(&old, &new);
            assert_eq!(hunks(&old, &new), hs);
            replay(&old, &new, &hs);
        }
    }

    #[test]
    fn work_limit_uses_full_changed_middle_instead_of_dropping_an_edit() {
        let mut old = vec!["before".to_owned()];
        old.extend((0..1800).map(|i| format!("a{i};")));
        old.push("after".to_owned());
        let mut new = vec!["before".to_owned()];
        new.extend((0..1700).map(|i| format!("b{i};")));
        new.push("after".to_owned());
        let hs = hunks(&old, &new);
        assert_eq!(hs, [Hunk { old: 1..1801, new: 1..1701, kind: Kind::Other }]);
        replay(&old, &new, &hs);
        let long = "a".repeat(3 * 1024 * 1024);
        let changed = format!("({long})");
        let hs = hunks(std::slice::from_ref(&long), std::slice::from_ref(&changed));
        assert_eq!(hs, [Hunk { old: 0..1, new: 0..1, kind: Kind::Other }]);
    }
}
