//! Shared C lexical vocabulary and balanced-token view for tolerant readers.
use super::CShapeError;

pub(super) fn ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

pub(super) fn ident_continue(c: u8) -> bool {
    ident_start(c) || c.is_ascii_digit()
}

pub(super) fn is_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(ident_start) && bytes.all(ident_continue)
}

pub(super) struct Token<'s> {
    pub text: &'s str,
    pub byte: usize,
    pub ident: bool,
}

pub(super) struct Lexed<'s> {
    pub tokens: Vec<Token<'s>>,
    // Both endpoints of each group map to one another; other tokens have no mate.
    pub mates: Vec<usize>,
}

// MSVC's large preprocessed translation units fit below this token budget.
const TOKEN_LIMIT: usize = 1 << 20;

pub(super) fn tokenize(source: &str) -> Result<Lexed<'_>, CShapeError> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut mates = Vec::new();
    let mut opens = Vec::<(u8, usize)>::new();
    let mut i = 0;
    let mut line_start = true;
    if source.starts_with('\u{feff}') {
        i = '\u{feff}'.len_utf8();
    }

    while let Some(&c) = bytes.get(i) {
        if c.is_ascii_whitespace() {
            line_start |= c == b'\n';
            i += 1;
            continue;
        }
        let rest = &bytes[i..];
        if (line_start && c == b'#') || rest.starts_with(b"//") {
            i += logical_line_end(rest);
            line_start = true;
            continue;
        }
        if rest.starts_with(b"/*") {
            let Some(off) = rest[2..].windows(2).position(|w| w == b"*/") else {
                return Err(syntax(i, "closing block comment"));
            };
            let size = off + 4;
            line_start |= rest[..size].contains(&b'\n');
            i += size;
            continue;
        }

        if tokens.len() == TOKEN_LIMIT {
            return Err(syntax(i, "token count within C shape budget"));
        }
        line_start = false;
        let at = i;
        let ident = source_ident_start(c);
        i += match c {
            b'\'' | b'"' => literal_end(rest).ok_or_else(|| syntax(at, "closed C literal"))?,
            _ if ident => 1 + rest[1..].iter().take_while(|&&b| source_ident_continue(b)).count(),
            _ if c.is_ascii_digit() || c == b'.' && rest.get(1).is_some_and(u8::is_ascii_digit) => {
                number_end(rest)
            }
            _ => punctuation_end(rest),
        };
        let index = tokens.len();
        tokens.push(Token { text: &source[at..i], byte: at, ident });
        mates.push(usize::MAX);
        match c {
            b'(' | b'[' | b'{' => opens.push((c, index)),
            b')' | b']' | b'}' => {
                let Some((open, first)) = opens.pop() else {
                    return Err(syntax(at, "opening delimiter"));
                };
                if !matches!((open, c), (b'(', b')') | (b'[', b']') | (b'{', b'}')) {
                    return Err(syntax(at, "matching delimiter"));
                }
                mates[first] = index;
                mates[index] = first;
            }
            _ => {}
        }
    }
    if let Some((_, index)) = opens.pop() {
        return Err(syntax(tokens[index].byte, "closing delimiter"));
    }
    Ok(Lexed { tokens, mates })
}

fn syntax(byte: usize, expected: &'static str) -> CShapeError {
    CShapeError::Syntax { byte, expected }
}

fn source_ident_start(c: u8) -> bool {
    // Keep an entire UTF-8 identifier together. MSVC also accepts dollar signs.
    ident_start(c) || c >= 0x80 || c == b'$'
}

fn source_ident_continue(c: u8) -> bool {
    source_ident_start(c) || c.is_ascii_digit()
}

fn logical_line_end(bytes: &[u8]) -> usize {
    for (i, &c) in bytes.iter().enumerate() {
        if c == b'\n' {
            let before_newline = if i > 0 && bytes[i - 1] == b'\r' { i - 1 } else { i };
            if before_newline == 0 || bytes[before_newline - 1] != b'\\' {
                return i + 1;
            }
        }
    }
    bytes.len()
}

fn literal_end(bytes: &[u8]) -> Option<usize> {
    let mut i = 1;
    let delimiter = bytes[0];
    while let Some(&c) = bytes.get(i) {
        if c == delimiter {
            return Some(i + 1);
        }
        if c == b'\n' || c == b'\r' {
            return None;
        }
        if c == b'\\' {
            i += if bytes.get(i + 1..i + 3) == Some(b"\r\n") { 3 } else { 2 };
        } else {
            i += 1;
        }
    }
    None
}

fn number_end(bytes: &[u8]) -> usize {
    let mut i = 1;
    while let Some(&c) = bytes.get(i) {
        if source_ident_continue(c)
            || c == b'.'
            || matches!(c, b'+' | b'-') && matches!(bytes[i - 1], b'e' | b'E' | b'p' | b'P')
        {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn punctuation_end(bytes: &[u8]) -> usize {
    if matches!(bytes.get(..3), Some(b"..." | b"<<=" | b">>=")) {
        return 3;
    }
    if matches!(
        bytes.get(..2),
        Some(
            b"&&"
                | b"||"
                | b"->"
                | b"++"
                | b"--"
                | b"<<"
                | b">>"
                | b"=="
                | b"!="
                | b"<="
                | b">="
                | b"+="
                | b"-="
                | b"*="
                | b"/="
                | b"%="
                | b"&="
                | b"|="
                | b"^="
                | b"::"
        )
    ) {
        return 2;
    }
    1
}
