//! Поиск по образу: имя, строки, листинг текущей функции, hex, шаблон, overlay.
//!
//! Не запрос salsa: вход — режим и строка, их нет в базе. `string` читает
//! [`strings`]; `insn` — [`listing`] **одной** функции, не всех; `hex` /
//! `pattern` сканируют код из страниц (патчи видны, как у `find_bytes`) и
//! данные из образа. `comment` — только overlay-имена,
//! комментариев D нет. `name` — функции, overlay и каталог `exports()`
//! (форвардеры образ уже отбросил).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::str::FromStr;

use crate::queries::{Function, functions};
use crate::{Db, ImageInput, StringKind, listing, strings};

/// Сколько находок отдаём; дальше не сканируем.
pub const MAX_HITS: usize = 500;
/// Длиннее шаблон/hex не принимаем.
pub const MAX_NEEDLE: usize = 64;

/// Режим поля поиска.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SearchMode {
    Name,
    String,
    Insn,
    Hex,
    Pattern,
    Comment,
}

impl SearchMode {
    pub const ALL: [Self; 6] =
        [Self::Name, Self::String, Self::Insn, Self::Hex, Self::Pattern, Self::Comment];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::String => "string",
            Self::Insn => "insn",
            Self::Hex => "hex",
            Self::Pattern => "pattern",
            Self::Comment => "comment",
        }
    }
}

impl fmt::Display for SearchMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SearchMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "name" => Ok(Self::Name),
            "string" => Ok(Self::String),
            "insn" => Ok(Self::Insn),
            "hex" => Ok(Self::Hex),
            "pattern" => Ok(Self::Pattern),
            "comment" => Ok(Self::Comment),
            other => Err(format!(
                "unknown search mode {other:?}: name, string, insn, hex, pattern, comment"
            )),
        }
    }
}

/// Находка: адрес и короткий preview. `func` — вход содержащей функции, если есть.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub addr: u64,
    pub preview: String,
    pub func: Option<u64>,
}

/// Вход поиска, кроме образа.
pub struct SearchQuery<'a> {
    pub mode: SearchMode,
    pub query: &'a str,
    /// Текущая функция — только для [`SearchMode::Insn`].
    pub insn_addr: Option<u64>,
    /// Свёрнутые имена (VA → имя) для [`SearchMode::Name`].
    pub names: &'a BTreeMap<u64, String>,
    /// Overlay (RVA → имя) для [`SearchMode::Comment`] и имён.
    pub overlay: &'a BTreeMap<u64, String>,
}

/// Почему запрос не поиск.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SearchError {
    #[error("{0}")]
    BadQuery(String),
    #[error("insn search needs a function address")]
    NeedAddr,
    #[error("{addr:#x} is not a function")]
    NeedFunction { addr: u64 },
}

/// Находки по `q`. Пустой `query` — пустой список, не ошибка.
pub fn search(
    db: &dyn Db,
    img: ImageInput,
    q: &SearchQuery<'_>,
) -> Result<Vec<SearchHit>, SearchError> {
    let query = q.query.trim();
    if query.is_empty() {
        return Ok(Vec::new());
    }
    match q.mode {
        SearchMode::Name => Ok(search_name(db, img, query, q.names, q.overlay)),
        SearchMode::String => Ok(search_string(db, img, query)),
        SearchMode::Insn => search_insn(db, img, query, q.insn_addr),
        SearchMode::Hex => search_hex(db, img, query),
        SearchMode::Pattern => search_pattern(db, img, query),
        SearchMode::Comment => Ok(search_comment(db, img, query, q.overlay)),
    }
}

fn search_name(
    db: &dyn Db,
    img: ImageInput,
    query: &str,
    names: &BTreeMap<u64, String>,
    overlay: &BTreeMap<u64, String>,
) -> Vec<SearchHit> {
    let needle = query.to_ascii_lowercase();
    let parsed = img.parsed(db);
    let base = parsed.base();
    let found = functions(db, img);
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();
    for &addr in found {
        let name = names.get(&addr).cloned().unwrap_or_else(|| format!("sub_{addr:X}"));
        if name.to_ascii_lowercase().contains(&needle) {
            push_hit(&mut hits, addr, &name, Some(addr), &mut seen);
        }
    }
    for (&rva, name) in overlay {
        if !name.to_ascii_lowercase().contains(&needle) {
            continue;
        }
        let addr = rva.saturating_add(base);
        push_hit(&mut hits, addr, name, Some(addr), &mut seen);
    }
    // `functions` уже по возрастанию.
    let starts: &[u64] = found;
    for e in parsed.exports_slice() {
        let label = export_search_label(e);
        let preview = if label.to_ascii_lowercase().contains(&needle) {
            label
        } else if e.name.to_ascii_lowercase().contains(&needle) {
            e.name.clone()
        } else {
            continue;
        };
        let func = containing_in(starts, parsed, e.addr);
        push_hit(&mut hits, e.addr, &preview, func, &mut seen);
    }
    hits
}

/// Имя для поиска: именованный экспорт как в каталоге, безымянный — `Ord{n}`.
fn export_search_label(e: &vect_image::ExportedSymbol) -> String {
    let n = e.ordinal.to_string();
    if e.name.len() == 4 + n.len() && e.name.starts_with("ord_") && e.name.ends_with(&n) {
        format!("Ord{}", e.ordinal)
    } else {
        e.name.clone()
    }
}

fn search_comment(
    db: &dyn Db,
    img: ImageInput,
    query: &str,
    overlay: &BTreeMap<u64, String>,
) -> Vec<SearchHit> {
    let needle = query.to_ascii_lowercase();
    let base = img.parsed(db).base();
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();
    for (&rva, name) in overlay {
        if name.to_ascii_lowercase().contains(&needle) {
            let addr = rva.saturating_add(base);
            push_hit(&mut hits, addr, name, Some(addr), &mut seen);
        }
    }
    hits
}

fn search_string(db: &dyn Db, img: ImageInput, query: &str) -> Vec<SearchHit> {
    let needle = query.to_ascii_lowercase();
    let mut hits = Vec::new();
    for s in strings(db, img) {
        if s.text.to_ascii_lowercase().contains(&needle) {
            let kind = match s.kind {
                StringKind::Ascii => "ascii",
                StringKind::Utf16 => "utf16",
            };
            hits.push(SearchHit {
                addr: s.addr,
                preview: preview(&format!("{kind}  {}", s.text)),
                func: containing_function(db, img, s.addr),
            });
            if hits.len() >= MAX_HITS {
                break;
            }
        }
    }
    hits
}

fn search_insn(
    db: &dyn Db,
    img: ImageInput,
    query: &str,
    insn_addr: Option<u64>,
) -> Result<Vec<SearchHit>, SearchError> {
    let addr = insn_addr.ok_or(SearchError::NeedAddr)?;
    if functions(db, img).binary_search(&addr).is_err() {
        return Err(SearchError::NeedFunction { addr });
    }
    let needle = query.to_ascii_lowercase();
    let listing = listing(db, img, Function::new(db, addr));
    let mut hits = Vec::new();
    for block in &listing.blocks {
        for insn in &block.insns {
            if insn.text.to_ascii_lowercase().contains(&needle) {
                hits.push(SearchHit {
                    addr: insn.addr,
                    preview: preview(&insn.text),
                    func: Some(addr),
                });
                if hits.len() >= MAX_HITS {
                    return Ok(hits);
                }
            }
        }
    }
    Ok(hits)
}

fn search_hex(db: &dyn Db, img: ImageInput, query: &str) -> Result<Vec<SearchHit>, SearchError> {
    let needle = parse_hex_query(query)?;
    Ok(byte_hits(db, img, needle.len(), |w| w == needle.as_slice()))
}

fn search_pattern(
    db: &dyn Db,
    img: ImageInput,
    query: &str,
) -> Result<Vec<SearchHit>, SearchError> {
    let pat = parse_pattern_query(query)?;
    Ok(byte_hits(db, img, pat.len(), |w| pat.iter().zip(w).all(|(p, b)| p.is_none_or(|p| p == *b))))
}

/// Находки окна из `n` байт по всему образу, по возрастанию адреса, не
/// больше [`MAX_HITS`]: код — **из страниц** (с патчами, как у
/// [`find_bytes`](crate::find_bytes)), данные — из образа (их не патчат).
fn byte_hits(
    db: &dyn Db,
    img: ImageInput,
    n: usize,
    pred: impl Fn(&[u8]) -> bool,
) -> Vec<SearchHit> {
    let mut at = crate::find::scan_code(db, img, n, MAX_HITS, &pred);
    at.extend(scan_data(img.parsed(db), n, &pred));
    at.sort_unstable();
    at.truncate(MAX_HITS);
    let src = crate::PageSource::new(db, img);
    at.into_iter()
        .map(|addr| SearchHit {
            preview: hex_preview(&src, addr, n),
            func: containing_function(db, img, addr),
            addr,
        })
        .collect()
}

/// Функции отсортированы (`discover_functions` сортирует) — двоичный поиск
/// по срезу, без копии и сортировки на каждую находку.
fn containing_function(db: &dyn Db, img: ImageInput, addr: u64) -> Option<u64> {
    let starts = functions(db, img);
    debug_assert!(starts.is_sorted(), "functions() must be sorted");
    containing_in(starts, img.parsed(db), addr)
}

fn containing_in(starts: &[u64], image: &vect_image::Image, addr: u64) -> Option<u64> {
    if !image.is_executable(addr) {
        return None;
    }
    let i = starts.partition_point(|&s| s <= addr);
    (i > 0).then(|| starts[i - 1])
}

/// Неисполняемые секции образа по адресу; не больше [`MAX_HITS`] находок.
fn scan_data(image: &vect_image::Image, n: usize, pred: impl Fn(&[u8]) -> bool) -> Vec<u64> {
    let mut hits = Vec::new();
    if n == 0 {
        return hits;
    }
    let mut sections: Vec<(u64, u64)> =
        image.sections().iter().filter(|s| !s.executable).map(|s| (s.start, s.end)).collect();
    sections.sort_unstable();
    for (start, end) in sections {
        let Ok(len) = usize::try_from(end.saturating_sub(start)) else {
            continue;
        };
        if len < n {
            continue;
        }
        let Some(bytes) = image.bytes_at(start, len) else {
            continue;
        };
        for off in 0..=bytes.len() - n {
            if pred(&bytes[off..off + n]) {
                hits.push(start + off as u64);
                if hits.len() >= MAX_HITS {
                    return hits;
                }
            }
        }
    }
    hits
}

/// Байты находки для превью — через [`PageSource`](crate::PageSource):
/// код с патчами, данные из образа. У конца образа — сколько есть.
fn hex_preview(src: &crate::PageSource<'_>, addr: u64, n: usize) -> String {
    use vect_analysis::CodeSource as _;
    let take = n.clamp(1, 16);
    (1..=take).rev().find_map(|k| src.bytes_at(addr, k)).map(hex_bytes).unwrap_or_default()
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i != 0 {
            s.push(' ');
        }
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn parse_hex_query(s: &str) -> Result<Vec<u8>, SearchError> {
    let compact = compact_hex(s);
    if compact.is_empty() {
        return Err(SearchError::BadQuery("empty hex".into()));
    }
    if compact.contains('?') {
        return Err(SearchError::BadQuery("hex mode does not accept ?? (use pattern)".into()));
    }
    decode_hex_digits(&compact)
}

fn parse_pattern_query(s: &str) -> Result<Vec<Option<u8>>, SearchError> {
    let compact = compact_hex(s);
    if compact.is_empty() {
        return Err(SearchError::BadQuery("empty pattern".into()));
    }
    let bytes = compact.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(SearchError::BadQuery(format!(
            "pattern has an odd number of digits ({})",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'?' && bytes[i + 1] == b'?' {
            out.push(None);
        } else if bytes[i] == b'?' || bytes[i + 1] == b'?' {
            return Err(SearchError::BadQuery("expected ?? or two hex digits".into()));
        } else {
            out.push(Some(hex_pair(bytes[i], bytes[i + 1])?));
        }
        i += 2;
        if out.len() > MAX_NEEDLE {
            return Err(SearchError::BadQuery(format!(
                "pattern of {} bytes is longer than {MAX_NEEDLE} bytes",
                out.len()
            )));
        }
    }
    if out.is_empty() {
        return Err(SearchError::BadQuery("empty pattern".into()));
    }
    if out.iter().all(Option::is_none) {
        return Err(SearchError::BadQuery("pattern has no concrete byte".into()));
    }
    Ok(out)
}

fn decode_hex_digits(compact: &str) -> Result<Vec<u8>, SearchError> {
    let bytes = compact.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(SearchError::BadQuery(format!(
            "hex has an odd number of digits ({})",
            bytes.len()
        )));
    }
    if bytes.len() / 2 > MAX_NEEDLE {
        return Err(SearchError::BadQuery(format!(
            "hex of {} bytes is longer than {MAX_NEEDLE} bytes",
            bytes.len() / 2
        )));
    }
    bytes.chunks(2).map(|p| hex_pair(p[0], p[1])).collect()
}

fn hex_pair(a: u8, b: u8) -> Result<u8, SearchError> {
    let digit = |c: u8| {
        let c = char::from(c);
        c.to_digit(16).ok_or_else(|| SearchError::BadQuery(format!("bad hex digit {c:?}")))
    };
    Ok((digit(a)? * 16 + digit(b)?) as u8)
}

fn compact_hex(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase()
}

fn push_hit(
    hits: &mut Vec<SearchHit>,
    addr: u64,
    text: &str,
    func: Option<u64>,
    seen: &mut BTreeSet<u64>,
) {
    if hits.len() >= MAX_HITS || !seen.insert(addr) {
        return;
    }
    hits.push(SearchHit { addr, preview: preview(text), func });
}

fn preview(s: &str) -> String {
    const MAX: usize = 80;
    if s.chars().count() <= MAX {
        return s.to_owned();
    }
    let t: String = s.chars().take(MAX).collect();
    format!("{t}…")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_pattern_parse_spaces_and_wildcards() {
        assert_eq!(parse_hex_query("48 8b c4").unwrap(), vec![0x48, 0x8b, 0xc4]);
        assert_eq!(parse_hex_query("488BC4").unwrap(), vec![0x48, 0x8b, 0xc4]);
        assert!(parse_hex_query("48 ?? c4").is_err());
        assert_eq!(
            parse_pattern_query("48 8b ?? 05").unwrap(),
            vec![Some(0x48), Some(0x8b), None, Some(0x05)]
        );
        assert_eq!(
            parse_pattern_query("488b??05").unwrap(),
            vec![Some(0x48), Some(0x8b), None, Some(0x05)]
        );
        assert!(parse_pattern_query("?? ?? ").is_err());
        assert!(parse_hex_query("48 8").is_err());
        assert!("nope".parse::<SearchMode>().is_err());
        assert_eq!("Hex".parse::<SearchMode>().unwrap(), SearchMode::Hex);
    }
}
