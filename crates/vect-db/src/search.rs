//! Поиск по образу: имя, строки, листинг текущей функции, hex, шаблон, overlay.
//!
//! Не запрос salsa: вход — режим и строка, их нет в базе. `string` читает
//! [`listing_strings`]; `insn` — [`listing`] **одной** функции, не всех; `hex` /
//! `pattern` сканируют код из страниц (патчи видны, как у `find_bytes`) и
//! данные из образа. `comment` — только overlay-имена,
//! комментариев D нет. `name` — функции, overlay, каталог `exports()`
//! (форвардеры образ уже отбросил) и импорты (ячейки IAT); искажённое имя
//! находится и по демангду — короткому и полному ([`crate::any_form`],
//! LST-1), текст находки — сырое имя.
//!
//! Правила сравнения ([`SearchOptions`]): по умолчанию без учёта регистра
//! (Unicode — `to_lowercase`, у ASCII-текста без аллокаций) и по
//! подстроке; `whole` — совпадение со всей строкой/именем/текстом
//! инструкции. Находки — по возрастанию адреса, без повторов адреса; у
//! строк ещё и без повторов **байт**: совпадение, байты которого уже
//! отданы находкой по соседней строке другого вида (ASCII-run, хвост
//! которого — начало UTF-16 run), второй раз не отдаётся.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::queries::{Function, cfg, functions};
use crate::{Db, ImageInput, StringKind, any_form, listing, listing_strings};

/// Сколько находок отдаём по умолчанию (CLI, MCP); дальше не сканируем.
/// Окно поиска UI задаёт свой предел (`SearchOptions::limit`).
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

    /// Режим сравнивает текст (регистр и «целиком» к нему применимы), а не
    /// байты.
    pub fn is_textual(self) -> bool {
        !matches!(self, Self::Hex | Self::Pattern)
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

/// Что нашлось: имя функции, overlay-метка, экспорт, импорт, строка
/// (по виду строки образа: ASCII, UTF-8, UTF-16LE/BE, UTF-32LE), инструкция,
/// байты, комментарий.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HitKind {
    Function,
    Label,
    Export,
    Import,
    Ascii,
    Utf8,
    /// UTF-16LE (имя `utf16` — как было до STR-1).
    Utf16,
    Utf16Be,
    Utf32,
    Insn,
    Bytes,
    Comment,
}

impl HitKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Function => "func",
            Self::Label => "label",
            Self::Export => "export",
            Self::Import => "import",
            Self::Ascii => "ascii",
            Self::Utf8 => "utf8",
            Self::Utf16 => "utf16",
            Self::Utf16Be => "utf16be",
            Self::Utf32 => "utf32",
            Self::Insn => "insn",
            Self::Bytes => "bytes",
            Self::Comment => "comment",
        }
    }
}

impl fmt::Display for HitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Находка: адрес и короткий preview. `func` — вход содержащей функции, если есть.
///
/// `preview` — строка вывода CLI/MCP (у строк с видом впереди, не длиннее
/// 80 символов); `text` — полный текст находки без вида (строка, имя,
/// инструкция, байты) — для таблицы и её подсказки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub addr: u64,
    pub preview: String,
    pub func: Option<u64>,
    pub kind: HitKind,
    pub text: String,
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

/// Правила поиска сверх режима и строки. `Default` — как у CLI/MCP: без
/// регистра, подстрока, весь образ, [`MAX_HITS`] находок, без отмены.
#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    /// Учитывать регистр (текстовые режимы).
    pub case_sensitive: bool,
    /// Совпадение со всем текстом, а не подстрока (текстовые режимы).
    pub whole: bool,
    /// Только внутри функции с этим входом — по её **протяжённости**
    /// (блоки CFG), а не «до начала следующей функции по адресу»: хвост,
    /// вынесенный компилятором за чужую функцию, — её, чужие байты между
    /// её кусками — нет.
    pub scope: Option<u64>,
    /// Предел находок; `None` — [`MAX_HITS`].
    pub limit: Option<usize>,
    /// Inclusive address to resume from. Text/string deduplication keeps the
    /// same priority as a full scan, including matches before this address.
    pub from: u64,
    /// Поднятый флаг прерывает поиск с [`SearchError::Cancelled`]: окно
    /// поиска поднимает его, когда запускает следующий.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl SearchOptions {
    fn limit(&self) -> usize {
        self.limit.unwrap_or(MAX_HITS)
    }

    fn cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn check(&self) -> Result<(), SearchError> {
        if self.cancelled() { Err(SearchError::Cancelled) } else { Ok(()) }
    }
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
    #[error("search cancelled")]
    Cancelled,
}

/// Находки по `q` с правилами по умолчанию ([`SearchOptions::default`]).
/// Пустой `query` — пустой список, не ошибка.
pub fn search(
    db: &dyn Db,
    img: ImageInput,
    q: &SearchQuery<'_>,
) -> Result<Vec<SearchHit>, SearchError> {
    search_with(db, img, q, &SearchOptions::default())
}

/// Находки по `q` по правилам `opts` и признак «есть ещё» (RV-H 22):
/// поиск идёт до `limit + 1` находок, лишняя отбрасывается. Так число
/// находок в ответе CLI и MCP честно — `limit` находок при `true` значит
/// «не меньше», а не «ровно».
pub fn search_bounded(
    db: &dyn Db,
    img: ImageInput,
    q: &SearchQuery<'_>,
    opts: &SearchOptions,
) -> Result<(Vec<SearchHit>, bool), SearchError> {
    let limit = opts.limit();
    let probe = SearchOptions { limit: Some(limit.saturating_add(1)), ..opts.clone() };
    let mut hits = search_with(db, img, q, &probe)?;
    let more = hits.len() > limit;
    hits.truncate(limit);
    Ok((hits, more))
}

/// Находки по `q` по правилам `opts`: по возрастанию адреса, без повторов
/// адреса, не больше `opts.limit` (первые по адресу).
pub fn search_with(
    db: &dyn Db,
    img: ImageInput,
    q: &SearchQuery<'_>,
    opts: &SearchOptions,
) -> Result<Vec<SearchHit>, SearchError> {
    let _prof = prof_core::profile_scope!("db::search", "{}", q.query);
    let query = q.query.trim();
    if query.is_empty() {
        return Ok(Vec::new());
    }
    opts.check()?;
    if opts.limit() == 0 {
        return Ok(Vec::new());
    }
    let extent = match opts.scope {
        Some(entry) => Some(function_extent(db, img, entry)?),
        None => None,
    };
    let m = Matcher::new(query, opts);
    let mut hits = match q.mode {
        SearchMode::Name => search_name(db, img, &m, q.names, q.overlay, opts)?,
        SearchMode::String => search_string(db, img, &m, opts, extent.as_ref())?,
        SearchMode::Insn => search_insn(db, img, &m, q.insn_addr.or(opts.scope), opts)?,
        SearchMode::Hex => search_hex(db, img, query, opts, extent.as_ref())?,
        SearchMode::Pattern => search_pattern(db, img, query, opts, extent.as_ref())?,
        SearchMode::Comment => search_comment(db, img, &m, q.overlay),
    };
    opts.check()?;
    hits.retain(|h| h.addr >= opts.from);
    if let Some(extent) = &extent {
        hits.retain(|h| extent.contains(h.addr));
        let entry = opts.scope.unwrap_or_default();
        for h in &mut hits {
            h.func = Some(entry);
        }
    }
    // Порядок — по адресу; среди равных адресов остаётся первая по порядку
    // сбора (у имён: функция, overlay, экспорт, импорт).
    hits.sort_by_key(|h| h.addr);
    hits.dedup_by_key(|h| h.addr);
    hits.truncate(opts.limit());
    Ok(hits)
}

/// Байты функции: полуоткрытые диапазоны её блоков CFG, по возрастанию,
/// слитые.
struct Extent(Vec<(u64, u64)>);

impl Extent {
    fn contains(&self, addr: u64) -> bool {
        let i = self.0.partition_point(|&(s, _)| s <= addr);
        i > 0 && addr < self.0[i - 1].1
    }
}

fn function_extent(db: &dyn Db, img: ImageInput, entry: u64) -> Result<Extent, SearchError> {
    if functions(db, img).binary_search(&entry).is_err() {
        return Err(SearchError::NeedFunction { addr: entry });
    }
    let graph = cfg(db, img, Function::new(db, entry));
    let mut ranges: Vec<(u64, u64)> = graph.blocks().map(|(_, b)| (b.start, b.end)).collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    Ok(Extent(merged))
}

/// Сравнение текста по правилам поиска.
struct Matcher {
    /// Игла: как набрана при `case`, иначе в нижнем регистре.
    needle: String,
    case: bool,
    whole: bool,
}

impl Matcher {
    fn new(query: &str, opts: &SearchOptions) -> Self {
        let case = opts.case_sensitive;
        let needle = if case { query.to_owned() } else { query.to_lowercase() };
        Self { needle, case, whole: opts.whole }
    }

    fn is_match(&self, hay: &str) -> bool {
        self.find(hay).is_some()
    }

    /// Совпадение в `hay`: `(смещение, длина)` в байтах `hay`. У ASCII-текста
    /// (строки образа — только печатный ASCII) смещение точное; у прочего
    /// текста без учёта регистра — весь `hay` (свёртка Unicode меняет длины).
    fn find(&self, hay: &str) -> Option<(usize, usize)> {
        let n = self.needle.as_str();
        if self.case {
            return if self.whole {
                (hay == n).then_some((0, hay.len()))
            } else {
                hay.find(n).map(|i| (i, n.len()))
            };
        }
        if hay.is_ascii() && n.is_ascii() {
            let (h, nb) = (hay.as_bytes(), n.as_bytes());
            return if self.whole {
                h.eq_ignore_ascii_case(nb).then_some((0, h.len()))
            } else if nb.len() > h.len() {
                None
            } else {
                h.windows(nb.len()).position(|w| w.eq_ignore_ascii_case(nb)).map(|i| (i, nb.len()))
            };
        }
        let folded = hay.to_lowercase();
        let hit = if self.whole { folded == n } else { folded.contains(n) };
        hit.then_some((0, hay.len()))
    }
}

fn search_name(
    db: &dyn Db,
    img: ImageInput,
    m: &Matcher,
    names: &BTreeMap<u64, String>,
    overlay: &BTreeMap<u64, String>,
    opts: &SearchOptions,
) -> Result<Vec<SearchHit>, SearchError> {
    let parsed = img.parsed(db);
    let base = parsed.base();
    let found = functions(db, img);
    let aliases = crate::pdb_query::pdb_aliases(db, img);
    let mut hits = Vec::new();
    for (i, &addr) in found.iter().enumerate() {
        if i % 4096 == 0 {
            opts.check()?;
        }
        let name = names.get(&addr).cloned().unwrap_or_else(|| format!("sub_{addr:X}"));
        if any_form(&name, |n| m.is_match(n)) {
            hits.push(hit(addr, HitKind::Function, name, Some(addr)));
        } else if let Some(alias) = aliases
            .get(&addr)
            .and_then(|names| names.iter().find(|name| any_form(name, |n| m.is_match(n))))
        {
            hits.push(hit(addr, HitKind::Function, alias.clone(), Some(addr)));
        }
    }
    for (&rva, name) in overlay {
        if any_form(name, |n| m.is_match(n)) {
            let addr = rva.saturating_add(base);
            hits.push(hit(addr, HitKind::Label, name.clone(), containing_in(found, parsed, addr)));
        }
    }
    opts.check()?;
    // F14: экспорт находится по любому имени своего слота (`names()`:
    // главное, затем псевдонимы — `GetProcAddress` отвечает на каждое);
    // текст попадания — совпавшее имя.
    for e in parsed.exports_slice() {
        let label = export_search_label(e);
        let text = if any_form(&label, |n| m.is_match(n)) {
            label
        } else if let Some(name) = e.names().find(|n| any_form(n, |f| m.is_match(f))) {
            name.to_owned()
        } else {
            continue;
        };
        let func = containing_in(found, parsed, e.addr);
        hits.push(hit(e.addr, HitKind::Export, text, func));
    }
    // Импорт находится по имени (`CreateFileW`, `Ord12`) и по полному
    // `dll!имя`; адрес — ячейка IAT.
    for imp in parsed.imports_slice() {
        let sym = match (&imp.name, imp.ordinal) {
            (Some(name), _) => name.clone(),
            (None, Some(ord)) => format!("Ord{ord}"),
            (None, None) => continue,
        };
        let full = format!("{}!{sym}", imp.dll);
        if any_form(&sym, |n| m.is_match(n)) || m.is_match(&full) {
            hits.push(hit(imp.iat_addr, HitKind::Import, full, None));
        }
    }
    Ok(hits)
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
    m: &Matcher,
    overlay: &BTreeMap<u64, String>,
) -> Vec<SearchHit> {
    let base = img.parsed(db).base();
    overlay
        .iter()
        .filter(|(_, name)| m.is_match(name))
        .map(|(&rva, name)| {
            let addr = rva.saturating_add(base);
            hit(addr, HitKind::Comment, name.clone(), Some(addr))
        })
        .collect()
}

/// Строки по всем секциям образа — и исполняемым: у упакованных и
/// защищённых образов строки часто лежат в секции кода.
fn search_string(
    db: &dyn Db,
    img: ImageInput,
    m: &Matcher,
    opts: &SearchOptions,
    extent: Option<&Extent>,
) -> Result<Vec<SearchHit>, SearchError> {
    let limit = opts.limit();
    let parsed = img.parsed(db);
    let starts = functions(db, img);
    let mut hits = Vec::new();
    // Байты уже отданных совпадений: начало → конец, не пересекаются.
    let mut taken: BTreeMap<u64, u64> = BTreeMap::new();
    // Строки листинга (`listing_strings`: скан и по ссылке, STR-2): поиск
    // находит то, что видно в листинге, и строку в коде тоже (мусор кода
    // сюда не попадёт, пока не совпадёт с запросом).
    for (i, s) in listing_strings(db, img).iter().enumerate() {
        if i % 4096 == 0 {
            opts.check()?;
        }
        let Some((off, len)) = m.find(&s.text) else {
            continue;
        };
        // Strings are address ordered; future match intervals cannot start
        // before this string. Keep only intervals that may still overlap.
        while taken.first_key_value().is_some_and(|(_, &end)| end <= s.addr) {
            taken.pop_first();
        }
        let kind = match s.kind {
            StringKind::Ascii => HitKind::Ascii,
            StringKind::Utf8 => HitKind::Utf8,
            StringKind::Utf16Le => HitKind::Utf16,
            StringKind::Utf16Be => HitKind::Utf16Be,
            StringKind::Utf32Le => HitKind::Utf32,
        };
        // Границы совпадения в байтах образа: префикс и само совпадение в
        // кодировке строки (UTF-8 и суррогаты — не «символ × ширина»).
        let lo = s.addr + s.kind.encode(&s.text[..off]).len() as u64;
        let hi = lo + s.kind.encode(&s.text[off..off + len]).len() as u64;
        if extent.is_some_and(|e| !e.contains(s.addr)) {
            continue;
        }
        if overlaps(&taken, lo, hi) {
            continue;
        }
        taken.insert(lo, hi);
        if s.addr < opts.from {
            continue;
        }
        let preview = preview(&format!("{kind}  {}", s.text));
        hits.push(SearchHit {
            addr: s.addr,
            preview,
            func: containing_in(starts, parsed, s.addr),
            kind,
            text: s.text.clone(),
        });
        if hits.len() >= limit {
            break;
        }
    }
    Ok(hits)
}

/// Пересекает ли `[lo, hi)` какой-нибудь из непересекающихся диапазонов.
fn overlaps(taken: &BTreeMap<u64, u64>, lo: u64, hi: u64) -> bool {
    let before = taken.range(..=lo).next_back().is_some_and(|(_, &end)| end > lo);
    let after = taken.range(lo..hi).next().is_some();
    before || after
}

fn search_insn(
    db: &dyn Db,
    img: ImageInput,
    m: &Matcher,
    insn_addr: Option<u64>,
    opts: &SearchOptions,
) -> Result<Vec<SearchHit>, SearchError> {
    let addr = insn_addr.ok_or(SearchError::NeedAddr)?;
    if functions(db, img).binary_search(&addr).is_err() {
        return Err(SearchError::NeedFunction { addr });
    }
    let listing = listing(db, img, Function::new(db, addr));
    let mut hits = Vec::new();
    for block in &listing.blocks {
        opts.check()?;
        for insn in &block.insns {
            if m.is_match(&insn.text) {
                hits.push(hit(insn.addr, HitKind::Insn, insn.text.clone(), Some(addr)));
            }
        }
    }
    // Порядок и предел — в `search_with`, как у всех режимов.
    Ok(hits)
}

fn search_hex(
    db: &dyn Db,
    img: ImageInput,
    query: &str,
    opts: &SearchOptions,
    extent: Option<&Extent>,
) -> Result<Vec<SearchHit>, SearchError> {
    let needle = parse_hex_query(query)?;
    byte_hits(db, img, needle.len(), opts, extent, |w| w == needle.as_slice())
}

fn search_pattern(
    db: &dyn Db,
    img: ImageInput,
    query: &str,
    opts: &SearchOptions,
    extent: Option<&Extent>,
) -> Result<Vec<SearchHit>, SearchError> {
    let pat = parse_pattern_query(query)?;
    byte_hits(db, img, pat.len(), opts, extent, |w| {
        pat.iter().zip(w).all(|(p, b)| p.is_none_or(|p| p == *b))
    })
}

/// Находки окна из `n` байт по всему образу, по возрастанию адреса, не
/// больше предела: код — **из страниц** (с патчами, как у
/// [`find_bytes`](crate::find_bytes)), данные — из образа (их не патчат).
/// Секции, которые перекрываются (защищённые образы), не дают повторов.
/// С `extent` — только окна, начатые в байтах функции (тоже из страниц):
/// предел считается уже внутри функции, а не по всему образу.
fn byte_hits(
    db: &dyn Db,
    img: ImageInput,
    n: usize,
    opts: &SearchOptions,
    extent: Option<&Extent>,
    pred: impl Fn(&[u8]) -> bool,
) -> Result<Vec<SearchHit>, SearchError> {
    use vect_analysis::CodeSource as _;
    let limit = opts.limit();
    let src = crate::PageSource::new(db, img);
    if let Some(extent) = extent {
        let mut at = Vec::new();
        'ranges: for &(start, end) in &extent.0 {
            opts.check()?;
            for addr in start.max(opts.from)..end {
                if (addr - start).is_multiple_of(4096) {
                    opts.check()?;
                }
                if src.bytes_at(addr, n).is_some_and(|b| pred(&b)) {
                    at.push(addr);
                    if at.len() >= limit {
                        break 'ranges;
                    }
                }
            }
        }
        return Ok(byte_hits_at(db, img, &src, n, at));
    }
    let mut at = Vec::new();
    crate::find::scan_code_from(db, img, n, opts.from, &pred, &|| opts.cancelled(), |addr| {
        at.push(addr);
        if at.len() >= limit {
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue(())
        }
    });
    opts.check()?;
    at.extend(scan_data(img.parsed(db), n, limit, opts, &pred)?);
    at.sort_unstable();
    at.dedup();
    at.truncate(limit);
    Ok(byte_hits_at(db, img, &src, n, at))
}

fn byte_hits_at(
    db: &dyn Db,
    img: ImageInput,
    src: &crate::PageSource<'_>,
    n: usize,
    at: Vec<u64>,
) -> Vec<SearchHit> {
    let parsed = img.parsed(db);
    let starts = functions(db, img);
    at.into_iter()
        .map(|addr| {
            let text = hex_preview(src, addr, n);
            SearchHit {
                preview: text.clone(),
                func: containing_in(starts, parsed, addr),
                addr,
                kind: HitKind::Bytes,
                text,
            }
        })
        .collect()
}

fn containing_in(starts: &[u64], image: &vect_image::Image, addr: u64) -> Option<u64> {
    debug_assert!(starts.is_sorted(), "functions() must be sorted");
    if !image.is_executable(addr) {
        return None;
    }
    let i = starts.partition_point(|&s| s <= addr);
    (i > 0).then(|| starts[i - 1])
}

/// Окно [`scan_data`]: столько начал находки на одно чтение и одну пробу
/// отмены (прежний скан спрашивал её раз в МиБ).
const SCAN_WINDOW: u64 = 1 << 20;

/// Неисполняемые секции образа по адресу; не больше `limit` находок.
fn scan_data(
    image: &vect_image::Image,
    n: usize,
    limit: usize,
    opts: &SearchOptions,
    pred: impl Fn(&[u8]) -> bool,
) -> Result<Vec<u64>, SearchError> {
    let mut hits = Vec::new();
    if n == 0 {
        return Ok(hits);
    }
    let mut sections: Vec<(u64, u64)> =
        image.sections().iter().filter(|s| !s.executable).map(|s| (s.start, s.end)).collect();
    sections.sort_unstable();
    for (start, end) in sections {
        opts.check()?;
        let len = end.saturating_sub(start);
        if len < n as u64 {
            continue;
        }
        // F12 (rdex 12): окнами по `SCAN_WINDOW` с нахлёстом `n - 1`, не
        // одним буфером секции: образ PE держит только байты файла, и окно
        // в заполнении нулями — копия размером в окно, а не в секцию.
        // Заполнение нулями — нули (шаблон из нулей находится и там, как в
        // плоском буфере); окно с байтом, которого у образа нет, — без
        // находок, как раньше секция целиком.
        let last = start + (len - n as u64);
        let mut at = start.max(opts.from);
        while at <= last {
            opts.check()?;
            let span = (last - at).min(SCAN_WINDOW - 1) + 1;
            if let Some(bytes) = image.bytes_at(at, (span as usize) + n - 1) {
                for off in 0..span as usize {
                    if pred(&bytes[off..off + n]) {
                        hits.push(at + off as u64);
                        if hits.len() >= limit {
                            return Ok(hits);
                        }
                    }
                }
            }
            at += span;
        }
    }
    Ok(hits)
}

/// Байты находки для превью — через [`PageSource`](crate::PageSource):
/// код с патчами, данные из образа. У конца образа — сколько есть.
fn hex_preview(src: &crate::PageSource<'_>, addr: u64, n: usize) -> String {
    use vect_analysis::CodeSource as _;
    let take = n.clamp(1, 16);
    (1..=take).rev().find_map(|k| src.bytes_at(addr, k)).map(|b| hex_bytes(&b)).unwrap_or_default()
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

fn hit(addr: u64, kind: HitKind, text: String, func: Option<u64>) -> SearchHit {
    SearchHit { addr, preview: preview(&text), func, kind, text }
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
