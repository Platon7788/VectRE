//! RV-H H7 (1): панель C на `egui-listing`.
//!
//! До H7 панель отдавала весь текст C одному `Label` (`egui_extras::
//! code_view_ui`): каждый кадр — клон `LayoutJob` всего текста из кэша
//! подсветки и хэш его в кэше галлей, а галлея держала глифы и сетку
//! всех строк. Теперь текст — источник строк виджета листинга
//! ([`CSource`]): виджет строит только строки, въехавшие в окно, и
//! хранит их между кадрами до смены [`CSource::version`].
//!
//! Модель ([`CModel`]) считается раз на снимок функции (ключ — образ, RVA,
//! номер снимка [`FunctionSnapshot::seq`]): начала строк тела, адрес
//! каждой строки (меньший из её спанов B4), обратная карта адрес → строка
//! и имена вызываемых. Строка токенизируется в `build_line` — память
//! модели — 12 байт на строку, не на символ.
//!
//! Что панель делает (чек-лист H7): цвет токенов (ключевые слова, типы,
//! числа, строки, комментарии, препроцессор, импорты `mod!name`); имена
//! функций и данных — ссылки (двойной клик / Enter — переход к функции,
//! `N` — переименование тем же путём, что в листинге, `X` — перекрёстки);
//! подсветка одинаковых идентификаторов по наведению; выделение строк и
//! символов, `Ctrl+C`; клик по строке — подсветка её адресов в листинге и
//! переход по импорту (как до H7); курсор листинга — отметка и прокрутка
//! к строке C; комментарий строки C — комментарий её инструкции (тот же
//! путь, что у листинга); состояния «частично» (`done = false`) и
//! «обрезано» (предел печати [`C_PRINT_MAX_BYTES`]) — в полосе над текстом.

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

use egui_listing::{
    CopyFormat, KeyMap, LineBuilder, LineKind, LineMark, ListingConfig, ListingSource, Selection,
    SymbolId, Token, TokenClass, Xref, highlight_key_of,
};

use crate::i18n::Locale;
use crate::listing_source::{DataNames, XrefCache};
use crate::view::{FunctionSnapshot, ViewState};

/// Предел печати C в снимок: тело длиннее режется по границе строки, в
/// конец — строка-комментарий о том, сколько показано
/// ([`truncate_c`]). 4 МиБ — порядка 100 000 строк: kernel32 печатает
/// сотни КиБ, вид прокручивает их без потерь, а снимок в кэше
/// `ViewState` не держит десятки МиБ текста одной функции.
pub(crate) const C_PRINT_MAX_BYTES: usize = 4 << 20;

/// Строка начинается внутри `/* … */` (старший бит начала строки).
const IN_BLOCK: u32 = 1 << 31;
/// Строка без адреса (нет спана).
const NO_ADDR: u64 = u64::MAX;

/// Чем снимок обрезан пределом печати: строк тела показано и было.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CTruncated {
    pub shown_lines: u32,
    pub total_lines: u32,
    pub total_bytes: u64,
}

/// Обрезать текст C (`header_lines` строк баннера + тело + диагностики)
/// пределом печати: `None` — помещается. Режется по границе строки, в
/// конец — комментарий C с числами (его видно и в копии текста).
pub(crate) fn truncate_c(c: &mut String, max: usize) -> Option<CTruncated> {
    if c.len() <= max {
        return None;
    }
    let total_lines = c.lines().count() as u32;
    let total_bytes = c.len() as u64;
    let cut = c[..c.floor_char_boundary(max)].rfind('\n').map_or(0, |i| i + 1);
    c.truncate(cut);
    let shown_lines = c.lines().count() as u32;
    use std::fmt::Write as _;
    let _ = writeln!(
        c,
        "/* VectRE: output truncated at {max} bytes: {shown_lines} of {total_lines} lines shown ({total_bytes} bytes) */"
    );
    Some(CTruncated { shown_lines, total_lines, total_bytes })
}

/// Пустой кэш перекрёстков (образ, у которого ответов ещё нет).
pub(crate) static NO_XREFS: XrefCache = XrefCache::new();

/// Ключ модели: образ, RVA функции, номер снимка.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CKey {
    pub image_id: u64,
    pub rva: u64,
    pub seq: u64,
}

/// Модель текста C одного снимка (см. модуль).
#[derive(Debug, Default)]
pub(crate) struct CModel {
    pub key: Option<CKey>,
    /// Байт баннера в `snap.c` — тело начинается за ним.
    body_start: usize,
    /// Начала строк тела (от `body_start`), [`IN_BLOCK`] — бит строки,
    /// начатой внутри блочного комментария.
    starts: Vec<u32>,
    /// Первая строка печати диагностик (`  diagnostics:`).
    diag_from: Option<u32>,
    /// Адрес строки — меньший из её спанов, [`NO_ADDR`] — нет спана.
    line_addr: Vec<u64>,
    /// `(адрес, строка)` по возрастанию — адрес → строка C.
    by_addr: Vec<(u64, u32)>,
    /// Имена вызываемых (перекрёстки снимка) → адрес, по имени.
    names: Vec<(Box<str>, u64)>,
    /// `done = false` печати: разбор кончился раньше функции.
    pub partial: bool,
    pub truncated: Option<CTruncated>,
}

impl CModel {
    /// Модель снимка `snap` функции `addr`/`name` образа.
    #[must_use]
    pub(crate) fn new(key: CKey, snap: &FunctionSnapshot, addr: u64, name: &str) -> Self {
        let _prof = prof_core::profile_scope!("c_view::model");
        let c = snap.c.as_str();
        let mut body_start = 0usize;
        let mut banner = "";
        for _ in 0..snap.c_header_lines {
            match c[body_start..].find('\n') {
                Some(i) => {
                    if banner.is_empty() {
                        banner = &c[body_start..body_start + i];
                    }
                    body_start += i + 1;
                }
                None => {
                    body_start = c.len();
                    break;
                }
            }
        }
        let body = &c[body_start..];
        let mut starts = Vec::with_capacity(body.len() / 32 + 1);
        let mut diag_from = None;
        let mut in_block = false;
        let mut at = 0usize;
        while at < body.len() {
            let end = body[at..].find('\n').map_or(body.len(), |i| at + i);
            let line = &body[at..end];
            let n = starts.len() as u32;
            if diag_from.is_none() && line.starts_with("  diagnostics:") {
                diag_from = Some(n);
            }
            starts.push(at as u32 | if in_block { IN_BLOCK } else { 0 });
            in_block = block_state_after(line, in_block);
            at = end + 1;
        }
        let mut line_addr = vec![NO_ADDR; starts.len()];
        let mut by_addr = Vec::new();
        for span in &snap.spans {
            let Some(i) = (span.line as usize).checked_sub(1).filter(|&i| i < starts.len()) else {
                continue;
            };
            for &a in &span.addrs {
                line_addr[i] = line_addr[i].min(a);
                by_addr.push((a, i as u32));
            }
        }
        by_addr.sort_unstable();
        by_addr.dedup_by_key(|p| p.0);
        let mut names: Vec<(Box<str>, u64)> = snap
            .xrefs_to
            .iter()
            .chain(snap.xrefs_from.iter())
            .filter(|x| !x.name.is_empty())
            .map(|x| (x.name.as_str().into(), x.addr))
            .collect();
        if !name.is_empty() {
            names.push((name.into(), addr));
        }
        names.sort_unstable();
        names.dedup_by(|a, b| a.0 == b.0);
        Self {
            key: Some(key),
            body_start,
            starts,
            diag_from,
            line_addr,
            by_addr,
            names,
            partial: banner.ends_with("(partial)"),
            truncated: snap.c_truncated,
        }
    }

    /// Строк тела.
    #[must_use]
    pub(crate) fn line_count(&self) -> usize {
        self.starts.len()
    }

    /// Текст строки `i` тела (без перевода строки) и бит «внутри `/* */`».
    fn line<'a>(&self, c: &'a str, i: usize) -> Option<(&'a str, bool)> {
        let s = *self.starts.get(i)?;
        let start = self.body_start + (s & !IN_BLOCK) as usize;
        let end = match self.starts.get(i + 1) {
            Some(&n) => self.body_start + (n & !IN_BLOCK) as usize - 1,
            None => c.len(),
        };
        let text = c.get(start..end.max(start))?;
        let text = text.strip_suffix('\n').unwrap_or(text);
        Some((text.strip_suffix('\r').unwrap_or(text), s & IN_BLOCK != 0))
    }

    /// Адрес строки `i` (меньший из спанов).
    #[must_use]
    pub(crate) fn line_addr(&self, i: usize) -> Option<u64> {
        self.line_addr.get(i).copied().filter(|&a| a != NO_ADDR)
    }

    /// Строка C, чей спан содержит `addr`, а без точного — строка
    /// ближайшего меньшего адреса функции.
    #[must_use]
    pub(crate) fn line_of_addr(&self, addr: u64) -> Option<usize> {
        let (lo, hi) = (self.by_addr.first()?.0, self.by_addr.last()?.0);
        if addr < lo || addr > hi.saturating_add(16) {
            return None;
        }
        let i = self.by_addr.partition_point(|p| p.0 <= addr);
        Some(self.by_addr[i.checked_sub(1)?].1 as usize)
    }

    /// Байт, которые держит модель (замер памяти панели).
    #[must_use]
    #[cfg(test)]
    pub(crate) fn heap_bytes(&self) -> usize {
        use std::mem::size_of;
        self.starts.capacity() * 4
            + self.line_addr.capacity() * 8
            + self.by_addr.capacity() * size_of::<(u64, u32)>()
            + self.names.iter().map(|(n, _)| n.len() + size_of::<(Box<str>, u64)>()).sum::<usize>()
    }

    fn name_addr(&self, name: &str) -> Option<u64> {
        let i = self.names.binary_search_by(|(n, _)| (**n).cmp(name)).ok()?;
        Some(self.names[i].1)
    }
}

/// Блочный комментарий открыт в конце строки, если был открыт в начале
/// `in_block`. Строки и символьные литералы его не открывают.
fn block_state_after(line: &str, mut in_block: bool) -> bool {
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

fn is_ident(c: u8) -> bool {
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
        let sym = b[i + module + 1..].iter().take_while(|&&x| is_ident(x)).count();
        return (i + module + 1 + sym, CTok::Import);
    }
    let mut j = i;
    loop {
        j += b[j..].iter().take_while(|&&x| is_ident(x)).count();
        if b.get(j) == Some(&b':')
            && b.get(j + 1) == Some(&b':')
            && b.get(j + 2).is_some_and(|&x| is_ident_start(x))
        {
            j += 2;
        } else {
            break;
        }
    }
    (j.max(i + 1), CTok::Ident)
}

/// Префиксы автоимён с адресом (как у листинга).
const AUTO_NAME_PREFIXES: [&str; 13] = [
    "sub_", "loc_", "off_", "unk_", "byte_", "word_", "dword_", "qword_", "tbyte_", "xmmword_",
    "ymmword_", "asc_", "unwind_",
];

/// Источник строк C на кадр.
pub(crate) struct CSource<'a> {
    pub c: &'a str,
    pub model: &'a CModel,
    pub data_names: Option<&'a DataNames>,
    /// Комментарии образа по VA — комментарий строки C — комментарий её
    /// адреса (инструкции).
    pub comments: Option<&'a BTreeMap<u64, String>>,
    pub xrefs: &'a XrefCache,
    /// Строки C (1-based), подсвеченные курсором листинга.
    pub highlighted: &'a [u32],
    /// Версия имён образа и комментариев: входят в [`ListingSource::version`].
    pub names_version: u64,
    pub comments_version: u64,
}

impl CSource<'_> {
    /// Адрес имени: вызываемые снимка и сама функция, метки данных, автоимя.
    fn symbol_addr(&self, name: &str) -> Option<u64> {
        if let Some(a) = self.model.name_addr(name) {
            return Some(a);
        }
        if let Some(a) = self.data_names.and_then(|d| d.lookup(name)) {
            return Some(a);
        }
        let hex = AUTO_NAME_PREFIXES.iter().find_map(|p| name.strip_prefix(p))?;
        u64::from_str_radix(hex, 16).ok()
    }
}

impl ListingSource for CSource<'_> {
    fn line_count(&self) -> usize {
        self.model.line_count()
    }

    fn build_line(&self, index: usize, out: &mut LineBuilder<'_>) {
        let Some((text, in_block)) = self.model.line(self.c, index) else {
            return;
        };
        out.kind(LineKind::Instruction);
        if let Some(a) = self.model.line_addr(index) {
            out.address(a);
            if let Some(c) = self.comments.and_then(|m| m.get(&a)) {
                out.comment(c);
            }
        }
        if self.model.diag_from.is_some_and(|d| index as u32 >= d) {
            out.dim();
        }
        let mut toks = Vec::with_capacity(16);
        tokenize(text, in_block, &mut toks);
        for &(s, e, kind) in &toks {
            let t = &text[s..e];
            match kind {
                CTok::Space => {
                    out.token(Token::new(t, TokenClass::Plain));
                }
                CTok::Keyword => {
                    out.keyword(t);
                }
                CTok::Type => {
                    out.token(Token::new(t, TokenClass::Register));
                }
                CTok::Number => {
                    out.immediate(t);
                }
                CTok::Str => {
                    out.token(Token::new(t, TokenClass::String));
                }
                CTok::Comment | CTok::Preproc => {
                    out.token(Token::new(t, TokenClass::Comment));
                }
                CTok::Punct => {
                    out.punct(t);
                }
                CTok::Import => {
                    out.token(
                        Token::new(t, TokenClass::Label)
                            .with_highlight_key(Some(highlight_key_of(t))),
                    );
                }
                CTok::Ident => match self.symbol_addr(t) {
                    Some(a) => {
                        out.symbol_ref(t, SymbolId(a), Some(a));
                    }
                    None => {
                        out.token(
                            Token::new(t, TokenClass::Plain)
                                .with_highlight_key(Some(highlight_key_of(t))),
                        );
                    }
                },
            }
        }
    }

    fn find_by_address(&self, addr: u64) -> Option<usize> {
        self.model.line_of_addr(addr)
    }

    fn version(&self) -> u64 {
        let mut h = std::hash::DefaultHasher::new();
        self.model.key.hash(&mut h);
        self.names_version.hash(&mut h);
        self.comments_version.hash(&mut h);
        self.data_names.is_some().hash(&mut h);
        h.finish()
    }

    fn resolve_symbol(&self, name: &str) -> Option<u64> {
        self.symbol_addr(name.trim())
    }

    /// Строки, подсвеченные курсором листинга, — отметка в поле. Зовётся
    /// на видимые строки каждый кадр: версия от неё не зависит.
    fn line_mark(&self, index: usize) -> Option<LineMark> {
        let line = index as u32 + 1;
        self.highlighted
            .contains(&line)
            .then(|| LineMark { color: crate::theme::accent(), glyph: Some('\u{25B6}') })
    }

    fn xrefs_to(&self, addr: u64, out: &mut Vec<Xref>) {
        out.clear();
        if let Some(x) = self.xrefs.get(&addr) {
            out.extend(x.to.iter().cloned());
        }
    }

    fn xrefs_from(&self, addr: u64, out: &mut Vec<Xref>) {
        out.clear();
        if let Some(x) = self.xrefs.get(&addr) {
            out.extend(x.from.iter().cloned());
        }
    }
}

/// Размер шрифта C — как у листинга.
pub(crate) const FONT_SIZE: f32 = crate::listing_pane::FONT_SIZE;

/// Конфиг виджета для C: без колонок адреса и байт (адрес строки
/// включается контекстным меню «Колонки»), без стрелок, полос блоков и
/// липкого заголовка; копирование — текст кода.
#[must_use]
pub(crate) fn config(va_bits: u8) -> ListingConfig {
    ListingConfig {
        font_size: FONT_SIZE,
        addr_format: egui_listing::AddrFormat::seg_offset_bits(va_bits),
        arrow_lanes: 0,
        bytes_max: 0,
        mnemonic_width: 0,
        comment_column: 0,
        selection: Selection::Multi,
        editable: true,
        copy_to_clipboard: true,
        default_copy: CopyFormat::Code,
        block_striping: false,
        sticky_header: false,
        wrap_comments: false,
        horizontal_scroll: true,
        ..ListingConfig::default()
    }
}

#[must_use]
pub(crate) fn keymap() -> KeyMap {
    KeyMap::default()
}

/// Новое состояние виджета C: колонки адреса и байт скрыты.
#[must_use]
pub(crate) fn new_state() -> egui_listing::ListingState {
    let mut s = egui_listing::ListingState::new();
    s.hide_addr = true;
    s.hide_bytes = true;
    s
}

/// Панель C образа: состояние виджета, модель текущего снимка и адрес
/// курсора листинга, под который строка C уже подведена.
pub(crate) struct CPane {
    pub state: egui_listing::ListingState,
    pub model: CModel,
    pub synced: Option<u64>,
    /// Курсор листинга, который поставил клик по строке C: на него строку C
    /// не подводим (у адреса могут быть и другие строки C — выбранная
    /// пользователем остаётся под курсором).
    pub skip: Option<u64>,
}

impl Default for CPane {
    fn default() -> Self {
        Self { state: new_state(), model: CModel::default(), synced: None, skip: None }
    }
}

/// Id виджета C — на образ.
#[must_use]
pub(crate) fn c_id(image_id: u64) -> egui::Id {
    egui::Id::new(("c", image_id))
}

/// Что панели нужно от App на кадр.
pub(crate) struct CFrame<'a> {
    pub image_id: u64,
    pub view: &'a ViewState,
    pub locale: Locale,
    pub analysis_open: bool,
    pub va_bits: u8,
    pub xrefs: &'a XrefCache,
    /// Курсор листинга образа: смена — строка C под него.
    pub listing_cursor: Option<u64>,
}

/// Нарисовать панель C текущей функции: состояния без снимка, полоса
/// «частично / обрезано», текст. События виджета — наверх.
pub(crate) fn show(
    ui: &mut egui::Ui,
    f: &CFrame<'_>,
    pane: &mut CPane,
) -> Option<egui_listing::ListingEvents> {
    use crate::i18n::Key;
    use crate::view::LoadState;
    use egui::RichText;
    let _prof = prof_core::profile_scope!("ui::c", category = "ui");
    let loc = f.locale;
    let snap = match f.view.current_snapshot() {
        None if !f.analysis_open => {
            ui.label(RichText::new(loc.t(Key::SampleLockedHint)).color(crate::theme::muted()));
            return None;
        }
        None | Some(LoadState::Loading) => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(crate::theme::muted()));
            return None;
        }
        // Light-снимок автоанализа — только статус (L1), текста в нём нет.
        Some(LoadState::Ready(snap)) if snap.light => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(crate::theme::muted()));
            return None;
        }
        Some(LoadState::Failed(err)) => {
            ui.label(RichText::new(err).color(crate::theme::danger()));
            return None;
        }
        Some(LoadState::Ready(snap)) => snap,
    };
    let rva = f.view.current_rva().unwrap_or(0);
    let key = CKey { image_id: f.image_id, rva, seq: snap.seq };
    if pane.model.key != Some(key) {
        let (addr, name) = f.view.current_row().map_or((0, ""), |r| (r.addr, r.name.as_str()));
        pane.model = CModel::new(key, snap, addr, name);
        // Новый снимок: строку C под курсор листинга подводим заново.
        pane.synced = None;
    }
    if pane.synced != f.listing_cursor {
        pane.synced = f.listing_cursor;
        if f.listing_cursor.is_some() && pane.skip == f.listing_cursor {
            pane.skip = None;
        } else if let Some(line) = f.listing_cursor.and_then(|a| pane.model.line_of_addr(a)) {
            pane.state.scroll_to_line(line);
        }
    }
    if pane.model.partial || pane.model.truncated.is_some() {
        ui.horizontal_wrapped(|ui| {
            if pane.model.partial {
                ui.label(
                    RichText::new(loc.t(Key::CPartial)).size(11.0).color(crate::theme::warn()),
                );
            }
            if let Some(t) = pane.model.truncated {
                ui.label(
                    RichText::new(format!(
                        "{} {} / {}",
                        loc.t(Key::CTruncated),
                        t.shown_lines,
                        t.total_lines
                    ))
                    .size(11.0)
                    .color(crate::theme::warn()),
                );
            }
        });
    }
    let comments = f.view.comments_map(f.image_id);
    let src = CSource {
        c: &snap.c,
        model: &pane.model,
        data_names: f.view.data_names_of(f.image_id),
        comments,
        xrefs: f.xrefs,
        highlighted: f.view.highlighted_c_lines(),
        names_version: f.view.names_version(f.image_id),
        comments_version: f.view.comments_version(),
    };
    Some(egui_listing::listing(
        ui,
        c_id(f.image_id),
        &src,
        &config(f.va_bits),
        &crate::theme::listing_theme(),
        &keymap(),
        &mut pane.state,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::{CSpan, XrefRow};

    fn kinds(line: &str, in_block: bool) -> Vec<(&str, CTok)> {
        let mut v = Vec::new();
        tokenize(line, in_block, &mut v);
        v.into_iter().map(|(s, e, k)| (&line[s..e], k)).collect()
    }

    #[test]
    fn tokens_cover_the_line_and_classify_c() {
        use CTok::*;
        let line = "    if (v1 == 0x10) return sub_140001000(\"a\\\"b\", 'c'); // done";
        let toks = kinds(line, false);
        let joined: String = toks.iter().map(|(t, _)| *t).collect();
        assert_eq!(joined, line, "no gaps, no overlaps");
        for want in [
            ("if", Keyword),
            ("v1", Ident),
            ("0x10", Number),
            ("return", Keyword),
            ("sub_140001000", Ident),
            ("\"a\\\"b\"", Str),
            ("'c'", Str),
            ("(", Punct),
        ] {
            assert!(toks.contains(&want), "{want:?} in {toks:?}");
        }
        assert_eq!(toks.last(), Some(&("// done", Comment)));
        let t = kinds("uint32_t x = KERNEL32.dll!GetProcAddress(a0);", false);
        assert_eq!(t[0], ("uint32_t", Type));
        assert!(t.contains(&("KERNEL32.dll!GetProcAddress", Import)), "{t:?}");
        assert_eq!(kinds("#include <stdint.h>", false), vec![("#include <stdint.h>", Preproc)]);
        assert!(kinds("Foo::Bar(x)", false).contains(&("Foo::Bar", Ident)));
        assert_eq!(kinds("Привет", false).iter().map(|(t, _)| *t).collect::<String>(), "Привет");
    }

    #[test]
    fn block_comments_carry_across_lines() {
        assert!(block_state_after("x = 1; /* open", false));
        assert!(!block_state_after("still */ y = 2;", true));
        assert!(!block_state_after("s = \"/*\";", false), "inside a string");
        assert!(!block_state_after("// /*", false));
        let t = kinds("still */ y", true);
        assert_eq!(t[0], ("still */", CTok::Comment));
    }

    fn snap() -> FunctionSnapshot {
        let c = "a.exe: 64-bit, decompile of 0x1000 (partial)\n\
                 void f(void) {\n\
                 \x20   g(); /* a\n\
                 \x20   b */\n\
                 }\n\
                 \x20 diagnostics: none\n"
            .to_owned();
        FunctionSnapshot {
            c,
            c_header_lines: 1,
            spans: vec![
                CSpan { line: 2, addrs: vec![0x1010, 0x1005] },
                CSpan { line: 4, addrs: vec![0x1020] },
            ],
            xrefs_to: vec![XrefRow { addr: 0x2000, rva: 0x1000, name: "g".into() }],
            ..FunctionSnapshot::default()
        }
    }

    #[test]
    fn the_model_indexes_lines_addresses_and_states() {
        let m = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &snap(), 0x1000, "f");
        let s = snap();
        assert_eq!(m.line_count(), 5);
        assert!(m.partial, "banner says partial");
        assert_eq!(m.line(&s.c, 0), Some(("void f(void) {", false)));
        assert_eq!(m.line(&s.c, 2), Some(("    b */", true)), "inside the block comment");
        assert_eq!(m.line(&s.c, 4), Some(("  diagnostics: none", false)));
        assert_eq!(m.diag_from, Some(4));
        assert_eq!(m.line_addr(1), Some(0x1005), "the lower span address");
        assert_eq!(m.line_addr(0), None);
        assert_eq!(m.line_of_addr(0x1010), Some(1));
        assert_eq!(m.line_of_addr(0x1012), Some(1), "inside the instruction");
        assert_eq!(m.line_of_addr(0x1020), Some(3));
        assert_eq!(m.line_of_addr(0x4000), None, "outside the function");
        assert_eq!(m.name_addr("g"), Some(0x2000));
        assert_eq!(m.name_addr("f"), Some(0x1000));
    }

    #[test]
    fn lines_link_callees_and_auto_names_and_the_version_moves() {
        let s = snap();
        let m = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &s, 0x1000, "f");
        let xrefs = XrefCache::new();
        let mut comments = BTreeMap::new();
        comments.insert(0x1005u64, "note".to_owned());
        let src = CSource {
            c: &s.c,
            model: &m,
            data_names: None,
            comments: Some(&comments),
            xrefs: &xrefs,
            highlighted: &[2],
            names_version: 1,
            comments_version: 1,
        };
        let mut line = egui_listing::Line::default();
        src.build_line(1, &mut LineBuilder::new(&mut line));
        let g = line.operands.iter().find(|t| t.text == "g").expect("callee token");
        assert_eq!(g.symbol, Some(SymbolId(0x2000)));
        assert_eq!(line.address, Some(0x1005));
        assert_eq!(line.comment.as_ref().map(|c| c.text.as_str()), Some("note"));
        assert!(src.line_mark(1).is_some() && src.line_mark(0).is_none());
        assert_eq!(src.resolve_symbol("dword_1400A000"), Some(0x1400_A000));
        let v = src.version();
        let renamed = CSource { names_version: 2, ..src };
        assert_ne!(renamed.version(), v, "a rename moves the version");
        let commented = CSource { comments_version: 2, ..renamed };
        assert_ne!(commented.version(), renamed.version(), "a comment moves the version");
    }

    #[test]
    fn the_print_limit_cuts_at_a_line_and_says_so() {
        let mut c = "header\n".to_owned() + &"line of c\n".repeat(100);
        let t = truncate_c(&mut c, 105).expect("over the limit");
        assert_eq!(t.total_lines, 101);
        assert!(t.shown_lines < 101 && c.contains("output truncated"));
        assert!(c.ends_with("*/\n"));
        let mut small = "a\nb\n".to_owned();
        assert_eq!(truncate_c(&mut small, 100), None);
    }
}
