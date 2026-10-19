//! Фильтр и порядок строк: виды, текст или регулярное выражение, сортировка колонок, экранирование текста.

use std::cmp::Ordering;
use std::fmt::Write as _;

use vect_db::StringKind;

use super::{
    CANCEL_STRIDE, COL_ADDR, COL_KIND, COL_LEN, COL_SEG, COL_SOURCE, COL_TEXT, COL_XREFS,
    REGEX_SIZE_LIMIT,
};
use crate::i18n::{Key, Locale};
use crate::view::StrRow;
use crate::vtable::cmp_ignore_ascii_case;

/// Подпись вида строки.
#[must_use]
pub(crate) fn kind_label(kind: StringKind, loc: Locale) -> &'static str {
    match kind {
        StringKind::Ascii => loc.t(Key::StringKindAscii),
        StringKind::Utf8 => loc.t(Key::StringKindUtf8),
        StringKind::Utf16Le => loc.t(Key::StringKindUtf16),
        StringKind::Utf16Be => loc.t(Key::StringKindUtf16Be),
        StringKind::Utf32Le => loc.t(Key::StringKindUtf32),
        _ => "?",
    }
}

/// Порядок видов в сортировке и во флажках фильтра.
#[must_use]
pub(crate) fn kind_rank(kind: StringKind) -> u8 {
    match kind {
        StringKind::Ascii => 0,
        StringKind::Utf8 => 1,
        StringKind::Utf16Le => 2,
        StringKind::Utf16Be => 3,
        StringKind::Utf32Le => 4,
        _ => u8::MAX,
    }
}

/// Фильтр окна: текст (подстрока без учёта регистра или регулярное
/// выражение — по тексту строки), скрытые виды, наименьшая длина в
/// символах.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StringsFilter {
    pub text: String,
    pub regex: bool,
    pub hidden_kinds: Vec<StringKind>,
    pub min_len: u32,
}

/// Ключ сортировки таблицы: `(колонка, по возрастанию)`.
pub(crate) type Sort = Option<(usize, bool)>;

/// Сопоставитель текста фильтра. Подстрока — то же выражение из
/// экранированного текста: регистр сравнивается по Unicode, поиск —
/// быстрый поиск литерала крейта `regex`.
pub(crate) struct Matcher(Option<regex::Regex>);

impl Matcher {
    /// `Err` — неверное регулярное выражение (текст ошибки — пользователю).
    pub(crate) fn new(f: &StringsFilter) -> Result<Self, String> {
        let pattern = if f.regex { f.text.clone() } else { regex::escape(f.text.trim()) };
        if pattern.is_empty() {
            return Ok(Self(None));
        }
        regex::RegexBuilder::new(&pattern)
            .case_insensitive(true)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map(|r| Self(Some(r)))
            .map_err(|e| e.to_string())
    }

    fn is_match(&self, text: &str) -> bool {
        self.0.as_ref().is_none_or(|r| r.is_match(text))
    }
}

/// Строка проходит фильтр.
fn passes(row: &StrRow, f: &StringsFilter, m: &Matcher) -> bool {
    !f.hidden_kinds.contains(&row.kind)
        && (f.min_len == 0 || row.text.chars().count() >= f.min_len as usize)
        && m.is_match(&row.text)
}

pub(super) fn xref_at(xrefs: Option<&[u32]>, i: u32) -> Option<u32> {
    xrefs.and_then(|x| x.get(i as usize).copied())
}

/// Порядок двух строк по колонке; ничьи — по адресу (порядок появления),
/// затем по индексу: порядок полный.
fn cmp_rows(rows: &[StrRow], xrefs: Option<&[u32]>, col: usize, a: u32, b: u32) -> Ordering {
    let (x, y) = (&rows[a as usize], &rows[b as usize]);
    let by_addr = x.addr.cmp(&y.addr).then(a.cmp(&b));
    match col {
        COL_SEG => cmp_ignore_ascii_case(&x.segment, &y.segment).then(by_addr),
        COL_KIND => kind_rank(x.kind).cmp(&kind_rank(y.kind)).then(by_addr),
        COL_LEN => x.len.cmp(&y.len).then(by_addr),
        COL_TEXT => cmp_ignore_ascii_case(&x.text, &y.text).then(by_addr),
        COL_XREFS => xref_at(xrefs, a).cmp(&xref_at(xrefs, b)).then(by_addr),
        COL_SOURCE => x.by_ref.cmp(&y.by_ref).then(by_addr),
        _ => by_addr,
    }
}

/// Порядок показа: индексы строк, прошедших фильтр, в порядке сортировки.
/// `Ok(None)` — расчёт отменён (`cancelled`), `Err` — неверное выражение.
/// Строки образа уже по адресу: сортировка «адрес ↑» — без сортировки.
pub(crate) fn compute_order(
    rows: &[StrRow],
    xrefs: Option<&[u32]>,
    filter: &StringsFilter,
    sort: Sort,
    cancelled: &dyn Fn() -> bool,
) -> Result<Option<Vec<u32>>, String> {
    let m = Matcher::new(filter)?;
    let mut order = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        if i % CANCEL_STRIDE == 0 && cancelled() {
            return Ok(None);
        }
        if passes(row, filter, &m) {
            // Строк больше u32::MAX в образе не бывает (каждая ≥ 4 байт).
            order.push(u32::try_from(i).unwrap_or(u32::MAX));
        }
    }
    match sort {
        None | Some((COL_ADDR, true)) => {}
        Some((COL_ADDR, false)) => order.reverse(),
        Some((col, asc)) => {
            if cancelled() {
                return Ok(None);
            }
            order.sort_unstable_by(|&a, &b| {
                let o = cmp_rows(rows, xrefs, col, a, b);
                if asc { o } else { o.reverse() }
            });
        }
    }
    Ok(Some(order))
}

/// Текст для показа: `\n \r \t \0` и прочие управляющие — escape-
/// последовательностями, не длиннее `max` символов (дальше `…`).
#[must_use]
pub(crate) fn escape_text(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max.saturating_add(8)));
    for (n, c) in s.chars().enumerate() {
        if n >= max {
            out.push('…');
            break;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}
