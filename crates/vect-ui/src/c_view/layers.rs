//! Слои хоста над текстом C в редакторе кода: символы-ссылки (имена
//! функций, данных, импортов — по спанам печати C-SPAN, без спана — по
//! имени), приглушённая печать диагностик, комментарии инструкций в конце
//! строк, адреса строк в колонке gutter и отметки строк под курсором
//! листинга.
//!
//! Цвета текста даёт лексер редактора (`Language::C`); слой символов
//! перекрашивает только то, что знает декомпилятор: имя функции
//! (`TokenKind::Function`), данных (`Global`), импорта (`Import`), строки
//! диагностик (`Dim`).

use std::collections::{BTreeMap, HashMap};

use code_editor::{
    GutterLabel, InlineText, LineHighlight, LineMarker, MarkerKind, SemanticSpan, SymbolId,
    TokenKind,
};

use super::model::CModel;
use super::tokens::{CTok, tokenize};
use crate::listing_source::DataNames;
use crate::view::{CSymbolTarget, FunctionRow};

/// Куда ведёт символ текста C.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CTarget {
    /// Адрес образа: функция (вход) или данные.
    Addr(u64),
    /// Импорт `mod!name`: переход — к экспорту модуля проекта по тексту
    /// имени, иначе к ячейке IAT (если печать её знает).
    Import(Option<u64>),
}

/// Префиксы автоимён с адресом (как у листинга).
const AUTO_NAME_PREFIXES: [&str; 13] = [
    "sub_", "loc_", "off_", "unk_", "byte_", "word_", "dword_", "qword_", "tbyte_", "xmmword_",
    "ymmword_", "asc_", "unwind_",
];

/// Имена образа, которыми строятся ссылки без спана печати.
pub(super) struct Names<'a> {
    /// Метки данных образа (`aHelloWorld`, имена rdex).
    pub data: Option<&'a DataNames>,
    /// Строки Функций по адресу: имя функции — `Function`, иначе `Global`.
    pub functions: &'a [FunctionRow],
}

impl Names<'_> {
    /// Адрес имени: вызываемые снимка и сама функция, метки данных, автоимя.
    fn symbol_addr(&self, model: &CModel, name: &str) -> Option<u64> {
        if let Some(a) = model.name_addr(name) {
            return Some(a);
        }
        if let Some(a) = self.data.and_then(|d| d.lookup(name)) {
            return Some(a);
        }
        let hex = AUTO_NAME_PREFIXES.iter().find_map(|p| name.strip_prefix(p))?;
        u64::from_str_radix(hex, 16).ok()
    }

    fn kind_of(&self, addr: u64) -> TokenKind {
        if self.functions.binary_search_by_key(&addr, |r| r.addr).is_ok() {
            TokenKind::Function
        } else {
            TokenKind::Global
        }
    }
}

/// Слой символов документа.
#[derive(Debug, Default)]
pub(super) struct Built {
    pub spans: Vec<SemanticSpan>,
    /// `SymbolId(i)` — `targets[i]`.
    pub targets: Vec<CTarget>,
    /// Ссылок, построенных сопоставлением текста (имя без спана печати).
    pub fallback: usize,
}

impl Built {
    fn link(
        &mut self,
        ids: &mut HashMap<CTarget, u64>,
        range: std::ops::Range<usize>,
        t: CTarget,
        kind: TokenKind,
    ) {
        let id = *ids.entry(t).or_insert_with(|| {
            self.targets.push(t);
            self.targets.len() as u64 - 1
        });
        self.spans.push(SemanticSpan::link(range, SymbolId(id)).with_kind(kind));
    }
}

/// Символы всего тела `body` модели `model`: один проход по строкам
/// (токенайзер C), раз на снимок и смену имён образа.
pub(super) fn build(model: &CModel, body: &str, names: &Names<'_>) -> Built {
    let _prof = prof_core::profile_scope!("c_view::layers");
    let mut out = Built::default();
    let mut ids: HashMap<CTarget, u64> = HashMap::new();
    let mut toks = Vec::with_capacity(16);
    for index in 0..model.line_count() {
        let (Some((text, in_block)), Some(at)) = (model.line(body, index), model.line_start(index))
        else {
            continue;
        };
        if model.is_diagnostic(index) {
            if !text.is_empty() {
                out.spans.push(SemanticSpan::styled(at..at + text.len(), TokenKind::Dim));
            }
            continue;
        }
        toks.clear();
        tokenize(text, in_block, &mut toks);
        let symbols = model.symbols.on_line(index);
        let mut next = 0usize;
        // Конец имени, взятого целиком (спан или LST-1): токены внутри него
        // уже покрыты.
        let mut taken = 0usize;
        for &(s, e, kind) in &toks {
            if s < taken {
                continue;
            }
            while symbols.get(next).is_some_and(|y| (y.start as usize) < s) {
                next += 1;
            }
            if let Some(y) = symbols.get(next).filter(|y| y.start as usize == s)
                && text.get(s..y.end as usize).is_some()
            {
                let range = at + s..at + y.end as usize;
                match y.target {
                    CSymbolTarget::Function(a) => {
                        out.link(&mut ids, range, CTarget::Addr(a), names.kind_of(a));
                    }
                    CSymbolTarget::Import(iat) => {
                        out.link(&mut ids, range, CTarget::Import(Some(iat)), TokenKind::Import);
                    }
                }
                taken = y.end as usize;
                next += 1;
                continue;
            }
            if kind == CTok::Ident
                && let Some((len, a)) = model.longest_name_at(&text[s..], e - s)
            {
                out.link(&mut ids, at + s..at + s + len, CTarget::Addr(a), names.kind_of(a));
                taken = s + len;
                out.fallback += 1;
                continue;
            }
            match kind {
                CTok::Import => {
                    out.link(&mut ids, at + s..at + e, CTarget::Import(None), TokenKind::Import);
                }
                CTok::Ident => {
                    if let Some(a) = names.symbol_addr(model, &text[s..e]) {
                        out.link(&mut ids, at + s..at + e, CTarget::Addr(a), names.kind_of(a));
                        out.fallback += 1;
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// Комментарии инструкций в конце строк: строка с адресом, у адреса —
/// комментарий образа. В документ они не входят (поиск, копия, каретка их
/// не видят).
pub(super) fn comments(
    model: &CModel,
    comments: Option<&BTreeMap<u64, String>>,
) -> Vec<InlineText> {
    let Some(map) = comments.filter(|m| !m.is_empty()) else { return Vec::new() };
    (0..model.line_count())
        .filter(|&i| model.can_comment(i))
        .filter_map(|i| {
            let c = map.get(&model.line_addr(i)?)?;
            Some(InlineText { line: i, text: format!("// {c}"), color: None })
        })
        .collect()
}

/// Адреса строк в колонке gutter (`va_bits` — ширина: 8 или 16 цифр).
pub(super) fn addresses(model: &CModel, va_bits: u8) -> Vec<GutterLabel> {
    let width = usize::from(va_bits.max(32) / 4);
    (0..model.line_count())
        .filter_map(|i| {
            Some(GutterLabel { line: i, text: format!("{:0width$X}", model.line_addr(i)?) })
        })
        .collect()
}

/// Строки C (1-based), подсвеченные курсором листинга: знак «▶» в полосе
/// маркеров и фон строки.
pub(super) fn marks(highlighted: &[u32], lines: usize) -> (Vec<LineMarker>, Vec<LineHighlight>) {
    let accent = crate::theme::accent();
    let rows =
        highlighted.iter().filter_map(|&l| (l as usize).checked_sub(1).filter(|&i| i < lines));
    let markers = rows
        .clone()
        .map(|line| LineMarker {
            line,
            kind: MarkerKind::Custom { glyph: '\u{25B6}', color: accent },
            message: String::new(),
        })
        .collect();
    let fill = accent.gamma_multiply(0.14);
    let highlights = rows.map(|line| LineHighlight { line, color: fill }).collect();
    (markers, highlights)
}
