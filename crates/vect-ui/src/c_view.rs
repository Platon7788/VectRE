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
//! каждой строки (меньший из её спанов B4), обратная карта адрес → строка,
//! имена символов по спанам печати (C-SPAN, [`spans`]) и имена вызываемых —
//! запасной путь для имён без спана. Строка токенизируется в `build_line` —
//! память модели — 13 байт на строку и 16 на имя, не на символ.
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
use crate::view::{CSymbolTarget, FunctionSnapshot, ViewState};

mod spans;
mod tokens;

pub(crate) use tokens::{CTok, tokenize};
use tokens::{block_state_after, is_ident};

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
    /// Имена вызываемых (перекрёстки снимка) → адрес, по имени: запасной
    /// путь для имён без спана.
    names: Vec<(Box<str>, u64)>,
    /// C-SPAN: имена символов по спанам печати.
    symbols: spans::Symbols,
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
        let symbols = spans::Symbols::new(&snap.c_symbols, starts.len());
        Self {
            key: Some(key),
            body_start,
            starts,
            diag_from,
            line_addr,
            by_addr,
            names,
            symbols,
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
            + self.symbols.heap_bytes()
    }

    /// Ссылок, построенных сопоставлением имени в тексте (имя без спана
    /// печати), в построенных строках.
    #[must_use]
    pub(crate) fn fallback_refs(&self) -> usize {
        self.symbols.fallback_refs()
    }

    /// Имён символов со спаном печати.
    #[must_use]
    pub(crate) fn symbol_spans(&self) -> usize {
        self.symbols.len()
    }

    fn name_addr(&self, name: &str) -> Option<u64> {
        let i = self.names.binary_search_by(|(n, _)| (**n).cmp(name)).ok()?;
        Some(self.names[i].1)
    }

    /// LST-1: ещё имена → адрес — имена для C вызываемых (`Foo::bar`,
    /// `TArray<int>::Add`), как их печатает текст C.
    #[must_use]
    pub(crate) fn with_names(mut self, more: impl IntoIterator<Item = (String, u64)>) -> Self {
        self.names.extend(more.into_iter().map(|(n, a)| (n.into_boxed_str(), a)));
        self.names.sort_unstable();
        self.names.dedup_by(|a, b| a.0 == b.0);
        self
    }

    /// Самое длинное известное имя, с которого начинается `text`, — длиннее
    /// токена `ident` (демангл с `<…>`, `~`, `operator=` токенайзер целиком
    /// не берёт). Имя кончается на границе слова.
    fn longest_name_at(&self, text: &str, ident: usize) -> Option<(usize, u64)> {
        let head = &text[..ident];
        let start = self.names.partition_point(|(n, _)| **n < *head);
        self.names[start..]
            .iter()
            .take_while(|(n, _)| n.starts_with(head))
            .filter(|(n, _)| {
                n.len() > ident
                    && text.starts_with(&**n)
                    && !text.as_bytes().get(n.len()).is_some_and(|&c| is_ident(c))
            })
            .map(|(n, a)| (n.len(), *a))
            .max_by_key(|&(len, _)| len)
    }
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
    /// Ревизия карты имён данных образа, включая замены Some → Some.
    pub data_names_version: u64,
    /// Комментарии образа по VA — комментарий строки C — комментарий её
    /// адреса (инструкции).
    pub comments: Option<&'a BTreeMap<u64, String>>,
    pub xrefs: &'a XrefCache,
    /// Строки C (1-based), подсвеченные курсором листинга.
    pub highlighted: &'a [u32],
    /// Версия имён образа и комментариев: входят в [`ListingSource::version`].
    pub names_version: u64,
    pub comments_version: u64,
    /// LST-1: строки Функций и режим имён — подсказка к ссылке на функцию.
    pub functions: &'a [crate::view::FunctionRow],
    pub names: crate::listing_source::NameTips,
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
        out.kind(LineKind::Text);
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
        // Имена строки по спанам печати (C-SPAN): ссылка — по позиции,
        // которую дала печать.
        let symbols = self.model.symbols.on_line(index);
        let mut next = 0usize;
        // Ссылок, построенных сопоставлением текста (имя без спана).
        let mut fallback = 0usize;
        // Конец имени, взятого целиком (спан или LST-1): токены внутри него
        // уже напечатаны.
        let mut taken = 0usize;
        for &(s, e, kind) in &toks {
            if s < taken {
                if e > taken {
                    out.token(Token::new(&text[taken..e], TokenClass::Plain));
                    taken = e;
                }
                continue;
            }
            while symbols.get(next).is_some_and(|y| (y.start as usize) < s) {
                next += 1;
            }
            if let Some(y) = symbols.get(next).filter(|y| y.start as usize == s)
                && let Some(t) = text.get(s..y.end as usize)
            {
                match y.target {
                    CSymbolTarget::Function(a) => {
                        out.symbol_ref(t, SymbolId(a), Some(a));
                    }
                    CSymbolTarget::Import(_) => {
                        out.token(
                            Token::new(t, TokenClass::Label)
                                .with_highlight_key(Some(highlight_key_of(t))),
                        );
                    }
                }
                taken = y.end as usize;
                next += 1;
                continue;
            }
            let t = &text[s..e];
            if kind == CTok::Ident
                && let Some((len, a)) = self.model.longest_name_at(&text[s..], e - s)
            {
                out.symbol_ref(&text[s..s + len], SymbolId(a), Some(a));
                taken = s + len;
                fallback += 1;
                continue;
            }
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
                        fallback += 1;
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
        self.model.symbols.note_fallback(index, fallback);
        crate::listing_source::restrict_rename_tokens(out.line_mut(), self.functions);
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
        self.data_names_version.hash(&mut h);
        (self.names.loc == Locale::En).hash(&mut h);
        h.finish()
    }

    fn xrefs_availability(&self, addr: u64) -> egui_listing::XrefAvailability {
        if self.xrefs.contains_key(&addr) {
            egui_listing::XrefAvailability::Ready
        } else {
            egui_listing::XrefAvailability::Pending
        }
    }

    fn can_edit_comment(&self, index: usize) -> bool {
        self.model.line_addr(index).is_some()
            && self.model.diag_from.is_none_or(|first| index < first as usize)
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

    fn hint(&self, ctx: &egui_listing::LineContext<'_>, out: &mut egui_listing::Hint) -> bool {
        self.names.hint(self.functions, ctx, out)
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

/// Раскладка клавиш — как у листинга (`listing_pane::keymap`): слоты
/// закладок на Alt, Ctrl+цифра — вкладки образцов.
#[must_use]
pub(crate) fn keymap() -> KeyMap {
    crate::listing_pane::keymap()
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
    /// Функция — отдельный документ; seq той же функции меняет только версию.
    document: Option<(u64, Option<u64>)>,
}

impl Default for CPane {
    fn default() -> Self {
        Self {
            state: new_state(),
            model: CModel::default(),
            synced: None,
            skip: None,
            document: None,
        }
    }
}

impl CPane {
    /// Сброс до ветвей Loading/Failed: прежний editor не должен владеть
    /// скрытым фокусом/документом, пока другая функция ещё вычисляется.
    ///
    /// Пользовательское состояние панели — маркеры, закладки (по адресам)
    /// и история переходов (якорь — адрес) — переживает смену функции, как
    /// до 89c313c0: `reset_document` сбрасывает всё, поэтому оно
    /// переносится мимо сброса. Курсор, выделение, редактор и всплывающие
    /// окна (перекрёстки, переход, маркер) принадлежат строкам прежнего
    /// текста — они закрываются.
    fn prepare_document(&mut self, image_id: u64, rva: Option<u64>) -> egui_listing::ListingEvents {
        let mut events = egui_listing::ListingEvents::default();
        if self.document == Some((image_id, rva)) {
            return events;
        }
        self.document = Some((image_id, rva));
        let history = std::mem::take(&mut self.state.history);
        let bookmarks = std::mem::take(&mut self.state.bookmarks);
        let marks = std::mem::take(&mut self.state.marks);
        let draft = self.state.reset_document();
        self.state.history = history;
        self.state.bookmarks = bookmarks;
        self.state.marks = marks;
        if let Some(draft) = draft {
            events.edit_interrupted = Some(egui_listing::EditInterrupted {
                draft,
                reason: egui_listing::EditInterruptionReason::IdentityChanged,
            });
        }
        self.model = CModel::default();
        self.synced = None;
        self.skip = None;
        events
    }
}

/// Id виджета C — на образ.
#[must_use]
pub(crate) fn c_id(image_id: u64) -> egui::Id {
    egui::Id::unique(("c", image_id))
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
    let mut reset_events = pane.prepare_document(f.image_id, f.view.current_rva());
    let non_ready =
        |events: egui_listing::ListingEvents| events.edit_interrupted.is_some().then_some(events);
    let snap = match f.view.current_snapshot() {
        None if !f.analysis_open => {
            ui.label(RichText::new(loc.t(Key::SampleLockedHint)).color(crate::theme::muted()));
            return non_ready(reset_events);
        }
        None | Some(LoadState::Loading) => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(crate::theme::muted()));
            return non_ready(reset_events);
        }
        // Light-снимок автоанализа — только статус (L1), текста в нём нет.
        Some(LoadState::Ready(snap)) if snap.light => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(crate::theme::muted()));
            return non_ready(reset_events);
        }
        Some(LoadState::Failed(err)) => {
            ui.label(RichText::new(err).color(crate::theme::danger()));
            return non_ready(reset_events);
        }
        Some(LoadState::Ready(snap)) => snap,
    };
    let rva = f.view.current_rva().unwrap_or(0);
    let key = CKey { image_id: f.image_id, rva, seq: snap.seq };
    if pane.model.key != Some(key) {
        // LST-1: текст C печатает имена для C (`Foo::bar`) — ими же и
        // ссылки на вызываемые и на саму функцию.
        let mode = f.view.name_display();
        let c_name = |r: &crate::view::FunctionRow| vect_db::c_name(&r.name, mode).into_owned();
        let (addr, name) = f.view.current_row().map_or((0, String::new()), |r| (r.addr, c_name(r)));
        let callees =
            snap.xrefs_to.iter().chain(&snap.xrefs_from).filter_map(|x| {
                f.view.row_at_addr(f.image_id, x.addr).map(|r| (c_name(r), x.addr))
            });
        if pane.model.fallback_refs() > 0 {
            tracing::debug!(
                key = ?pane.model.key,
                by_name = pane.model.fallback_refs(),
                by_span = pane.model.symbol_spans(),
                "C: references built by name match, not by print span"
            );
        }
        pane.model = CModel::new(key, snap, addr, &name).with_names(callees);
        // Новый снимок: строку C под курсор листинга подводим заново.
        pane.synced = None;
    }
    if pane.synced != f.listing_cursor {
        pane.synced = f.listing_cursor;
        if f.listing_cursor.is_some() && pane.skip == f.listing_cursor {
            pane.skip = None;
        } else if let Some(line) = f.listing_cursor.and_then(|a| pane.model.line_of_addr(a)) {
            // Курсор C — на строку адреса, прокрутка — только если строка
            // вне окна (`reveal_line`): видимая строка не центрируется,
            // событий `navigated`/`cursor_moved` панель C не поднимает.
            let address = pane.model.line_addr(line);
            pane.state.cursor = Some(egui_listing::Cursor { line, address });
            pane.state.selection.single(line);
            pane.state.reveal_line(line);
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
        data_names_version: f.view.data_names_version(f.image_id),
        functions: match f.view.functions_of(f.image_id) {
            Some(LoadState::Ready(rows)) => rows,
            _ => &[],
        },
        names: crate::listing_source::NameTips {
            mode: f.view.name_display(),
            loc: f.locale,
            bits: 0,
        },
    };
    crate::listing_source::sync_xrefs(&mut pane.state, &src);
    let mut events = egui_listing::listing(
        ui,
        c_id(f.image_id),
        &src,
        &config(f.va_bits),
        crate::theme::listing_theme(),
        &keymap(),
        &mut pane.state,
    );
    if reset_events.edit_interrupted.is_some() {
        events.edit_interrupted = reset_events.edit_interrupted.take();
    }
    Some(events)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod source_tests;

#[cfg(test)]
mod span_tests;
