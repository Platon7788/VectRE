//! Строки чанка листинга из того, что знает воркер: токены декодера
//! (`vect_disasm::Tok`), байты, имена функций, секции — в
//! `egui_listing::Line` через `LineBuilder`. Здесь только отображение;
//! обход адресов чанка — в `worker::chunk::build_chunk`.
//!
//! Разметка операндов по `TokKind`:
//!
//! | `TokKind`                          | токен строки                                   |
//! |------------------------------------|------------------------------------------------|
//! | `Prefix` перед `Mnemonic`          | `prefix` (`rep`/`lock` — отдельным токеном; в мнемонику не входят) |
//! | `Mnemonic`                         | `mnemonic` (чистое `movsb`)                    |
//! | `Register`                         | `register`                                     |
//! | `Number`                           | `immediate`; ≥ 8 hex-цифр с `h` и имя известно или адрес в секции → как адрес; равно цели перехода → как адрес |
//! | `LabelAddress` / `FunctionAddress` | имя известно → `symbol_ref`; внутри той же функции → `label_ref("loc_…")`; иначе `address_ref` |
//! | `Keyword` / `Directive` / `Prefix` (в операндах) | `keyword`                        |
//! | `Operator` / `Punct`               | `punct`                                        |
//! | `Text` / `Data`                    | `plain` (первый пробел после мнемоники опускается — колонку делает виджет) |
//!
//! Подстановка имён повторяет старый `name_targets`: целый hex-токен из
//! ≥ 8 цифр с суффиксом `h`, ровно совпадающий с началом известной функции,
//! показывается её именем; `[rsp+50h]` не трогается.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use egui_listing::{
    ArrowKind, EditableRole, Line, LineBuilder, LineKind, SymbolId, Token, TokenClass,
};
use vect_disasm::{Decoded, Flow, Tok, TokKind};

use crate::listing_doc::{ChunkArrow, DocSection};

/// Имена, функции и метки образа для разметки операндов одной инструкции.
pub(crate) struct NameCtx<'a> {
    /// Имя по адресу начала функции (карта из `Functions` + overlay).
    pub names: &'a BTreeMap<u64, String>,
    /// Секции образа по возрастанию начала: широкое hex-число, попадающее
    /// в секцию (`[rel 140031100h]`, `mov rcx, 140031100h`), — ссылка по
    /// адресу, а не число.
    pub sections: &'a [DocSection],
    /// Отсортированный список стартов ВСЕХ функций образа. Прыжок на
    /// другую функцию, чьё имя пока `None`, оформляется как `sub_XXXX`
    /// (symbol_ref), а не `loc_XXXX` (label_ref) — даже если её адрес
    /// лежит в лексическом range текущей функции (chained `.pdata`
    /// фрагменты, C4).
    pub funcs: &'a [u64],
    /// Адреса, для которых `build_chunk` уже решил эмитить BlockLabel-
    /// строку. Прыжок на такой адрес идёт `label_ref`; прыжок на адрес,
    /// которого нет в labels-set, — `address_ref` (даже если он лежит в
    /// той же функции). Иначе `label_ref` без своей BlockLabel-строки:
    /// это и был первичный симптом теста `a_known_function_chunk_…`
    /// (fallback-путь линейного дизасма эмитит `line_build::instruction`,
    /// его цель никогда не попадала в labels-set — он собирается только
    /// из инструкций CFG-листингов функций из `consider`).
    ///
    /// Ранее решение принималось по `function.range`; замена на явный
    /// labels-set убирает рассинхрон и делает `function` полем-мусором.
    pub labels: &'a std::collections::BTreeSet<u64>,
    /// Данные образа: имена строк/импортов/данных для операндов и
    /// подсказки `; "text"`. `None` — голые адреса (срез функции для окон).
    pub data: Option<&'a crate::data_items::DataIndex<'a>>,
}

impl NameCtx<'_> {
    fn in_sections(&self, addr: u64) -> bool {
        crate::data_items::section_in(self.sections, addr).is_some()
    }
}

/// Байты через пробел: `48 83 EC 28`.
pub(crate) fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i != 0 {
            s.push(' ');
        }
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// Код-часть строки одной строкой: `[префикс ]мнемоника операнды` (без
/// паддинга и комментария) — оракул тестов для текста декодера.
#[cfg(test)]
pub(crate) fn code_text(line: &Line) -> String {
    let mut s = String::new();
    let prefix = line.prefix_str();
    if !prefix.is_empty() {
        s.push_str(prefix);
    }
    let mnemonic = line.mnemonic_str();
    if !mnemonic.is_empty() {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(mnemonic);
    }
    if !line.operands.is_empty() {
        if !s.is_empty() {
            s.push(' ');
        }
        for t in &line.operands {
            s.push_str(&t.text);
        }
    }
    s
}

/// Пользовательский комментарий строки — редактируемый по `;`, поверх
/// автоматического (ASCII данных).
pub(crate) fn set_comment(line: &mut Line, text: &str) {
    line.comment = Some(Token::new(text, TokenClass::Comment).with_editable(EditableRole::Comment));
}

/// Разделитель и баннер секции: `; ═══ .text 0000000140001000–0000000140458000 code ═══`.
pub(crate) fn section_banner(s: &DocSection) -> [Line; 2] {
    let mut sep = Line::default();
    LineBuilder::new(&mut sep).kind(LineKind::Separator).address(s.start).segment(&s.name);
    let mut banner = Line::default();
    let kind = if s.executable { "code" } else { "data" };
    LineBuilder::new(&mut banner)
        .kind(LineKind::Comment)
        .address(s.start)
        .segment(&s.name)
        .comment(&format!("═══ {} {:016X}–{:016X} {kind} ═══", s.name, s.start, s.end));
    [sep, banner]
}

/// Заголовок функции `name proc near`; у точки входа — с комментарием.
pub(crate) fn function_header(addr: u64, name: &str, segment: &str, entry: bool) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    b.kind(LineKind::FunctionHeader)
        .address(addr)
        .segment(segment)
        .block_start()
        .label(name, SymbolId(addr))
        .keyword(" proc near");
    if entry {
        b.comment("entry point");
    }
    drop(b);
    line
}

/// Строка-комментарий над функцией: signature-summary, preserved/frame.
/// Адрес и сегмент — те же, что у заголовка, чтобы прыжок по строке вёл
/// в начало функции. `LineKind::Comment` рендерится виджетом приглушённым
/// цветом без байтов и без mnemonic-колонки.
pub(crate) fn header_meta(addr: u64, segment: &str, text: &str) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    b.kind(LineKind::Comment).address(addr).segment(segment).comment(text);
    drop(b);
    line
}

/// Приемлемая длина payload комментария (после `; `) до жёсткого переноса
/// в [`header_meta_wrapped`]. Не зависит от ширины окна — хэш строк
/// стабилен, а виджет не «съедает» адрес и колонку значения при переносе.
pub(crate) const COMMENT_HARD_WRAP: usize = 100;

/// [`header_meta`], но с жёстким переносом длинного текста на несколько
/// строк с общим адресом и сегментом. Каждый кусок — своя
/// `LineKind::Comment`, у продолжений двухпробельный hanging-indent, чтобы
/// читалось как продолжение под ведущим `;`. Разбиение — по последнему
/// пробелу до порога [`COMMENT_HARD_WRAP`]; если «слово» длиннее порога
/// целиком, режем принудительно. Виджетный `wrap_comments` при таком
/// подходе выключен ([`crate::listing_pane::config`]) — виджет иначе клал бы
/// перенос под точку `;` без адреса и без колонки-выравнивания.
pub(crate) fn header_meta_wrapped(addr: u64, segment: &str, text: &str) -> Vec<Line> {
    let chunks = wrap_comment(text, COMMENT_HARD_WRAP);
    chunks.into_iter().map(|chunk| header_meta(addr, segment, &chunk)).collect()
}

/// Разбить `text` на строки не длиннее `width` символов. Продолжения
/// получают двухпробельный hanging-indent. Разбиение — по последнему
/// пробелу до порога; одно длинное слово — принудительно на границе
/// `width`. Считаем длину в char-ах (без учёта графемных кластеров): для
/// ASCII-payload из декомпилятора этого достаточно, а redundant
/// unicode-safe-режется тем же принципом.
fn wrap_comment(text: &str, width: usize) -> Vec<String> {
    if text.chars().count() <= width {
        return vec![text.to_string()];
    }
    let mut out: Vec<String> = Vec::new();
    let hanging = "  ";
    let hanging_len = hanging.chars().count();
    let mut first = true;
    let mut rest: String = text.to_string();
    loop {
        let cap = if first { width } else { width.saturating_sub(hanging_len) };
        let len = rest.chars().count();
        if len <= cap {
            let mut line = String::with_capacity(rest.len() + hanging_len);
            if !first {
                line.push_str(hanging);
            }
            line.push_str(&rest);
            out.push(line);
            return out;
        }
        let take = split_at_boundary(&rest, cap);
        let (head, tail) = char_split(&rest, take);
        let mut line = String::with_capacity(head.len() + hanging_len);
        if !first {
            line.push_str(hanging);
        }
        line.push_str(head.trim_end());
        out.push(line);
        rest = tail.trim_start().to_string();
        first = false;
        if rest.is_empty() {
            return out;
        }
    }
}

/// Число char-ов от начала `s` до последнего пробела в пределах `cap`.
/// Если такого пробела нет — возвращает `cap` (принудительный разрез).
fn split_at_boundary(s: &str, cap: usize) -> usize {
    let mut last_space: Option<usize> = None;
    for (i, ch) in s.chars().take(cap + 1).enumerate() {
        if i == cap {
            break;
        }
        if ch == ' ' {
            last_space = Some(i);
        }
    }
    last_space.unwrap_or(cap)
}

/// Как `str::split_at`, но по индексу в char-ах, а не байтах.
fn char_split(s: &str, at: usize) -> (&str, &str) {
    let mut byte_idx = s.len();
    for (i, (b, _)) in s.char_indices().enumerate() {
        if i == at {
            byte_idx = b;
            break;
        }
    }
    s.split_at(byte_idx)
}

/// XREF-строка над функцией: `CODE XREF: main+2Ah ↑p` / `CALL: parse ↓o`.
/// Отличие от [`header_meta`] — имя цели идёт `symbol_ref`-токеном:
/// двойной клик в виджете `egui-listing` навигирует по нему как по
/// обычной символьной ссылке.
///
/// `text` — plain-fallback для копирования и hover-текста; настоящие
/// колонки строит через токены.
#[allow(clippy::too_many_arguments)]
pub(crate) fn xref_meta(
    addr: u64,
    segment: &str,
    prefix: &str,
    target_name: &str,
    target_addr: u64,
    dir: char,
    suffix: char,
    text: &str,
) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    let tail = format!(" {dir}{suffix}");
    b.kind(LineKind::Comment)
        .address(addr)
        .segment(segment)
        .keyword(prefix)
        .symbol_ref(target_name, SymbolId(target_addr), Some(target_addr))
        .keyword(&tail)
        .comment(text);
    drop(b);
    line
}

/// Строка инструкции: префикс, мнемоника и операнды по токенам декодера.
pub(crate) fn instruction(d: &Decoded, bytes: &[u8], segment: &str, ctx: &NameCtx<'_>) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    b.kind(LineKind::Instruction).address(d.addr).segment(segment).bytes(bytes);
    // Префиксы `rep`/`lock`/`bnd` перед мнемоникой — отдельным слотом
    // `prefix`: `mnemonic_str()` возвращает чистое `movsb`, а не
    // `"rep movsb"`. Без мнемоники (`(bad)`) префикса тоже нет — первый
    // токен идёт как мнемоника.
    let mn_pos = d.tokens.iter().position(|t| t.kind == TokKind::Mnemonic);
    let mn_end = mn_pos.map_or(d.tokens.len().min(1), |i| i + 1);
    if let Some(mn_at) = mn_pos {
        let mut prefix = String::new();
        for t in &d.tokens[..mn_at] {
            if t.kind == TokKind::Prefix {
                if !prefix.is_empty() {
                    prefix.push(' ');
                }
                prefix.push_str(&t.text);
            }
        }
        if !prefix.is_empty() {
            b.prefix(&prefix);
        }
        b.mnemonic(&d.tokens[mn_at].text);
    } else if let Some(first) = d.tokens.first() {
        b.mnemonic(&first.text);
    }
    let mut rest = &d.tokens[mn_end..];
    if let Some(first) = rest.first()
        && first.kind == TokKind::Text
        && first.text.trim().is_empty()
    {
        rest = &rest[1..];
    }
    for t in rest {
        operand(&mut b, t, d, ctx);
    }
    if let Some(hint) = ctx.data.and_then(|data| reference_hint(d, data)) {
        b.comment(&hint);
    }
    drop(b);
    line
}

/// Подсказка к инструкции по адресу, который она берёт или читает:
/// текст строки, класс RTTI. Цель перехода/вызова подсказки не даёт —
/// её имя уже в операнде.
fn reference_hint(d: &Decoded, data: &crate::data_items::DataIndex<'_>) -> Option<String> {
    [d.value_ref, d.mem_ref]
        .into_iter()
        .flatten()
        .filter(|&r| d.target != Some(r))
        .find_map(|r| data.hint_of(r))
}

fn operand(b: &mut LineBuilder<'_>, t: &Tok, d: &Decoded, ctx: &NameCtx<'_>) {
    match t.kind {
        TokKind::Register => {
            b.register(&t.text);
        }
        TokKind::Number => match parse_number(&t.text) {
            Some(v) if wide_hex(&t.text) && (ctx.names.contains_key(&v) || ctx.in_sections(v)) => {
                address(b, &t.text, v, ctx)
            }
            Some(v) if d.target == Some(v) => address(b, &t.text, v, ctx),
            _ => {
                b.immediate(&t.text);
            }
        },
        TokKind::LabelAddress | TokKind::FunctionAddress => match parse_number(&t.text) {
            Some(v) => address(b, &t.text, v, ctx),
            None => {
                b.plain(&t.text);
            }
        },
        TokKind::Keyword | TokKind::Directive | TokKind::Prefix => {
            b.keyword(&t.text);
        }
        TokKind::Operator | TokKind::Punct => {
            b.punct(&t.text);
        }
        TokKind::Mnemonic | TokKind::Data | TokKind::Text => {
            b.plain(&t.text);
        }
    }
}

/// Адресный операнд: имя функции, `sub_XXXX` для функции без пользовательского
/// имени, метка блока (если её строку сборщик пометил в labels-set), иначе
/// голый адрес.
fn address(b: &mut LineBuilder<'_>, text: &str, v: u64, ctx: &NameCtx<'_>) {
    if let Some(name) = ctx.names.get(&v) {
        b.symbol_ref(name, SymbolId(v), Some(v));
    } else if ctx.funcs.binary_search(&v).is_ok() {
        // Функция без имени: `sub_XXXX` через symbol_ref, а не `loc_XXXX`
        // через label_ref. См. поле `NameCtx::funcs`.
        b.symbol_ref(&format!("sub_{v:X}"), SymbolId(v), Some(v));
    } else if ctx.labels.contains(&v) {
        // BlockLabel по этому адресу сборщик уже запланировал — можно
        // ссылаться. См. поле `NameCtx::labels`: без этой проверки
        // fallback-путь эмитил `label_ref` без парной BlockLabel-строки.
        b.label_ref(&format!("loc_{v:X}"), SymbolId(v), v);
    } else if let Some(target) = ctx.data.and_then(|data| data.data_name(v)) {
        target_token(b, &target, v);
    } else {
        b.address_ref(text, v);
    }
}

/// Число NASM: `28h` / `0000000140001000h` — hex, `8` — десятичное.
fn parse_number(text: &str) -> Option<u64> {
    match text.strip_suffix('h') {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Hex-число, похожее на адрес: ≥ 8 цифр с суффиксом `h` — правило старого
/// `name_targets`, чтобы `[rsp+50h]` именем не становился.
fn wide_hex(text: &str) -> bool {
    text.strip_suffix('h').is_some_and(|h| h.len() >= 8 && h.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// Строка данных `db 48h, 83h, …` с ASCII в комментарии. Все байты — один
/// токен: 16 отдельных чисел с запятыми не влезали в inline-ёмкость
/// операндов строки и уходили в кучу на каждой строке данных.
pub(crate) fn data_row(addr: u64, bytes: &[u8], segment: &str) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    b.kind(LineKind::Data).address(addr).segment(segment).bytes(bytes).mnemonic("db");
    let mut list = String::with_capacity(bytes.len() * 5);
    for (i, byte) in bytes.iter().enumerate() {
        if i > 0 {
            list.push_str(", ");
        }
        let _ = write!(list, "{byte:02X}h");
    }
    b.immediate(&list);
    let ascii: String =
        bytes.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' }).collect();
    b.comment(&ascii);
    drop(b);
    line
}

/// Ширина колонки метки у строки данных с меткой: `aHello          db …`
/// — директива после метки встаёт в одну колонку у коротких имён, как в
/// IDA.
pub(crate) const DATA_LABEL_WIDTH: usize = 16;

/// Директива по ширине элемента: `db`/`dw`/`dd`/`dq`.
pub(crate) fn directive_of(width: usize) -> &'static str {
    match width {
        1 => "db",
        2 => "dw",
        4 => "dd",
        _ => "dq",
    }
}

/// Начало строки данных: вид, адрес, сегмент, байты и директива. С меткой
/// — метка (редактируемый символ адреса, открывает блок), отступ до
/// [`DATA_LABEL_WIDTH`] и директива токеном класса мнемоники; без метки —
/// директива в колонке мнемоники, как у инструкции.
fn data_head(
    b: &mut LineBuilder<'_>,
    addr: u64,
    segment: &str,
    bytes: &[u8],
    label: Option<&str>,
    directive: &str,
) {
    b.kind(LineKind::Data).address(addr).segment(segment).bytes(bytes);
    match label {
        Some(name) => {
            let pad = DATA_LABEL_WIDTH.saturating_sub(name.chars().count()).max(1);
            b.block_start()
                .label(name, SymbolId(addr))
                .punct(&" ".repeat(pad))
                .token(Token::new(directive, TokenClass::Mnemonic))
                .space();
        }
        None => {
            b.mnemonic(directive);
        }
    }
}

/// Директива строки данных — у строки без метки она в колонке мнемоники,
/// у строки с меткой — токеном после метки.
#[cfg(test)]
pub(crate) fn data_directive(line: &Line) -> &str {
    if let Some(m) = &line.mnemonic {
        return m.text.as_str();
    }
    line.operands.iter().find(|t| t.class == TokenClass::Mnemonic).map_or("", |t| t.text.as_str())
}

/// Строковый литерал NASM/IDA: `'text'`, `'` и `\` экранированы.
fn string_literal(text: &str) -> String {
    let mut lit = String::with_capacity(text.len() + 2);
    lit.push('\'');
    for c in text.chars() {
        match c {
            '\'' => lit.push_str("\\'"),
            '\\' => lit.push_str("\\\\"),
            _ => lit.push(c),
        }
    }
    lit.push('\'');
    lit
}

/// Кусок найденной строки (`vect_db::strings`) одной строкой листинга:
/// `aName db 'text',0` (ASCII) или `aName du 'text',0` (UTF-16LE). `label`
/// — у начала строки; у продолжения из прошлого чанка метки нет.
/// `terminated` — кусок кончается нулём (`,0`); строку, разрезанную
/// концом чанка, продолжит следующий. `bytes` — ровно байты куска.
#[allow(clippy::too_many_arguments)]
pub(crate) fn string_row(
    addr: u64,
    label: Option<&str>,
    utf16: bool,
    text: &str,
    terminated: bool,
    bytes: &[u8],
    segment: &str,
    comment: Option<&str>,
) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    data_head(&mut b, addr, segment, bytes, label, if utf16 { "du" } else { "db" });
    b.token(Token::new(&string_literal(text), TokenClass::String));
    if terminated {
        b.punct(",").immediate("0");
    }
    if let Some(c) = comment {
        b.comment(c);
    }
    drop(b);
    line
}

/// Указатель: `[off_X] dd offset name` / `dq offset name`. Ширина — размер
/// указателя образа. Цель — ссылкой по адресу; класс токена по виду цели
/// (функция, метка, строка, данные).
#[allow(clippy::too_many_arguments)]
pub(crate) fn pointer_row(
    addr: u64,
    label: Option<&str>,
    width: usize,
    target_addr: u64,
    target: &crate::data_items::TargetName,
    segment: &str,
    bytes: &[u8],
    comment: Option<&str>,
) -> Line {
    pointer_like_row(
        addr,
        label,
        directive_of(width),
        "offset",
        target_addr,
        target,
        segment,
        bytes,
        comment,
    )
}

/// Слот таблицы RVA (x64 `switch`): `dd rva loc_X`.
pub(crate) fn rva_row(
    addr: u64,
    target_addr: u64,
    target: &crate::data_items::TargetName,
    segment: &str,
    bytes: &[u8],
) -> Line {
    pointer_like_row(addr, None, "dd", "rva", target_addr, target, segment, bytes, None)
}

#[allow(clippy::too_many_arguments)]
fn pointer_like_row(
    addr: u64,
    label: Option<&str>,
    directive: &str,
    keyword: &str,
    target_addr: u64,
    target: &crate::data_items::TargetName,
    segment: &str,
    bytes: &[u8],
    comment: Option<&str>,
) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    data_head(&mut b, addr, segment, bytes, label, directive);
    b.keyword(keyword).space();
    target_token(&mut b, target, target_addr);
    if let Some(c) = comment {
        b.comment(c);
    }
    drop(b);
    line
}

/// Токен имени цели по её виду.
fn target_token(b: &mut LineBuilder<'_>, target: &crate::data_items::TargetName, addr: u64) {
    use crate::data_items::TargetName;
    match target {
        TargetName::Function(n) => {
            b.symbol_ref(n, SymbolId(addr), Some(addr));
        }
        TargetName::Label(n) => {
            b.label_ref(n, SymbolId(addr), addr);
        }
        TargetName::Str(n) => {
            b.string_ref(n, addr);
        }
        // Имя импорта и данных — ссылка по адресу, но не переименование
        // функции: `N` на нём не должен звать `rename_function`.
        TargetName::Import(n) | TargetName::Data(n) => {
            b.token(
                Token::new(n, TokenClass::Symbol)
                    .with_link(egui_listing::LinkTarget::Address(addr))
                    .with_symbol(SymbolId(addr)),
            );
        }
    }
}

/// Данные известной ширины со ссылкой кода: `dword_X dd 1234h`.
pub(crate) fn value_row(
    addr: u64,
    label: Option<&str>,
    width: usize,
    value: u64,
    segment: &str,
    bytes: &[u8],
    comment: Option<&str>,
) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    data_head(&mut b, addr, segment, bytes, label, directive_of(width));
    b.immediate(&hex_value(value));
    if let Some(c) = comment {
        b.comment(c);
    }
    drop(b);
    line
}

/// Число как в листинге IDA: `0`, `9`, `0Ah`, `0FFh`, `12345678h`.
fn hex_value(v: u64) -> String {
    if v < 10 {
        return v.to_string();
    }
    let h = format!("{v:X}h");
    if h.starts_with(|c: char| c.is_ascii_alphabetic()) { format!("0{h}") } else { h }
}

/// Слот IAT: `MessageBoxW dd 0` с комментарием `user32.dll!MessageBoxW`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn import_row(
    addr: u64,
    name: &str,
    full: &str,
    width: usize,
    value: u64,
    segment: &str,
    bytes: &[u8],
    xref: Option<&str>,
) -> Line {
    let comment = match xref {
        Some(x) => format!("{full} · {x}"),
        None => full.to_owned(),
    };
    value_row(addr, Some(name), width, value, segment, bytes, Some(&comment))
}

/// Повтор одного байта: `db 200h dup(0)`; с `align` — выравнивание
/// заполнителем до границы (`align 10h`), как IDA между функциями.
pub(crate) fn fill_row(
    addr: u64,
    fill: u8,
    bytes: &[u8],
    align: Option<u64>,
    segment: &str,
) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    // Байты — все: у каждой строки данных `bytes` — ровно то, что она
    // покрывает (колонку байтов виджет сам обрезает до `bytes_max`).
    b.kind(LineKind::Data).address(addr).segment(segment).bytes(bytes);
    match align {
        Some(a) => {
            b.mnemonic("align").immediate(&hex_value(a));
        }
        None => {
            b.mnemonic("db")
                .immediate(&hex_value(bytes.len() as u64))
                .keyword(" dup")
                .punct("(")
                .immediate(&hex_value(u64::from(fill)))
                .punct(")");
        }
    }
    drop(b);
    line
}

/// Байты без типа с меткой (на них ссылается код): `unk_X db 48h, 83h`.
/// Комментарий — переданный (`DATA XREF: …`), без него — ASCII байтов.
pub(crate) fn labelled_bytes_row(
    addr: u64,
    label: &str,
    bytes: &[u8],
    segment: &str,
    comment: Option<&str>,
) -> Line {
    let mut line = data_row(addr, bytes, segment);
    let ops = std::mem::take(&mut line.operands);
    let ascii = line.comment.take();
    line.mnemonic = None;
    {
        let mut b = LineBuilder::new(&mut line);
        data_head(&mut b, addr, segment, bytes, Some(label), "db");
        for t in ops {
            b.token(t);
        }
        match comment {
            Some(c) => {
                b.comment(c);
            }
            None => {
                if let Some(a) = &ascii {
                    b.comment(&a.text);
                }
            }
        }
    }
    line
}

/// Строка `.pdata`-записи (x64): 12 байт `RUNTIME_FUNCTION{begin, end,
/// unwind_info}`. Показывается одной строкой-структурой:
/// `RUNTIME_FUNCTION <begin_name, begin_name+len, unwind_XXXX>`.
/// Байты — исходные 12 байт записи; ссылки: `begin_name` — на функцию,
/// unwind — как raw-адрес (декодирование UNWIND_INFO — отдельная задача).
pub(crate) fn runtime_function_row(
    addr: u64,
    begin: u64,
    begin_name: &str,
    end: u64,
    unwind_addr: u64,
    segment: &str,
    bytes: &[u8],
) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    let len = end.saturating_sub(begin);
    b.kind(LineKind::Data)
        .address(addr)
        .segment(segment)
        .bytes(bytes)
        .mnemonic("RUNTIME_FUNCTION")
        .punct(" <")
        .symbol_ref(begin_name, SymbolId(begin), Some(begin))
        .punct(", ")
        .symbol_ref(&format!("{begin_name}+{len:X}h"), SymbolId(end), Some(end))
        .punct(", ")
        .symbol_ref(&format!("unwind_{unwind_addr:X}"), SymbolId(unwind_addr), Some(unwind_addr))
        .punct(">");
    drop(b);
    line
}

/// Метка базового блока `loc_XXXX:` перед инструкцией — целью перехода
/// внутри функции (IDA-style: у `label_ref` есть строка-определение).
/// Полосу блока открывает метка, а не инструкция за ней.
#[cfg(test)]
pub(crate) fn block_label(addr: u64, segment: &str) -> Line {
    named_block_label(addr, &format!("loc_{addr:X}"), segment)
}

/// `block_label` с данным именем (пользовательское, `loc_X` цели ссылки
/// на середину функции).
pub(crate) fn named_block_label(addr: u64, name: &str, segment: &str) -> Line {
    let mut line = Line::default();
    LineBuilder::new(&mut line)
        .kind(LineKind::BlockLabel)
        .address(addr)
        .segment(segment)
        .block_start()
        .block_label(name, SymbolId(addr))
        .punct(":");
    line
}

/// Заголовок структуры данных: `??_R4Foo@@6B@ RTTICompleteObjectLocator`
/// — имя (символ адреса, как у метки данных) и тип; поля — строками
/// `dd`/`db` ниже. Вид — `BlockLabel`: переход на имя встаёт сюда, полоса
/// блока открывается здесь.
pub(crate) fn struct_header(
    addr: u64,
    name: &str,
    type_name: &str,
    segment: &str,
    comment: Option<&str>,
) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    let pad = DATA_LABEL_WIDTH.saturating_sub(name.chars().count()).max(1);
    b.kind(LineKind::BlockLabel)
        .address(addr)
        .segment(segment)
        .block_start()
        .label(name, SymbolId(addr))
        .punct(&" ".repeat(pad))
        .keyword(type_name);
    if let Some(c) = comment {
        b.comment(c);
    }
    drop(b);
    line
}

/// Продолжение комментария строки на следующей строке с тем же адресом —
/// в колонке комментариев, как у IDA (`; sub_X+10h ↑o`). Код-часть — один
/// пробел: у строки без кода виджет ставит `;` в колонку 0.
pub(crate) fn comment_continuation(addr: u64, segment: &str, text: &str) -> Line {
    let mut line = Line::default();
    LineBuilder::new(&mut line)
        .kind(LineKind::Comment)
        .address(addr)
        .segment(segment)
        .plain(" ")
        .comment(text);
    line
}

/// Поле структуры: `dd 1`/`db 5` с именем поля в комментарии.
pub(crate) fn field_row(
    addr: u64,
    width: usize,
    value: u64,
    segment: &str,
    bytes: &[u8],
    field: &str,
) -> Line {
    value_row(addr, None, width, value, segment, bytes, Some(field))
}

/// Поле-ссылка структуры: `dd offset ??_R0…` (`rva` — `dd rva …` на x64)
/// с именем поля в комментарии; цель без имени — голым адресом.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ref_field_row(
    addr: u64,
    rva: bool,
    width: usize,
    target_addr: u64,
    target: Option<&crate::data_items::TargetName>,
    segment: &str,
    bytes: &[u8],
    field: &str,
) -> Line {
    let fallback;
    let target = match target {
        Some(t) => t,
        None => {
            fallback = crate::data_items::TargetName::Data(hex_value(target_addr));
            &fallback
        }
    };
    pointer_like_row(
        addr,
        None,
        directive_of(width),
        if rva { "rva" } else { "offset" },
        target_addr,
        target,
        segment,
        bytes,
        Some(field),
    )
}

/// Чанк целиком занят элементом, начатым в прошлом чанке (длинная строка):
/// строка-заглушка с адресом начала чанка, чтобы у чанка была строка.
pub(crate) fn continued(addr: u64, segment: &str) -> Line {
    let mut line = Line::default();
    LineBuilder::new(&mut line)
        .kind(LineKind::Comment)
        .address(addr)
        .segment(segment)
        .comment("… continued from above");
    line
}

/// Дыра в образе: страниц нет — `; … N bytes not mapped`.
pub(crate) fn gap(start: u64, end: u64, segment: &str) -> Line {
    let mut line = Line::default();
    LineBuilder::new(&mut line)
        .kind(LineKind::Comment)
        .address(start)
        .segment(segment)
        .comment(&format!("… {} bytes not mapped", end.saturating_sub(start)));
    line
}

/// Стрелка перехода инструкции: `jmp` — прямая, `jcc` — условная, назад —
/// цикл. Переход в себя (`rep`-цикл строковой) стрелки не даёт.
pub(crate) fn arrow_of(d: &Decoded) -> Option<ChunkArrow> {
    let kind = match d.flow {
        Flow::Jump => ArrowKind::Direct,
        Flow::CondJump => ArrowKind::Conditional,
        _ => return None,
    };
    let to = d.target?;
    if to == d.addr {
        return None;
    }
    let kind = if to < d.addr { ArrowKind::Loop } else { kind };
    Some(ChunkArrow { from: d.addr, to, kind })
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_listing::{EditableRole, LinkTarget, TokenClass};
    use vect_disasm::Disassembler;

    fn text_of(line: &Line) -> String {
        code_text(line)
    }

    fn text() -> [DocSection; 1] {
        [DocSection {
            name: ".text".into(),
            start: 0x1_4000_1000,
            end: 0x1_4004_0000,
            executable: true,
        }]
    }

    #[test]
    fn a_call_to_a_named_function_is_a_symbol_ref_and_the_text_is_the_substituted_one() {
        let dis = Disassembler::new(64).unwrap();
        // call +0x100 → 0000000140001105h
        let d = dis.decode_at(&[0xE8, 0x00, 0x01, 0x00, 0x00], 0x1_4000_1000);
        let names: BTreeMap<u64, String> = [(0x1_4000_1105u64, "busy".to_string())].into();
        let text = text();
        let empty_labels = std::collections::BTreeSet::new();
        let ctx = NameCtx {
            names: &names,
            sections: &text,
            funcs: &[],
            labels: &empty_labels,
            data: None,
        };
        let l = instruction(&d, &[0xE8, 0, 1, 0, 0], ".text", &ctx);
        assert_eq!(l.kind, LineKind::Instruction);
        assert_eq!(&l.bytes[..], &[0xE8, 0, 1, 0, 0]);
        assert_eq!(l.mnemonic_str(), "call");
        assert_eq!(l.operands.len(), 1);
        let t = &l.operands[0];
        assert_eq!(t.class, TokenClass::Symbol);
        assert_eq!(t.text, "busy");
        assert_eq!(t.symbol, Some(SymbolId(0x1_4000_1105)));
        assert_eq!(t.link, Some(LinkTarget::Address(0x1_4000_1105)));
        assert_eq!(text_of(&l), "call busy");
    }

    #[test]
    fn a_jump_inside_the_function_is_a_label_ref_and_outside_an_address_ref() {
        let dis = Disassembler::new(64).unwrap();
        let names = BTreeMap::new();
        let jz = dis.decode_at(&[0x74, 0x05], 0x1_4000_1000); // jz short 0000000140001007h
        let text = text();
        // Цель JZ 0x1_4000_1007 — в labels-set: сборщик планирует BlockLabel;
        // line_build имеет право эмитить label_ref.
        let labels = std::collections::BTreeSet::from([0x1_4000_1007u64]);
        let inside =
            NameCtx { names: &names, sections: &text, funcs: &[], labels: &labels, data: None };
        let l = instruction(&jz, &[0x74, 0x05], ".text", &inside);
        assert_eq!(l.mnemonic_str(), "je");
        let kinds: Vec<(TokenClass, &str)> =
            l.operands.iter().map(|t| (t.class, t.text.as_str())).collect();
        assert_eq!(
            kinds,
            vec![
                (TokenClass::Keyword, "short"),
                (TokenClass::Plain, " "),
                (TokenClass::Label, "loc_140001007"),
            ]
        );
        assert_eq!(l.operands[2].link, Some(LinkTarget::Address(0x1_4000_1007)));

        // Цель вне function.range И вне labels — address_ref.
        let empty_labels = std::collections::BTreeSet::new();
        let outside = NameCtx {
            names: &names,
            sections: &text,
            funcs: &[],
            labels: &empty_labels,
            data: None,
        };
        let l = instruction(&jz, &[0x74, 0x05], ".text", &outside);
        assert_eq!(l.operands[2].class, TokenClass::Address);
        assert_eq!(l.operands[2].text, "0000000140001007h");
        assert_eq!(text_of(&l), jz.text, "no name, no label: the decoder text verbatim");
    }

    #[test]
    fn registers_numbers_and_punctuation_keep_the_decoder_text_verbatim() {
        let dis = Disassembler::new(64).unwrap();
        let names: BTreeMap<u64, String> = [(0x28u64, "never".to_string())].into();
        let ctx = NameCtx {
            names: &names,
            sections: &[],
            funcs: &[],
            labels: &std::collections::BTreeSet::new(),
            data: None,
        };
        let d = dis.decode_at(&[0x48, 0x89, 0x44, 0x24, 0x28], 0x1000); // mov [rsp+28h],rax
        let l = instruction(&d, &[0x48, 0x89, 0x44, 0x24, 0x28], ".text", &ctx);
        assert_eq!(text_of(&l), "mov [rsp+28h],rax");
        let classes: Vec<TokenClass> = l.operands.iter().map(|t| t.class).collect();
        assert_eq!(
            classes,
            vec![
                TokenClass::Punct,
                TokenClass::Register,
                TokenClass::Punct,
                TokenClass::Immediate,
                TokenClass::Punct,
                TokenClass::Punct,
                TokenClass::Register,
            ],
            "28h is short hex: never a name even though 0x28 is in the map"
        );
        let rep = dis.decode_at(&[0xF3, 0xA4], 0x1000);
        let l = instruction(&rep, &[0xF3, 0xA4], ".text", &ctx);
        assert_eq!(l.prefix_str(), "rep", "prefix goes to its own slot");
        assert_eq!(l.mnemonic_str(), "movsb", "mnemonic stays clean for lookups");
        assert!(l.operands.is_empty());
        assert_eq!(code_text(&l), "rep movsb");
        let bad = dis.decode_at(&[0xFF, 0xFF], 0x1000);
        let l = instruction(&bad, &[0xFF], ".text", &ctx);
        assert_eq!(l.prefix_str(), "");
        assert_eq!(l.mnemonic_str(), "(bad)");
    }

    #[test]
    fn a_wide_hex_immediate_naming_a_function_becomes_its_symbol() {
        let dis = Disassembler::new(64).unwrap();
        // mov rax,140001000h
        let code = [0x48, 0xB8, 0x00, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00];
        let d = dis.decode_at(&code, 0x1_4000_2000);
        let names: BTreeMap<u64, String> = [(0x1_4000_1000u64, "main".to_string())].into();
        let ctx = NameCtx {
            names: &names,
            sections: &[],
            funcs: &[],
            labels: &std::collections::BTreeSet::new(),
            data: None,
        };
        let l = instruction(&d, &code, ".text", &ctx);
        assert_eq!(text_of(&l), "mov rax,main");
        assert_eq!(l.operands.last().unwrap().class, TokenClass::Symbol);
    }

    #[test]
    fn a_wide_hex_number_inside_a_section_is_an_address_ref_and_outside_stays_immediate() {
        // L1a carry-over (b): `[rel 140031100h]` / `mov rcx, 140031100h` без
        // имени — ссылка по адресу, если адрес лежит в секции образа (IDA
        // делает переход по нему); число вне секций — просто число.
        let dis = Disassembler::new(64).unwrap();
        let names = BTreeMap::new();
        // mov rcx, 140031100h (imm64)
        let code = [0x48, 0xB9, 0x00, 0x11, 0x03, 0x40, 0x01, 0x00, 0x00, 0x00];
        let d = dis.decode_at(&code, 0x1_4000_2000);
        let text = text();
        let empty_labels = std::collections::BTreeSet::new();
        let ctx = NameCtx {
            names: &names,
            sections: &text,
            funcs: &[],
            labels: &empty_labels,
            data: None,
        };
        let l = instruction(&d, &code, ".text", &ctx);
        let t = l.operands.last().unwrap();
        assert_eq!(t.class, TokenClass::Address);
        assert_eq!(t.text, "140031100h", "the decoder text is kept verbatim");
        assert_eq!(t.link, Some(LinkTarget::Address(0x1_4003_1100)));
        // lea rax,[rel 140031100h]: disp32 от следующей инструкции.
        let lea = [0x48, 0x8D, 0x05, 0xF9, 0xF0, 0x02, 0x00];
        let d = dis.decode_at(&lea, 0x1_4000_2000);
        let l = instruction(&d, &lea, ".text", &ctx);
        assert_eq!(text_of(&l), "lea rax,[rel 140031100h]");
        let t = l.operands.iter().find(|t| t.class == TokenClass::Address).expect("address ref");
        assert_eq!(t.link, Some(LinkTarget::Address(0x1_4003_1100)));
        // Вне секций — число.
        let far = [0x48, 0xB9, 0x00, 0x00, 0x00, 0x50, 0x01, 0x00, 0x00, 0x00];
        let d = dis.decode_at(&far, 0x1_4000_2000);
        let l = instruction(&d, &far, ".text", &ctx);
        assert_eq!(l.operands.last().unwrap().class, TokenClass::Immediate);
        // Число в labels-set (сборщик планирует BlockLabel по этому адресу) —
        // метка, как у переходов. Раньше решение принимал `function.range`,
        // теперь — явный labels-set (см. `NameCtx::labels`).
        let labels_with_target = std::collections::BTreeSet::from([0x1_4000_2040u64]);
        let ctx_with_label = NameCtx {
            names: &names,
            sections: &text,
            funcs: &[],
            labels: &labels_with_target,
            data: None,
        };
        let near = [0x48, 0xB9, 0x40, 0x20, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00];
        let d = dis.decode_at(&near, 0x1_4000_2000);
        let l = instruction(&d, &near, ".text", &ctx_with_label);
        let t = l.operands.last().unwrap();
        assert_eq!((t.class, t.text.as_str()), (TokenClass::Label, "loc_140002040"));
    }

    #[test]
    fn a_data_row_is_one_immediate_token_and_a_block_label_names_its_address() {
        // L1a carry-over (a): 16 байт — один токен, а не 31 (`SmallVec<[Token;
        // 12]>` не переливается в кучу на каждой строке данных).
        let bytes: Vec<u8> = (0x40..0x50).collect();
        let d = data_row(0x2000, &bytes, ".rdata");
        assert_eq!(d.operands.len(), 1);
        assert_eq!(d.operands[0].class, TokenClass::Immediate);
        assert_eq!(
            text_of(&d),
            "db 40h, 41h, 42h, 43h, 44h, 45h, 46h, 47h, 48h, 49h, 4Ah, 4Bh, 4Ch, 4Dh, 4Eh, 4Fh"
        );
        assert_eq!(d.comment.as_ref().map(|c| c.text.as_str()), Some("@ABCDEFGHIJKLMNO"));
        assert!(!d.operands.spilled(), "inline capacity is enough for a data row");

        // (c): строка-метка перед инструкцией-целью перехода внутри функции.
        let l = block_label(0x1_4000_1074, ".text");
        assert_eq!(l.kind, LineKind::BlockLabel);
        assert_eq!(l.address, Some(0x1_4000_1074));
        assert_eq!(l.segment, ".text");
        assert!(l.block_start, "the label opens the basic block, not the instruction after it");
        assert!(l.mnemonic.is_none());
        assert_eq!(text_of(&l), "loc_140001074:");
        let name = &l.operands[0];
        assert_eq!(name.class, TokenClass::Label);
        assert_eq!(name.symbol, Some(SymbolId(0x1_4000_1074)));
        assert_eq!(name.editable, EditableRole::Label);
        assert_eq!(name.link, Some(LinkTarget::XrefList(0x1_4000_1074)));
        assert_eq!(l.operands[1].class, TokenClass::Punct);
    }

    #[test]
    fn set_comment_replaces_the_line_comment_with_an_editable_one() {
        let mut d = data_row(0x2000, b"Hi", ".rdata");
        set_comment(&mut d, "user note");
        let c = d.comment.as_ref().unwrap();
        assert_eq!(c.text, "user note");
        assert_eq!(c.class, TokenClass::Comment);
        assert_eq!(c.editable, EditableRole::Comment);
    }

    #[test]
    fn hex_bytes_and_code_text_are_the_shared_helpers() {
        assert_eq!(hex_bytes(&[0x48, 0x83, 0xEC, 0x28]), "48 83 EC 28");
        assert_eq!(hex_bytes(&[]), "");
        let h = function_header(0x1000, "main", ".text", false);
        assert_eq!(code_text(&h), "main proc near", "no mnemonic: operands only");
        let mut nop = Line::default();
        LineBuilder::new(&mut nop).mnemonic("nop");
        assert_eq!(code_text(&nop), "nop", "no operands: no trailing space");
    }

    #[test]
    fn headers_data_gaps_and_banners_carry_addresses_and_segments() {
        let h = function_header(0x1000, "main", ".text", true);
        assert_eq!(h.kind, LineKind::FunctionHeader);
        assert!(h.block_start);
        let label = h.label_token().expect("label");
        assert_eq!(label.text, "main");
        assert_eq!(label.symbol, Some(SymbolId(0x1000)));
        assert_eq!(label.link, Some(LinkTarget::XrefList(0x1000)));
        assert_eq!(h.comment.as_ref().map(|c| c.text.as_str()), Some("entry point"));
        let ops: String = h.operands.iter().map(|t| t.text.as_str()).collect();
        assert_eq!(ops, "main proc near");
        assert!(h.mnemonic.is_none(), "a header has no mnemonic column");

        let d = data_row(0x2000, b"Hi\0", ".rdata");
        assert_eq!(d.kind, LineKind::Data);
        assert_eq!(&d.bytes[..], b"Hi\0");
        assert_eq!(text_of(&d), "db 48h, 69h, 00h");
        assert_eq!(d.comment.as_ref().map(|c| c.text.as_str()), Some("Hi."));

        let g = gap(0x3000, 0x3040, ".bss");
        assert_eq!(g.kind, LineKind::Comment);
        assert_eq!(g.address, Some(0x3000));
        assert_eq!(g.comment.as_ref().map(|c| c.text.as_str()), Some("… 64 bytes not mapped"));

        let [sep, banner] = section_banner(&DocSection {
            name: ".text".into(),
            start: 0x1_4000_1000,
            end: 0x1_4000_2000,
            executable: true,
        });
        assert_eq!(sep.kind, LineKind::Separator);
        assert_eq!(sep.address, Some(0x1_4000_1000));
        assert_eq!(banner.kind, LineKind::Comment);
        assert_eq!(banner.segment, ".text");
        assert_eq!(
            banner.comment.as_ref().map(|c| c.text.as_str()),
            Some("═══ .text 0000000140001000–0000000140002000 code ═══")
        );
    }

    #[test]
    fn header_meta_wrapped_keeps_short_comment_as_one_line_and_carries_address() {
        let out = header_meta_wrapped(0x1000, ".text", "preserved: rbx rdi · frame: balanced");
        assert_eq!(out.len(), 1, "короткий комментарий — одна строка, никакого split");
        assert_eq!(out[0].address, Some(0x1000));
        assert_eq!(out[0].kind, LineKind::Comment);
        assert_eq!(out[0].segment, ".text");
    }

    #[test]
    fn header_meta_wrapped_splits_long_comment_on_word_boundary_and_repeats_address() {
        let long = "int64_t cdecl sub_6CAD55AC(int32_t arg_4, int32_t arg_8, \
                    int32_t arg_C, int32_t arg_10, int32_t arg_14, int32_t arg_18, \
                    int32_t arg_1C)   ; hypothesis";
        assert!(long.chars().count() > COMMENT_HARD_WRAP);
        let out = header_meta_wrapped(0x6CAD55AC, ".text", long);
        assert!(out.len() >= 2, "длинный комментарий разбит на несколько строк");
        for line in &out {
            assert_eq!(line.address, Some(0x6CAD55AC), "адрес повторён на всех кусках");
            assert_eq!(line.segment, ".text");
            assert_eq!(line.kind, LineKind::Comment);
            let text = line.comment.as_ref().expect("comment").text.as_str();
            assert!(text.chars().count() <= COMMENT_HARD_WRAP, "чанк вписался в порог");
        }
        for tail in &out[1..] {
            let text = tail.comment.as_ref().unwrap().text.as_str();
            assert!(text.starts_with("  "), "продолжение с hanging-indent: {text:?}");
        }
        let head = out[0].comment.as_ref().unwrap().text.as_str();
        assert!(!head.ends_with(' '), "trailing whitespace срезан на границе");
        let joined_no_indent: String = out
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let t = l.comment.as_ref().unwrap().text.as_str();
                if i == 0 { t.to_string() } else { t[2..].to_string() }
            })
            .collect::<Vec<_>>()
            .join(" ");
        // Внутренние повторы пробелов (`)   ;`) chunk может сохранить
        // целиком — нормализуем обе стороны, чтобы ассерт проверял
        // смысл (порядок слов), а не пробельную геометрию.
        let normalise = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(normalise(&joined_no_indent), normalise(long), "смысл сохранён после склейки");
    }

    #[test]
    fn header_meta_wrapped_hard_cuts_a_word_longer_than_the_threshold() {
        let mut long = String::new();
        long.push_str("hash ");
        long.extend(std::iter::repeat_n('a', COMMENT_HARD_WRAP + 40));
        let out = header_meta_wrapped(0x2000, ".rdata", &long);
        assert!(out.len() >= 2);
        for line in &out {
            let t = line.comment.as_ref().unwrap().text.as_str();
            assert!(t.chars().count() <= COMMENT_HARD_WRAP);
        }
    }

    #[test]
    fn arrows_come_from_jumps_only_and_point_backwards_as_loops() {
        let dis = Disassembler::new(64).unwrap();
        let fwd = arrow_of(&dis.decode_at(&[0x74, 0x05], 0x1000)).expect("jz");
        assert_eq!(fwd, ChunkArrow { from: 0x1000, to: 0x1007, kind: ArrowKind::Conditional });
        let back = arrow_of(&dis.decode_at(&[0xEB, 0xF0], 0x1000)).expect("jmp back");
        assert_eq!(back, ChunkArrow { from: 0x1000, to: 0x0FF2, kind: ArrowKind::Loop });
        assert!(arrow_of(&dis.decode_at(&[0xE8, 0, 1, 0, 0], 0x1000)).is_none(), "call");
        assert!(arrow_of(&dis.decode_at(&[0xF3, 0xA4], 0x1000)).is_none(), "rep self-loop");
        assert!(arrow_of(&dis.decode_at(&[0xC3], 0x1000)).is_none(), "ret");
    }
}
