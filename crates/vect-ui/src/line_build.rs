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

mod data;
mod insn;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use egui_listing::{
    ArrowKind, EditableRole, Line, LineBuilder, LineKind, SymbolId, Token, TokenClass,
};
use vect_disasm::{Decoded, Flow};

use crate::listing_doc::{ChunkArrow, DocSection};

#[cfg(test)]
pub(crate) use data::data_directive;
pub(crate) use data::{
    data_row, field_row, fill_row, import_row, labelled_bytes_row, pointer_row, ref_field_row,
    runtime_function_row, rva_row, string_row, struct_header, value_row,
};
pub(crate) use insn::instruction;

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
