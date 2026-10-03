//! Строки данных: db/dw/dd/dq, строки, указатели и RVA, импорты, заполнители, поля структур.

use std::fmt::Write as _;

use egui_listing::{Line, LineBuilder, LineKind, SymbolId, Token, TokenClass};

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
pub(super) fn target_token(
    b: &mut LineBuilder<'_>,
    target: &crate::data_items::TargetName,
    addr: u64,
) {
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
