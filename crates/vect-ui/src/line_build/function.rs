//! Строки границ функции и комментарии-ссылки (LST-2): `sub_X endp` с
//! пустой строкой за ним, определения переменных кадра в заголовке
//! (`var_8 = dword ptr -8`), комментарии `XREF`, ведущие к месту ссылки.

use egui_listing::{
    EditableRole, Line, LineBuilder, LineKind, LinkTarget, SymbolId, Token, TokenClass,
};

use crate::data_items::ItemComment;

/// Токен комментария; со ссылкой — двойной клик ведёт к её месту.
fn comment_token(c: &ItemComment) -> Token {
    let t = Token::new(&c.text, TokenClass::Comment);
    match c.link {
        Some(a) => t.with_link(LinkTarget::Address(a)),
        None => t,
    }
}

/// Комментарий строки элемента (редактируемый по `;`, как
/// [`super::set_comment`]) — со ссылкой, если она есть.
pub(crate) fn set_item_comment(line: &mut Line, c: &ItemComment) {
    line.comment = Some(comment_token(c).with_editable(EditableRole::Comment));
}

/// Комментарий метки (`loc_X:  ; CODE XREF: …`) — не редактируется: метка
/// своего комментария не держит.
pub(crate) fn set_label_comment(line: &mut Line, c: &ItemComment) {
    line.comment = Some(comment_token(c));
}

/// Продолжение комментария на следующей строке с тем же адресом
/// ([`super::comment_continuation`]) — со ссылкой; её несёт и пустая
/// код-часть строки: `Enter` и двойной клик в любом месте строки ведут к
/// месту ссылки (виджет ищет ссылку строки в операндах).
pub(crate) fn linked_continuation(addr: u64, segment: &str, c: &ItemComment) -> Line {
    let mut line = super::comment_continuation(addr, segment, "");
    if let (Some(a), Some(code)) = (c.link, line.operands.first_mut()) {
        code.link = Some(LinkTarget::Address(a));
    }
    line.comment = Some(comment_token(c));
    line
}

/// `sub_X endp` после последней инструкции функции (адрес — её); имя
/// ведёт к началу функции.
pub(crate) fn function_end(addr: u64, start: u64, name: &str, segment: &str) -> Line {
    let mut line = Line::default();
    LineBuilder::new(&mut line)
        .kind(LineKind::Comment)
        .address(addr)
        .segment(segment)
        .symbol_ref(name, SymbolId(start), Some(start))
        .keyword(" endp");
    line
}

/// Пустая строка-разделитель после `endp`, как у IDA.
pub(crate) fn blank(addr: u64, segment: &str) -> Line {
    let mut line = Line::default();
    LineBuilder::new(&mut line).kind(LineKind::Blank).address(addr).segment(segment);
    line
}

/// Определение переменной кадра в заголовке: `var_8 = dword ptr -8` (и
/// комментарий — параметр сигнатуры).
pub(crate) fn frame_definition(
    addr: u64,
    segment: &str,
    name: &str,
    def: &str,
    note: Option<&str>,
) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    b.kind(LineKind::Comment)
        .address(addr)
        .segment(segment)
        .token(Token::new(name, TokenClass::Symbol))
        .punct(" = ")
        .keyword(def);
    if let Some(n) = note {
        b.comment(n);
    }
    drop(b);
    line
}

/// Строка-комментарий над функцией ([`super::header_meta`]) со ссылкой:
/// `CODE XREF: main+1A↑p` ведёт к месту вызова.
pub(crate) fn linked_meta(addr: u64, segment: &str, c: &ItemComment) -> Line {
    let mut line = super::header_meta(addr, segment, "");
    line.comment = Some(comment_token(c));
    line
}
