//! Строки чанка листинга из того, что знает воркер: токены декодера
//! (`vect_disasm::Tok`), байты, имена функций, секции — в
//! `egui_listing::Line` через `LineBuilder`. Здесь только отображение;
//! обход адресов чанка — в `worker::build_chunk`.
//!
//! Разметка операндов по `TokKind`:
//!
//! | `TokKind`                          | токен строки                                   |
//! |------------------------------------|------------------------------------------------|
//! | `Mnemonic` (+ `Prefix` перед ней)  | `mnemonic` (`rep movsb` — одна мнемоника)      |
//! | `Register`                         | `register`                                     |
//! | `Number`                           | `immediate`; ≥ 8 hex-цифр с `h` и имя известно → `symbol_ref`; равно цели перехода → как адрес |
//! | `LabelAddress` / `FunctionAddress` | имя известно → `symbol_ref`; внутри той же функции → `label_ref("loc_…")`; иначе `address_ref` |
//! | `Keyword` / `Directive` / `Prefix` | `keyword`                                      |
//! | `Operator` / `Punct`               | `punct`                                        |
//! | `Text` / `Data`                    | `plain` (первый пробел после мнемоники опускается — колонку делает виджет) |
//!
//! Подстановка имён повторяет старый `name_targets`: целый hex-токен из
//! ≥ 8 цифр с суффиксом `h`, ровно совпадающий с началом известной функции,
//! показывается её именем; `[rsp+50h]` не трогается.

use std::collections::BTreeMap;
use std::ops::Range;

use egui_listing::{ArrowKind, Line, LineBuilder, LineKind, SymbolId};
use vect_disasm::{Decoded, Flow, Tok, TokKind};

use crate::listing_doc::{ChunkArrow, DocSection};

/// Имена и границы функции для разметки операндов одной инструкции.
pub(crate) struct NameCtx<'a> {
    /// Имя по адресу начала функции (карта из `Functions` + overlay).
    pub names: &'a BTreeMap<u64, String>,
    /// Функция, в которой стоит инструкция: от её начала до начала следующей
    /// (или конца секции). Переход внутрь — `label_ref`, наружу — `address_ref`.
    pub function: Option<Range<u64>>,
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

/// Строка инструкции: мнемоника и операнды по токенам декодера.
pub(crate) fn instruction(d: &Decoded, bytes: &[u8], segment: &str, ctx: &NameCtx<'_>) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    b.kind(LineKind::Instruction).address(d.addr).segment(segment).bytes(bytes);
    // Мнемоника — всё до токена `Mnemonic` включительно: префиксы `rep`/`lock`
    // остаются при ней. Без мнемоники (`(bad)`) — первый токен.
    let mn_end = d
        .tokens
        .iter()
        .position(|t| t.kind == TokKind::Mnemonic)
        .map_or(d.tokens.len().min(1), |i| i + 1);
    let mnemonic: String = d.tokens[..mn_end].iter().map(|t| t.text.as_str()).collect();
    b.mnemonic(&mnemonic);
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
    drop(b);
    line
}

fn operand(b: &mut LineBuilder<'_>, t: &Tok, d: &Decoded, ctx: &NameCtx<'_>) {
    match t.kind {
        TokKind::Register => {
            b.register(&t.text);
        }
        TokKind::Number => match parse_number(&t.text) {
            Some(v) if wide_hex(&t.text) && ctx.names.contains_key(&v) => {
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

/// Адресный операнд: имя функции, метка внутри своей функции или голый адрес.
fn address(b: &mut LineBuilder<'_>, text: &str, v: u64, ctx: &NameCtx<'_>) {
    if let Some(name) = ctx.names.get(&v) {
        b.symbol_ref(name, SymbolId(v), Some(v));
    } else if ctx.function.as_ref().is_some_and(|f| f.contains(&v)) {
        b.label_ref(&format!("loc_{v:X}"), SymbolId(v), v);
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

/// Строка данных `db 48h, 83h, …` с ASCII в комментарии.
pub(crate) fn data_row(addr: u64, bytes: &[u8], segment: &str) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    b.kind(LineKind::Data).address(addr).segment(segment).bytes(bytes).mnemonic("db");
    for (i, byte) in bytes.iter().enumerate() {
        if i > 0 {
            b.punct(", ");
        }
        b.immediate(&format!("{byte:02X}h"));
    }
    let ascii: String =
        bytes.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' }).collect();
    b.comment(&ascii);
    drop(b);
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
    use egui_listing::{LinkTarget, TokenClass};
    use vect_disasm::Disassembler;

    fn text_of(line: &Line) -> String {
        let mut s = line.mnemonic.as_ref().map(|m| m.text.to_string()).unwrap_or_default();
        if !line.operands.is_empty() {
            s.push(' ');
        }
        for t in &line.operands {
            s.push_str(&t.text);
        }
        s
    }

    #[test]
    fn a_call_to_a_named_function_is_a_symbol_ref_and_the_text_is_the_substituted_one() {
        let dis = Disassembler::new(64).unwrap();
        // call +0x100 → 0000000140001105h
        let d = dis.decode_at(&[0xE8, 0x00, 0x01, 0x00, 0x00], 0x1_4000_1000);
        let names: BTreeMap<u64, String> = [(0x1_4000_1105u64, "busy".to_string())].into();
        let ctx = NameCtx { names: &names, function: Some(0x1_4000_1000..0x1_4000_1100) };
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
        let inside = NameCtx { names: &names, function: Some(0x1_4000_1000..0x1_4000_1100) };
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

        let outside = NameCtx { names: &names, function: Some(0x1_4000_0F00..0x1_4000_1004) };
        let l = instruction(&jz, &[0x74, 0x05], ".text", &outside);
        assert_eq!(l.operands[2].class, TokenClass::Address);
        assert_eq!(l.operands[2].text, "0000000140001007h");
        assert_eq!(text_of(&l), jz.text, "no name, no label: the decoder text verbatim");
    }

    #[test]
    fn registers_numbers_and_punctuation_keep_the_decoder_text_verbatim() {
        let dis = Disassembler::new(64).unwrap();
        let names: BTreeMap<u64, String> = [(0x28u64, "never".to_string())].into();
        let ctx = NameCtx { names: &names, function: None };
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
        assert_eq!(l.mnemonic_str(), "rep movsb", "the prefix stays with the mnemonic");
        assert!(l.operands.is_empty());
        let bad = dis.decode_at(&[0xFF, 0xFF], 0x1000);
        let l = instruction(&bad, &[0xFF], ".text", &ctx);
        assert_eq!(l.mnemonic_str(), "(bad)");
    }

    #[test]
    fn a_wide_hex_immediate_naming_a_function_becomes_its_symbol() {
        let dis = Disassembler::new(64).unwrap();
        // mov rax,140001000h
        let code = [0x48, 0xB8, 0x00, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00];
        let d = dis.decode_at(&code, 0x1_4000_2000);
        let names: BTreeMap<u64, String> = [(0x1_4000_1000u64, "main".to_string())].into();
        let ctx = NameCtx { names: &names, function: None };
        let l = instruction(&d, &code, ".text", &ctx);
        assert_eq!(text_of(&l), "mov rax,main");
        assert_eq!(l.operands.last().unwrap().class, TokenClass::Symbol);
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
