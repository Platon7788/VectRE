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
        frame: &BTreeMap::new(),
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
    let inside = NameCtx {
        names: &names,
        sections: &text,
        funcs: &[],
        labels: &labels,
        data: None,
        frame: &BTreeMap::new(),
    };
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
        frame: &BTreeMap::new(),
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
        frame: &BTreeMap::new(),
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
        frame: &BTreeMap::new(),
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
        frame: &BTreeMap::new(),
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
        frame: &BTreeMap::new(),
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

/// LST-3: у x86 с базой `0x400000` адрес — шесть hex-цифр; правило ширины
/// его не видело. Адрес, который декодер знает за инструкцией (операнд
/// памяти, значение ширины адреса), внутри секции — ссылка; короткое
/// число — число.
#[test]
fn a_short_address_the_decoder_knows_is_a_reference_in_a_low_base_image() {
    let dis = Disassembler::new(32).unwrap();
    let names = BTreeMap::new();
    let low =
        [DocSection { name: ".text".into(), start: 0x40_1000, end: 0x40_5000, executable: true }];
    let labels = std::collections::BTreeSet::new();
    let ctx = NameCtx {
        names: &names,
        sections: &low,
        funcs: &[],
        labels: &labels,
        data: None,
        frame: &BTreeMap::new(),
    };
    let link = |code: &[u8]| {
        let d = dis.decode_at(code, 0x40_1000);
        let l = instruction(&d, code, ".text", &ctx);
        l.operands.iter().find_map(|t| t.link)
    };
    // mov eax,[404068h]
    assert_eq!(link(&[0xA1, 0x68, 0x40, 0x40, 0x00]), Some(LinkTarget::Address(0x40_4068)));
    // mov edx,[ecx*4+4030F8h]
    assert_eq!(
        link(&[0x8B, 0x14, 0x8D, 0xF8, 0x30, 0x40, 0x00]),
        Some(LinkTarget::Address(0x40_30F8))
    );
    // push 401480h
    assert_eq!(link(&[0x68, 0x80, 0x14, 0x40, 0x00]), Some(LinkTarget::Address(0x40_1480)));
    // LST-4: mov al,[eax+404068h] — начало таблицы, ссылка.
    assert_eq!(link(&[0x8A, 0x80, 0x68, 0x40, 0x40, 0x00]), Some(LinkTarget::Address(0x40_4068)));
    // push 3, mov eax,[ebx+8], mov eax,500000h (вне секций) — числа.
    assert_eq!(link(&[0x6A, 0x03]), None);
    assert_eq!(link(&[0x8B, 0x43, 0x08]), None);
    assert_eq!(link(&[0xB8, 0x00, 0x00, 0x50, 0x00]), None);
}
