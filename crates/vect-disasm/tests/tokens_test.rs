//! Токены декодера: `Decoded::tokens` — проекция `FormatterTextKind` iced
//! на `TokKind`; их конкатенация — ровно `Decoded::text`, чтобы ни один
//! старый потребитель текста не заметил разницы.

use iced_x86::code_asm::*;
use vect_disasm::{Disassembler, Tok, TokKind};

const ORIGIN: u64 = 0x1_4000_1000;

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("64-bit assembler");
    f(&mut a).expect("assembles");
    a.assemble(ORIGIN).expect("encodes")
}

fn joined(tokens: &[Tok]) -> String {
    tokens.iter().map(|t| t.text.as_str()).collect()
}

fn kinds(tokens: &[Tok]) -> Vec<(TokKind, &str)> {
    tokens.iter().map(|t| (t.kind, t.text.as_str())).collect()
}

#[test]
fn the_tokens_concatenate_to_the_text_of_every_instruction() {
    let dis = Disassembler::new(64).expect("valid bitness");
    let samples: Vec<Vec<u8>> = vec![
        assemble(|a| a.mov(rcx, qword_ptr(rsi + 8))),
        assemble(|a| a.push(rbp)),
        // lea rax,[rip+1234h] — code_asm не знает `rip`, байты вручную.
        vec![0x48, 0x8D, 0x05, 0x34, 0x12, 0x00, 0x00],
        assemble(|a| a.rep().movsb()),
        assemble(|a| a.vaddps(zmm0, zmm1, zmm2)),
        assemble(|a| a.mov(qword_ptr(rsp + 0x28), rax)),
        assemble(|a| a.ret()),
        vec![0xFF, 0xFF],
        vec![],
    ];
    for code in samples {
        let d = dis.decode_at(&code, ORIGIN);
        assert_eq!(joined(&d.tokens), d.text, "{code:02X?}");
        assert!(!d.tokens.is_empty(), "{code:02X?}: at least one token");
    }
}

#[test]
fn mov_rcx_from_memory_is_tokenized_the_way_iced_emits_it() {
    let dis = Disassembler::new(64).expect("valid bitness");
    let d = dis.decode_at(&assemble(|a| a.mov(rcx, qword_ptr(rsi + 8))), ORIGIN);
    assert_eq!(d.text, "mov rcx,[rsi+8]");
    assert_eq!(
        kinds(&d.tokens),
        vec![
            (TokKind::Mnemonic, "mov"),
            (TokKind::Text, " "),
            (TokKind::Register, "rcx"),
            (TokKind::Punct, ","),
            (TokKind::Punct, "["),
            (TokKind::Register, "rsi"),
            (TokKind::Operator, "+"),
            (TokKind::Number, "8"),
            (TokKind::Punct, "]"),
        ]
    );
}

#[test]
fn a_call_target_is_a_function_address_token_and_a_jump_target_a_label_address() {
    let dis = Disassembler::new(64).expect("valid bitness");
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("call");
    a.jz(callee).expect("jz");
    a.set_label(&mut callee).expect("label");
    a.ret().expect("ret");
    let code = a.assemble(ORIGIN).expect("encodes");

    let call = dis.decode_at(&code, ORIGIN);
    let target = call.target.expect("direct call has a target");
    let addr_tok = call
        .tokens
        .iter()
        .find(|t| t.kind == TokKind::FunctionAddress)
        .expect("call operand is a FunctionAddress token");
    assert_eq!(addr_tok.text, format!("{target:016X}h"));
    assert_eq!(kinds(&call.tokens)[0], (TokKind::Mnemonic, "call"));

    let jz = dis.decode_at(&code[usize::from(call.len)..], ORIGIN + u64::from(call.len));
    let jz_target = jz.target.expect("jz has a target");
    assert_eq!(jz_target, target);
    let label_tok = jz
        .tokens
        .iter()
        .find(|t| t.kind == TokKind::LabelAddress)
        .expect("jz operand is a LabelAddress token");
    assert_eq!(label_tok.text, format!("{target:016X}h"));
    assert!(
        jz.tokens.iter().any(|t| t.kind == TokKind::Keyword && t.text == "short"),
        "jz short: {:?}",
        kinds(&jz.tokens)
    );
}

#[test]
fn a_rep_prefix_is_a_prefix_token() {
    let dis = Disassembler::new(64).expect("valid bitness");
    let d = dis.decode_at(&assemble(|a| a.rep().movsb()), ORIGIN);
    assert_eq!(d.tokens[0].kind, TokKind::Prefix, "{:?}", kinds(&d.tokens));
    assert_eq!(d.tokens[0].text, "rep");
}

#[test]
fn undecodable_bytes_are_a_single_text_token() {
    let dis = Disassembler::new(64).expect("valid bitness");
    let bad = dis.decode_at(&[0xFF, 0xFF], ORIGIN);
    assert_eq!(kinds(&bad.tokens), vec![(TokKind::Text, "(bad)")]);
    let none = dis.decode_at(&[], ORIGIN);
    assert_eq!(kinds(&none.tokens), vec![(TokKind::Text, "(no bytes)")]);
}
