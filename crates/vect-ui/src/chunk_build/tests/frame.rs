//! LST-2 на образце x86: имена кадра в операндах (`ebp`- и `esp`-кадр,
//! неизвестный SP — как есть), определения переменных под `proc`,
//! `CODE XREF` у метки и места вызова над функцией, `endp`.

use egui_listing::{LineKind, LinkTarget};

use super::*;
use crate::listing_look::ListingLook;

const F1: u64 = TEXT;
const F2: u64 = TEXT + 0x40;
const F3: u64 = TEXT + 0x60;

/// Три функции: `F1` — `ebp`-кадр с аргументами, локальной, переходом и
/// двумя вызовами; `F2` — `esp`-кадр (`sub esp, 10h`, `lea`); `F3` —
/// `and esp, -16`: смещение `esp` потеряно, `ebp` — известно.
fn frames_sample() -> std::path::PathBuf {
    let mut text = vec![0xCCu8; 0x1000];
    let f1: &[u8] = &[
        0x55, // push ebp
        0x8B, 0xEC, // mov ebp, esp
        0x83, 0xEC, 0x08, // sub esp, 8
        0x8B, 0x45, 0x08, // +06 mov eax, [ebp+8]
        0x89, 0x45, 0xFC, // +09 mov [ebp-4], eax
        0x8B, 0x4D, 0x0C, // +0C mov ecx, [ebp+0Ch]
        0x85, 0xC9, // +0F test ecx, ecx
        0x74, 0x0A, // +11 jz +1D
        0xE8, 0x28, 0x00, 0x00, 0x00, // +13 call F2
        0xE8, 0x43, 0x00, 0x00, 0x00, // +18 call F3
        0x8B, 0xE5, // +1D mov esp, ebp
        0x5D, // +1F pop ebp
        0xC3, // +20 ret
    ];
    let f2: &[u8] = &[
        0x83, 0xEC, 0x10, // sub esp, 10h
        0x8B, 0x44, 0x24, 0x14, // +03 mov eax, [esp+14h]
        0x89, 0x44, 0x24, 0x04, // +07 mov [esp+4], eax
        0x8D, 0x4C, 0x24, 0x08, // +0B lea ecx, [esp+8]
        0x89, 0x01, // +0F mov [ecx], eax
        0x83, 0xC4, 0x10, // +11 add esp, 10h
        0xC3, // +14 ret
    ];
    let f3: &[u8] = &[
        0x55, // push ebp
        0x8B, 0xEC, // mov ebp, esp
        0x83, 0xE4, 0xF0, // and esp, -16
        0x89, 0x4C, 0x24, 0x04, // +06 mov [esp+4], ecx
        0x8B, 0x45, 0x08, // +0A mov eax, [ebp+8]
        0x8B, 0xE5, // mov esp, ebp
        0x5D, // pop ebp
        0xC3, // ret
    ];
    text[..f1.len()].copy_from_slice(f1);
    text[0x40..0x40 + f2.len()].copy_from_slice(f2);
    text[0x60..0x60 + f3.len()].copy_from_slice(f3);
    write_sample("frames", pe32(&text, &[0u8; 0x10]))
}

/// Текст строки-определения или `endp`: операнды подряд.
fn operands(l: &Line) -> String {
    l.operands.iter().map(|t| t.text.as_str()).collect()
}

#[test]
fn ebp_and_esp_frames_name_their_operands_and_an_unknown_sp_stays_raw() {
    let path = frames_sample();
    let probe = ChunkProbe::open(&path);
    let funcs = probe.finish_discovery();
    assert_eq!(funcs, vec![F1, F2, F3], "{funcs:x?}");
    let (lines, _) = probe.chunk(TEXT);
    let insn = |a: u64| code_text(at(&lines, a, LineKind::Instruction));
    // `ebp`-кадр: имя вместо смещения (`ebp` = SP на входе − 4).
    assert_eq!(insn(F1 + 6), "mov eax,[ebp+arg_0]");
    assert_eq!(insn(F1 + 9), "mov [ebp+var_4],eax");
    assert_eq!(insn(F1 + 0xC), "mov ecx,[ebp+arg_4]");
    // `esp`-кадр: остаток до базы кадра перед именем, как у IDA.
    assert_eq!(insn(F2 + 3), "mov eax,[esp+10h+arg_0]");
    assert_eq!(insn(F2 + 7), "mov [esp+10h+var_C],eax");
    assert_eq!(insn(F2 + 0xB), "lea ecx,[esp+10h+var_8]");
    // `and esp, -16`: смещение `esp` не доказано — операнд как есть;
    // `ebp` известен и после выравнивания.
    assert_eq!(insn(F3 + 6), "mov [esp+4],ecx");
    assert_eq!(insn(F3 + 0xA), "mov eax,[ebp+arg_0]");
    // Имя — символ без ссылки (подсказка — операнд как в коде).
    let named = at(&lines, F1 + 6, LineKind::Instruction);
    let tok = named.operands.iter().find(|t| t.text == "arg_0").expect("the name token");
    assert_eq!((tok.class, tok.link, tok.symbol), (TokenClass::Symbol, None, None));

    // Определения переменных под `proc`, по возрастанию смещения.
    let hdr = lines
        .iter()
        .position(|l| l.kind == LineKind::FunctionHeader && l.address == Some(F1))
        .expect("the header of F1");
    let defs: Vec<String> =
        lines[hdr + 1..].iter().take_while(|l| l.kind == LineKind::Comment).map(operands).collect();
    assert_eq!(
        defs,
        ["var_4 = dword ptr -4", "arg_0 = dword ptr 8", "arg_4 = dword ptr 0Ch"],
        "IDA: the ebp frame's base is the saved ebp"
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn labels_and_function_starts_carry_linked_xrefs_and_functions_end_with_endp() {
    let path = frames_sample();
    let probe = ChunkProbe::open(&path);
    probe.finish_discovery();
    let (lines, _) = probe.chunk(TEXT);
    // Метка цели `jz`: `CODE XREF` в строке метки, ведёт к переходу.
    let label = at(&lines, F1 + 0x1D, LineKind::BlockLabel);
    assert_eq!(comment(label), "CODE XREF: sub_10001000+11\u{2191}j");
    let link = label.comment.as_ref().and_then(|c| c.link);
    assert_eq!(link, Some(LinkTarget::Address(F1 + 0x11)));
    // Над `F2` — место вызова, а не только вызывающая.
    let xref = lines
        .iter()
        .filter(|l| l.address == Some(F2) && l.kind == LineKind::Comment)
        .filter_map(|l| l.comment.as_ref())
        .find(|c| c.text.starts_with("CODE XREF"))
        .expect("CODE XREF over F2");
    assert_eq!(xref.text, "CODE XREF: sub_10001000+13\u{2191}p");
    assert_eq!(xref.link, Some(LinkTarget::Address(F1 + 0x13)));
    // `endp` и пустая строка — сразу за последней инструкцией каждой
    // функции, с её адресом.
    for (last, name) in [(F1 + 0x20, "sub_10001000"), (F2 + 0x14, "sub_10001040")] {
        let i = lines
            .iter()
            .position(|l| l.kind == LineKind::Instruction && l.address == Some(last))
            .expect("the last instruction");
        assert_eq!(lines[i + 1].kind, LineKind::Comment);
        assert_eq!(lines[i + 1].address, Some(last));
        assert_eq!(operands(&lines[i + 1]), format!("{name} endp"));
        assert_eq!(lines[i + 2].kind, LineKind::Blank);
    }
    assert_eq!(lines.iter().filter(|l| operands(l).ends_with(" endp")).count(), 3);
    let _ = std::fs::remove_file(path);
}

#[test]
fn the_setting_turns_frame_names_off_and_caps_the_xrefs() {
    let path = frames_sample();
    let probe = ChunkProbe::open(&path);
    probe.finish_discovery();
    let raw = ListingLook { frame_names: false, xref_cap: 1 };
    let (lines, _) = probe.chunk_look(TEXT, raw);
    let insn = |a: u64| code_text(at(&lines, a, LineKind::Instruction));
    assert_eq!(insn(F1 + 6), "mov eax,[ebp+8]");
    assert_eq!(insn(F2 + 3), "mov eax,[esp+14h]");
    let hdr = lines
        .iter()
        .position(|l| l.kind == LineKind::FunctionHeader && l.address == Some(F1))
        .expect("the header of F1");
    assert_eq!(lines[hdr + 1].kind, LineKind::Instruction, "no frame definitions");
    // Над `F1` вызовов нет; `CALL:` — предел 1 из двух, с ` ...`.
    let calls: Vec<&str> = lines
        .iter()
        .filter(|l| l.address == Some(F1) && l.kind == LineKind::Comment)
        .filter_map(|l| l.comment.as_ref().map(|c| c.text.as_str()))
        .filter(|t| t.starts_with("CALL:"))
        .collect();
    assert_eq!(calls, ["CALL:      sub_10001040 \u{2193}o ..."]);
    let _ = std::fs::remove_file(path);
}
