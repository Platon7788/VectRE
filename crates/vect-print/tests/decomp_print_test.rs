//! Формат `signature` и `frame` — по значениям, собранным руками.
//!
//! Печать проверяется здесь, а не на образе, по двум причинам: значение
//! можно собрать таким, чтобы в нём встретился каждый случай (гипотеза,
//! неизвестность, стековый параметр, индексированный слот, косвенный
//! вызов), и тест не зависит от того, какие файлы есть на машине. Что
//! CLI и MCP печатают эти же байты на настоящем образе, проверяет
//! `mirror_test` в `vect-mcp`.

use vect_decomp::abi::{RBX, RCX, RDX, xmm};
use vect_decomp::signature::{Confidence, Param, ParamLoc, Return, Signature, ValueKind};
use vect_decomp::{
    Abi, CallSite, Convention, Diagnostic, DiagnosticKind, Frame, Partial, Rel, Slot, SlotKind,
    StackArg,
};

fn a_signature() -> Signature {
    Signature {
        convention: Convention::Win64,
        convention_confidence: Confidence::Confirmed,
        params: vec![
            Param {
                index: 0,
                loc: ParamLoc::Reg(RCX),
                kind: ValueKind::Int,
                size: 8,
                confidence: Confidence::Confirmed,
            },
            Param {
                index: 1,
                loc: ParamLoc::Reg(RDX),
                kind: ValueKind::Int,
                size: 8,
                confidence: Confidence::Hypothesis,
            },
            Param {
                index: 2,
                loc: ParamLoc::Reg(xmm(2)),
                kind: ValueKind::Float,
                size: 8,
                confidence: Confidence::Confirmed,
            },
            Param {
                index: 3,
                loc: ParamLoc::Stack { offset: 40 },
                kind: ValueKind::Int,
                size: 4,
                confidence: Confidence::Hypothesis,
            },
        ],
        ret: Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Hypothesis }),
        purge: 0,
        preserved: vec![RBX],
        noreturn: false,
        out_params: Vec::new(),
        ret_byte_fit: false,
        ret_pending: false,
        ret_width_guessed: false,
        ret_proof: Vec::new(),
        confidence: Confidence::Hypothesis,
    }
}

#[test]
fn a_signature_prints_one_line_per_field_and_a_mark_per_uncertain_fact() {
    let abi = Abi::for_bits(64);
    let text =
        vect_print::signature("a.exe", 64, 0x1_4000_1000, &Partial::complete(a_signature()), &abi);
    assert_eq!(
        text,
        "a.exe: 64-bit, signature of 0x140001000 (hypothesis)\n\
         \x20 convention: win64\n\
         \x20 params: 4 (min arity 3, confirmed 2)\n\
         \x20   0: rcx int:8\n\
         \x20   1: rdx int:8 ?\n\
         \x20   2: xmm2 float:8\n\
         \x20   3: [rsp+40] int:4 ?\n\
         \x20 returns: int:4 ?\n\
         \x20 purge: 0\n\
         \x20 preserved: rbx\n\
         \x20 noreturn: no\n\
         \x20 diagnostics: none\n"
    );
}

#[test]
fn a_void_return_says_void_and_an_empty_preserved_list_says_none() {
    let abi = Abi::for_bits(32);
    let mut s = Signature::bottom(&abi);
    s.convention = Convention::Cdecl;
    s.convention_confidence = Confidence::Hypothesis;
    let text = vect_print::signature("a.exe", 32, 0x40_1000, &Partial::complete(s), &abi);
    assert!(text.contains("  convention: cdecl ?\n"), "{text}");
    assert!(text.contains("  returns: void\n"), "{text}");
    assert!(text.contains("  preserved: none\n"), "{text}");
    assert!(text.contains("  params: 0 (min arity 0, confirmed 0)\n"), "{text}");
}

#[test]
fn a_refusal_is_printed_as_a_diagnostic_and_not_swallowed() {
    let abi = Abi::for_bits(64);
    let s = Partial::partial(
        Signature::bottom(&abi),
        Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: 0x1_4000_1000,
            message: "функция поднята не целиком".to_owned(),
        },
    );
    let text = vect_print::signature("a.exe", 64, 0x1_4000_1000, &s, &abi);
    assert!(text.contains("  diagnostics: 1\n"), "{text}");
    assert!(text.contains("    Refusal @0x140001000: функция поднята не целиком\n"), "{text}");
}

fn a_frame() -> Frame {
    Frame {
        rel: Vec::new(),
        slots: vec![
            Slot {
                offset: -40,
                size: 4,
                kind: SlotKind::Local,
                reads: 1,
                writes: 1,
                indexed: true,
                maybe: false,
                reached: false,
            },
            Slot {
                offset: -8,
                size: 8,
                kind: SlotKind::Saved { reg: RBX },
                reads: 1,
                writes: 1,
                indexed: false,
                maybe: false,
                reached: false,
            },
            Slot {
                offset: 0,
                size: 8,
                kind: SlotKind::ReturnAddress,
                reads: 0,
                writes: 0,
                indexed: false,
                maybe: false,
                reached: false,
            },
            Slot {
                offset: 8,
                size: 8,
                kind: SlotKind::Home { index: 0 },
                reads: 1,
                writes: 1,
                indexed: false,
                maybe: false,
                reached: false,
            },
        ],
        calls: vec![CallSite {
            at: 0x1_4000_1020,
            sp: Some(-40),
            target: Some(0x1_4000_1100),
            stack_args: vec![StackArg { index: 4, size: 4 }],
            cleanup: 0,
            cleanup_args: 0,
            purge: 0,
        }],
        returns: vec![(0x1_4000_1031, Rel::Known(8))],
        tails: Vec::new(),
        purge: Some(0),
        balanced: true,
        realign: None,
        choices: Vec::new(),
        indexed: Vec::new(),
    }
}

#[test]
fn a_frame_prints_each_slot_with_its_span_kind_and_access_counts() {
    let abi = Abi::for_bits(64);
    let text = vect_print::frame("a.exe", 64, 0x1_4000_1000, &Partial::complete(a_frame()), &abi);
    assert_eq!(
        text,
        "a.exe: 64-bit, frame of 0x140001000 (balanced), purge 0\n\
         \x20 slots: 4\n\
         \x20   [-40,-36)    local              r1 w1 indexed\n\
         \x20   [-8,0)       saved rbx          r1 w1\n\
         \x20   [0,8)        return address     r0 w0\n\
         \x20   [8,16)       home 0             r1 w1\n\
         \x20 calls: 1\n\
         \x20   0x140001020 sp -40 -> 0x140001100 stack args [4:4] cleanup 0 purge 0\n\
         \x20 returns: 1\n\
         \x20   0x140001031 sp +8\n\
         \x20 tails: 0\n\
         \x20 diagnostics: none\n"
    );
}

#[test]
fn an_unbalanced_frame_says_so_and_an_unknown_exit_is_not_a_number() {
    let abi = Abi::for_bits(64);
    let mut f = a_frame();
    f.balanced = false;
    f.purge = None;
    f.returns = vec![(0x1_4000_1031, Rel::Lost)];
    f.tails = vec![(0x1_4000_1040, Rel::Known(0))];
    f.calls[0].sp = None;
    f.calls[0].target = None;
    let text = vect_print::frame("a.exe", 64, 0x1_4000_1000, &Partial::complete(f), &abi);
    assert!(text.starts_with("a.exe: 64-bit, frame of 0x140001000 (unbalanced), purge unknown\n"));
    assert!(text.contains("    0x140001031 sp lost\n"), "{text}");
    assert!(text.contains("  tails: 1\n    0x140001040 sp +0\n"), "{text}");
    assert!(text.contains("0x140001020 sp ? -> indirect"), "{text}");
}
