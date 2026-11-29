//! x64: which readers of a call's `rax` take more than its low dword
//! (`CallerSite::ret_full`, the only evidence that confirms eight bytes):
//! not one reading a byte inside the dword (`test ah, 1`), not a value
//! nothing takes (`mov r8, rax` for a call), and through a φ as wide as the
//! φ's readers take it, whatever operation fed it.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, HighHalf, Return, ReturnHints, ValueKind, analyze_frame,
    caller_site, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = common::ORIGIN + 0x1000;

type Shape = Option<(ValueKind, u16, Confidence)>;

fn shape(r: Option<Return>) -> Shape {
    r.map(|r| (r.kind, r.size, r.confidence))
}

fn site(ssa: &SsaFunc) -> CallerSite {
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let at = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).unwrap().addr;
    caller_site(ssa, &frame, &abi, at).expect("site")
}

fn sig_with(ssa: &SsaFunc, callers: &[CallerSite]) -> Shape {
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let hints = ReturnHints { demand: Demand::Read, ..Default::default() };
    shape(infer_signature_with(ssa, &frame, &abi, &[], callers, &hints, budget()).value.ret)
}

/// `sub rsp, 28h; call g; <body>; xor eax, eax; add rsp, 28h; ret`.
fn caller(body: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> CallerSite {
    site(&build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        body(a)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    }))
}

/// Read, and no evidence of eight bytes.
fn dword(s: &CallerSite) {
    assert_eq!(s.ret_lo, HighHalf::Read, "{s:?}");
    assert!(!s.ret_full && s.ret_dword, "{s:?}");
}

/// Read, and no evidence of any width: what takes the value is not seen.
fn unseen(s: &CallerSite) {
    assert_eq!(s.ret_lo, HighHalf::Read, "{s:?}");
    assert!(!s.ret_full && !s.ret_dword, "{s:?}");
}

/// `int f(int *p) { return *p; }`: `mov eax, [rcx]; ret`.
fn word_callee() -> SsaFunc {
    build(64, |a| {
        a.mov(eax, dword_ptr(rcx))?;
        a.ret()
    })
}

/// An `int` computed in 64-bit registers and left whole in `rax`
/// (`lua_gettop`).
fn wide_callee() -> SsaFunc {
    build(64, |a| {
        a.mov(rax, qword_ptr(rcx + 0x10))?;
        a.sub(rax, qword_ptr(rcx + 0x18))?;
        a.sar(rax, 4)?;
        a.ret()
    })
}

#[test]
fn x64_a_read_of_ah_is_inside_the_low_dword() {
    // review a84fc72a #5: clang's `f(p) & 0x100` is `test ah, 1`, `(f(p) >>
    // 8) & 0xff` is `movzx ecx, ah` — `SubPiece(rax, 1):1`, bits 8..15. It
    // counted as all of `rax` read: `Int:8 Confirmed` for an `int`.
    let test_ah = caller(|a| {
        let mut skip = a.create_label();
        a.test(ah, 1)?;
        a.je(skip)?;
        a.mov(dword_ptr(rbx), 1)?;
        a.set_label(&mut skip)
    });
    dword(&test_ah);
    let movzx_ah = caller(|a| {
        a.movzx(ecx, ah)?;
        a.mov(dword_ptr(rbx), ecx)
    });
    dword(&movzx_ah);
    let word = Some((ValueKind::Int, 4, Confidence::Confirmed));
    assert_eq!(sig_with(&word_callee(), &[test_ah, movzx_ah]), word);
    // The high dword (`shr rax, 32`) is beyond it.
    let high = caller(|a| {
        a.shr(rax, 32)?;
        a.mov(dword_ptr(rbx), eax)
    });
    assert!(high.ret_full, "{high:?}");
}

#[test]
fn x64_a_phi_is_as_wide_as_its_readers_take_it() {
    // review a84fc72a #4: `lea rbx, [rax+1]` (a 64-bit add) into a φ beside
    // `mov ebx, 7`, the φ stored by `mov [rsi], ebx`: four bytes, as `rax`
    // straight into the φ (was `ret_full`, `Int:8 Confirmed`).
    let through = |op: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        caller(move |a| {
            let mut l = a.create_label();
            op(a)?;
            a.test(ecx, ecx)?;
            a.je(l)?;
            a.mov(ebx, 7)?;
            a.set_label(&mut l)?;
            a.mov(dword_ptr(rsi), ebx)
        })
    };
    let lea = through(|a| a.lea(rbx, qword_ptr(rax + 1)));
    dword(&lea);
    let copy = through(|a| a.mov(rbx, rax));
    dword(&copy);
    let word = Some((ValueKind::Int, 4, Confidence::Confirmed));
    assert_eq!(sig_with(&word_callee(), &[lea, copy]), word);
    // The φ stored whole (`mov [rsi], rbx`) reads all of `rax`.
    let stored = caller(|a| {
        let mut l = a.create_label();
        a.lea(rbx, qword_ptr(rax + 1))?;
        a.test(ecx, ecx)?;
        a.je(l)?;
        a.mov(ebx, 7)?;
        a.set_label(&mut l)?;
        a.mov(qword_ptr(rsi), rbx)
    });
    assert!(stored.ret_full, "{stored:?}");
    // An operation absorbing its operand (`or rax, -1`) passes nothing on:
    // `add rax, 1; or rax, -1; mov [rbx], rax` reads nothing of `rax` whole.
    let absorbed = caller(|a| {
        a.add(rax, 1)?;
        a.or(rax, -1)?;
        a.mov(qword_ptr(rbx), rax)
    });
    dword(&absorbed);
}

#[test]
fn x64_a_copy_nothing_takes_is_no_evidence_of_eight_bytes() {
    // review a84fc72a #8: `mov r8, rax; .. call h` hands all of `rax` on to
    // a call, which takes no register input in SSA; Win64 leaves a 32-bit
    // argument's upper half undefined. No `ret_full`: an own 64-bit `int`
    // stays a guess (was `Int:8 Confirmed`). Nor `ret_dword`: a 64-bit
    // argument takes all of it, so an own word is no more than a guess
    // either (review 3c504270 #2: was `Int:4 Confirmed`).
    let passer = caller(|a| {
        a.mov(r8, rax)?;
        a.mov(edx, 1)?;
        a.mov(rcx, rbx)?;
        a.call(G + 0x100)
    });
    unseen(&passer);
    let guess = Some((ValueKind::Int, 8, Confidence::Hypothesis));
    assert_eq!(sig_with(&wide_callee(), std::slice::from_ref(&passer)), guess);
    let word = Some((ValueKind::Int, 4, Confidence::Hypothesis));
    assert_eq!(sig_with(&word_callee(), std::slice::from_ref(&passer)), word);
    // A 64-bit operation whose value nothing takes (`lea r8, [rax+8]`) no
    // more.
    let dead = caller(|a| {
        a.lea(r8, qword_ptr(rax + 8))?;
        a.call(G + 0x100)
    });
    unseen(&dead);
    // A reader of the low dword beside it: four bytes still not proven.
    let low = caller(|a| a.mov(dword_ptr(rbx), eax));
    dword(&low);
    assert_eq!(sig_with(&word_callee(), &[passer.clone(), low.clone()]), word);
    let sure = Some((ValueKind::Int, 4, Confidence::Confirmed));
    assert_eq!(sig_with(&word_callee(), std::slice::from_ref(&low)), sure);
    // A reader of all of `rax` confirms the eight bytes.
    let whole = caller(|a| a.mov(qword_ptr(rbx), rax));
    assert!(whole.ret_full, "{whole:?}");
    let eight = Some((ValueKind::Int, 8, Confidence::Confirmed));
    assert_eq!(sig_with(&wide_callee(), &[passer, whole]), eight);
}
