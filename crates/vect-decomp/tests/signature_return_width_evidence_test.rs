//! Where the width of an integer return comes from beyond its own leaves:
//! callers that read only the low byte (`bool`), a tail into a target
//! without an integer return skipping like a call leaf, and widths that
//! rest on a guess — a callee's guessed return, a call nobody proved to
//! keep or clobber `eax` — staying a `Hypothesis` only where they decide.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, HighHalf, ReadWidth, Return, ReturnHints, Signature,
    ValueKind, analyze_frame, caller_site, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = common::ORIGIN + 0x1000;
const H: u64 = common::ORIGIN + 0x1100;
const G32: u64 = ORIGIN32 + 0x1000;

fn calls(ssa: &SsaFunc) -> Vec<u64> {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .collect()
}

fn site(ssa: &SsaFunc, bits: u32) -> CallerSite {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    caller_site(ssa, &frame, &abi, calls(ssa)[0]).expect("site")
}

fn sig(bits: u32, ret: Option<Return>, confidence: Confidence) -> Signature {
    let mut s = Signature::bottom(&Abi::for_bits(bits));
    s.confidence = confidence;
    s.ret = ret;
    s
}

fn int(size: u16, confidence: Confidence) -> Option<Return> {
    Some(Return { kind: ValueKind::Int, size, confidence })
}

fn shape(r: Option<Return>) -> Option<(ValueKind, u16, Confidence)> {
    r.map(|r| (r.kind, r.size, r.confidence))
}

fn ret_with(
    bits: u32,
    ssa: &SsaFunc,
    callees: &[(u64, &Signature)],
    callers: &[CallerSite],
    hints: &ReturnHints,
) -> Option<Return> {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    infer_signature_with(ssa, &frame, &abi, callees, callers, hints, budget()).value.ret
}

/// The result needed, a reader of the low dword seen behind the callers
/// (x64: no reader seen proves no width).
fn read() -> ReturnHints {
    ReturnHints { demand: Demand::Read, read_width: ReadWidth::Dword, ..Default::default() }
}

/// [`read`], with the callers given every call of the function.
fn complete() -> ReturnHints {
    ReturnHints { callers_complete: true, ..read() }
}

/// A caller of `G`: `if (g()) *p = 1; return 0;` with the result tested
/// by `test al, al` (`byte`) or `test eax, eax`.
fn tester(bits: u32, byte: bool) -> SsaFunc {
    build(bits, |a| {
        let mut skip = a.create_label();
        if bits == 64 {
            a.sub(rsp, 0x28)?;
            a.call(G)?;
        } else {
            a.call(G32)?;
        }
        if byte {
            a.test(al, al)?;
        } else {
            a.test(eax, eax)?;
        }
        a.je(skip)?;
        if bits == 64 {
            a.mov(dword_ptr(rbx), 1)?;
        } else {
            a.mov(dword_ptr(ebx), 1)?;
        }
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        if bits == 64 {
            a.add(rsp, 0x28)?;
        }
        a.ret()
    })
}

/// MSVC's `bool f(int a, int b) { return a != b; }`.
fn not_equal(bits: u32) -> SsaFunc {
    build(bits, |a| {
        a.xor(eax, eax)?;
        a.cmp(ecx, edx)?;
        a.setne(al)?;
        a.ret()
    })
}

#[test]
fn callers_reading_only_the_low_byte_make_a_bool() {
    for bits in [64, 32] {
        let byte = site(&tester(bits, true), bits);
        let dword = site(&tester(bits, false), bits);
        assert_eq!((byte.ret_lo, byte.ret_byte), (HighHalf::Read, true), "{bits}");
        assert_eq!((dword.ret_lo, dword.ret_byte), (HighHalf::Read, false), "{bits}");
        let f = not_equal(bits);
        let r = ret_with(bits, &f, &[], std::slice::from_ref(&byte), &complete());
        assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Confirmed)), "{bits} byte");
        let r = ret_with(bits, &f, &[], std::slice::from_ref(&dword), &complete());
        assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)), "{bits} dword");
        // One caller reading the whole register decides for the register.
        let r = ret_with(bits, &f, &[], &[byte.clone(), dword], &complete());
        assert_eq!(r.map(|r| r.size), Some(4), "{bits} mixed");
        // A caller handing the result on: its own width is not known here.
        let mut fwd = byte.clone();
        fwd.ret_lo = HighHalf::Forwarded;
        fwd.ret_byte = false;
        let r = ret_with(bits, &f, &[], &[byte.clone(), fwd], &complete());
        assert_eq!(r.map(|r| r.size), Some(4), "{bits} forwarded");
        // Callers not known to be every call (an address taken, a jump onto
        // the entry, callers past the cap): an unseen one may read `eax`.
        let r = ret_with(bits, &f, &[], std::slice::from_ref(&byte), &read());
        assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)), "{bits} unseen");
    }
    // `movzx ecx, al` and `mov [m], al` read a byte too; the result also
    // returned whole by the caller does not.
    let movzx = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.movzx(ecx, al)?;
        a.mov(byte_ptr(rbx), al)?;
        a.mov(dword_ptr(rbx + 4), ecx)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    assert!(site(&movzx, 64).ret_byte);
    let returned = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.mov(byte_ptr(rbx), al)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let s = site(&returned, 64);
    assert_eq!((s.ret_lo, s.ret_byte), (HighHalf::Read, false));
}

/// `return c ? <zero> : g();` with `g` reached by a tail (`jmp G`) or by a
/// call; the zero's path leaves through a tail into `H`, whose signature is
/// not known, so both exits are tails in the first form.
fn zero_beside(tail: bool) -> SsaFunc {
    build(64, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        if tail {
            a.test(ecx, ecx)?;
            a.je(other)?;
            a.xor(eax, eax)?;
            a.jmp(H)?;
            a.set_label(&mut other)?;
            a.jmp(G)
        } else {
            a.sub(rsp, 0x28)?;
            a.test(ecx, ecx)?;
            a.je(other)?;
            a.xor(eax, eax)?;
            a.jmp(exit)?;
            a.set_label(&mut other)?;
            a.call(G)?;
            a.set_label(&mut exit)?;
            a.add(rsp, 0x28)?;
            a.ret()
        }
    })
}

#[test]
fn a_tail_into_a_target_without_an_integer_skips_as_a_call_leaf() {
    let abi = Abi::for_bits(64);
    let tail = zero_beside(true);
    let frame = analyze_frame(&tail, &abi, budget()).value;
    let targets = vect_decomp::tail_targets(&tail, &frame);
    let at_g = targets.iter().find(|&&(_, t)| t == G).expect("tail to g").0;
    let at_h = targets.iter().find(|&&(_, t)| t == H).expect("tail to h").0;
    let call = zero_beside(false);
    let at_call = calls(&call)[0];
    let unknown = Signature::bottom(&abi);
    let void = sig(64, None, Confidence::Hypothesis);
    let float = sig(
        64,
        Some(Return { kind: ValueKind::Float, size: 8, confidence: Confidence::Hypothesis }),
        Confidence::Hypothesis,
    );
    for (name, g) in [("void", &void), ("float", &float)] {
        let by_tail = ret_with(64, &tail, &[(at_g, g), (at_h, &unknown)], &[], &read());
        let by_call = ret_with(64, &call, &[(at_call, g)], &[], &read());
        // The lone zero is as likely `NULL`: a full register both ways.
        assert_eq!(by_tail.map(|r| r.size), Some(8), "{name} tail");
        assert_eq!(by_call.map(|r| r.size), Some(8), "{name} call");
    }
}

/// `return c ? g() : <leaf>;` with `g` a callee of signature `g`.
fn beside_call(leaf: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    build(64, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        a.sub(rsp, 0x28)?;
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.call(G)?;
        a.jmp(exit)?;
        a.set_label(&mut other)?;
        leaf(a)?;
        a.set_label(&mut exit)?;
        a.add(rsp, 0x28)?;
        a.ret()
    })
}

#[test]
fn a_guessed_width_is_a_hypothesis_only_where_it_decides() {
    let guess = sig(64, int(4, Confidence::Hypothesis), Confidence::Hypothesis);
    // An own `int` beside the guessed `Int:4`: the own leaf gives the same
    // width, the guess decides nothing.
    let dword = beside_call(|a| a.mov(eax, dword_ptr(rdx)));
    let at = calls(&dword)[0];
    let r = ret_with(64, &dword, &[(at, &guess)], &[], &read());
    assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)));
    // An own byte, or a lone zero, beside it: the guess decides the width.
    let byte = beside_call(|a| a.mov(al, byte_ptr(rdx)));
    let zero = beside_call(|a| a.xor(eax, eax));
    for (name, ssa) in [("byte", &byte), ("zero", &zero)] {
        let at = calls(ssa)[0];
        let r = ret_with(64, ssa, &[(at, &guess)], &[], &read());
        assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Hypothesis)), "{name}");
    }
}

#[test]
fn a_call_not_proven_to_keep_eax_gives_a_guessed_full_register() {
    let void = sig(64, None, Confidence::Hypothesis);
    // `return g();` through a call nobody proved to keep or clobber `rax`:
    // the value there is the one before the call or a clobber of a width
    // not known — a full register, but no confirmed one.
    let alone = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let at = calls(&alone)[0];
    let hints = ReturnHints { unproven: vec![at], ..read() };
    let r = ret_with(64, &alone, &[(at, &void)], &[], &hints);
    assert_eq!(shape(r), Some((ValueKind::Int, 8, Confidence::Hypothesis)));
    // Beside an own `int`, the guess still decides (8 > 4).
    let dword = beside_call(|a| a.mov(eax, dword_ptr(rdx)));
    let at = calls(&dword)[0];
    let hints = ReturnHints { unproven: vec![at], ..read() };
    let r = ret_with(64, &dword, &[(at, &void)], &[], &hints);
    assert_eq!(shape(r), Some((ValueKind::Int, 8, Confidence::Hypothesis)));
    // Beside an own pointer, the own leaf gives the width: confirmed by a
    // reader of all of `rax`, a guess the readers of the low dword alone
    // met.
    let qword = beside_call(|a| a.mov(rax, qword_ptr(rdx)));
    let at = calls(&qword)[0];
    let hints = ReturnHints { unproven: vec![at], ..read() };
    let r = ret_with(64, &qword, &[(at, &void)], &[], &hints);
    assert_eq!(shape(r), Some((ValueKind::Int, 8, Confidence::Hypothesis)));
    let hints = ReturnHints { read_width: ReadWidth::Full, ..hints };
    let r = ret_with(64, &qword, &[(at, &void)], &[], &hints);
    assert_eq!(shape(r), Some((ValueKind::Int, 8, Confidence::Confirmed)));
}

/// A function of `bits` whose only leaf is `leaf`.
fn own(bits: u32, leaf: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    build(bits, |a| {
        leaf(a)?;
        a.ret()
    })
}

#[test]
fn byte_reading_callers_narrow_only_own_evidence_that_fits_a_byte() {
    for bits in [64, 32] {
        let byte = site(&tester(bits, true), bits);
        let callers = std::slice::from_ref(&byte);
        // A caller masking an `int` (`if (f() & 4)` is `test al, 4`) reads a
        // byte too: an own four-byte load keeps its width.
        let load = if bits == 64 {
            own(bits, |a| a.mov(eax, dword_ptr(rcx + 8)))
        } else {
            own(bits, |a| a.mov(eax, dword_ptr(ecx + 8)))
        };
        let r = ret_with(bits, &load, &[], callers, &complete());
        assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)), "{bits} load");
        // A zero-extended byte is a byte.
        let movzx = if bits == 64 {
            own(bits, |a| a.movzx(eax, byte_ptr(rcx)))
        } else {
            own(bits, |a| a.movzx(eax, byte_ptr(ecx)))
        };
        let r = ret_with(bits, &movzx, &[], callers, &complete());
        assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Confirmed)), "{bits} movzx");
    }
}

/// `return g();` with `g` at `G`.
fn forward() -> SsaFunc {
    build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.add(rsp, 0x28)?;
        a.ret()
    })
}

#[test]
fn a_byte_the_callers_read_confirms_no_guess() {
    let byte = site(&tester(64, true), 64);
    let callers = std::slice::from_ref(&byte);
    let ssa = forward();
    let at = calls(&ssa)[0];
    // `g` only guessed `Int:1`: alone it is a guessed width; every caller
    // reading only `al` confirms nothing of it — a caller masking an `int`
    // (`test al, 4`) reads `al` as well, and a guess (its own value not
    // known to fit a byte, `ret_byte_fit`) is no evidence of a byte.
    let guess = sig(64, int(1, Confidence::Hypothesis), Confidence::Hypothesis);
    let r = ret_with(64, &ssa, &[(at, &guess)], &[], &read());
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Hypothesis)));
    let r = ret_with(64, &ssa, &[(at, &guess)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Hypothesis)));
    // A guessed byte whose own value fits one: a `Hypothesis` proves no byte
    // either (review 3c504270; was `Confirmed`) — a confirmed one does.
    let mut fitting = guess.clone();
    fitting.ret_byte_fit = true;
    let r = ret_with(64, &ssa, &[(at, &fitting)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Hypothesis)));
    let mut sure = sig(64, int(4, Confidence::Confirmed), Confidence::Confirmed);
    sure.ret_byte_fit = true;
    let r = ret_with(64, &ssa, &[(at, &sure)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Confirmed)));
    // A callee not known: no evidence of a byte either — the register, of
    // a width nobody knows: a guess, as a call not proven to keep `rax`.
    let r = ret_with(64, &ssa, &[], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 8, Confidence::Hypothesis)));
    // A callee confirmed `Int:4` is.
    let sure = sig(64, int(4, Confidence::Confirmed), Confidence::Confirmed);
    let r = ret_with(64, &ssa, &[(at, &sure)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)));
    // The same through a tail (`jmp g`).
    let tail = build(64, |a| a.jmp(G));
    let frame = analyze_frame(&tail, &Abi::for_bits(64), budget()).value;
    let at = vect_decomp::tail_targets(&tail, &frame)[0].0;
    let r = ret_with(64, &tail, &[(at, &guess)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Hypothesis)), "tail guess");
    let r = ret_with(64, &tail, &[(at, &fitting)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Hypothesis)), "tail fitting");
    let r = ret_with(64, &tail, &[(at, &sure)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)), "tail sure");
}

#[test]
fn a_read_through_a_phi_or_of_edx_is_no_byte_read() {
    // `r = g(); if (c) r = 1; if ((char)r) ..`: the call's `eax` reaches
    // `test al, al` through a phi, whose reader is not followed - wide.
    let phi = build(64, |a| {
        let (mut join, mut skip) = (a.create_label(), a.create_label());
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.test(ebx, ebx)?;
        a.je(join)?;
        a.mov(eax, 1)?;
        a.set_label(&mut join)?;
        a.test(al, al)?;
        a.je(skip)?;
        a.mov(dword_ptr(rbx), 1)?;
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let s = site(&phi, 64);
    assert_eq!((s.ret_lo, s.ret_byte), (HighHalf::Read, false));
    // x86: a caller reading `edx` as well reads an `edx:eax` result, however
    // it reads `eax`.
    let hi = build(32, |a| {
        let mut skip = a.create_label();
        a.call(G32)?;
        a.test(al, al)?;
        a.je(skip)?;
        a.mov(dword_ptr(ebx), edx)?;
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let s = site(&hi, 32);
    assert_eq!((s.ret_lo, s.ret_byte, s.ret_hi), (HighHalf::Read, true, HighHalf::Read));
    // The callee writes `edx` (here a value it compares, no high half of
    // its own): the reader's `edx` is the high half.
    let writes = build(32, |a| {
        a.xor(eax, eax)?;
        a.mov(edx, dword_ptr(ecx + 8))?;
        a.cmp(ecx, edx)?;
        a.setne(al)?;
        a.ret()
    });
    let r = ret_with(32, &writes, &[], std::slice::from_ref(&s), &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 8, Confidence::Confirmed)));
    // A callee keeping `edx` (`cmp ecx, edx` reads it as a fastcall
    // argument): the reader may read its own `edx`, kept across the call,
    // or the high half passed through (`__int64 __fastcall f(int a, int b)
    // { return ((__int64)b << 32) | (a != b); }` is the same code). The byte
    // read decides the width, a guess (review a84fc72a #9: was `Int:1
    // Confirmed`).
    let r = ret_with(32, &not_equal(32), &[], std::slice::from_ref(&s), &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Hypothesis)));
}
