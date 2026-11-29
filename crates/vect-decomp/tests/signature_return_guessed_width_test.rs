//! A guessed return width one level up and beyond: a callee's width it
//! only guessed (`Signature::ret_width_guessed`: an indirect call's full
//! register, the fixpoint's bottom) stays a guess to every caller handing
//! it on, by a call or a tail, whatever that caller's readers — while a
//! `Hypothesis` that only lacks a reader keeps its sure width; and an
//! import's declared result (`ReturnHints::declared`) is a known callee.
//! x86 and x64.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, Return, ReturnHints, Signature, ValueKind, analyze_frame,
    caller_site, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = common::ORIGIN + 0x1000;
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

fn shape(r: Option<Return>) -> Option<(ValueKind, u16, Confidence)> {
    r.map(|r| (r.kind, r.size, r.confidence))
}

fn sig_with(
    bits: u32,
    ssa: &SsaFunc,
    callees: &[(u64, &Signature)],
    callers: &[CallerSite],
    hints: &ReturnHints,
) -> Signature {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    infer_signature_with(ssa, &frame, &abi, callees, callers, hints, budget()).value
}

/// The callers given every call of the function, the result needed.
fn complete() -> ReturnHints {
    ReturnHints { demand: Demand::Read, callers_complete: true, ..Default::default() }
}

/// A caller of `G`/`G32` reading `eax` by `op`: `if (g() <op>) *p = 1;
/// return 0;`.
fn reader(bits: u32, op: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    build(bits, |a| {
        let mut skip = a.create_label();
        if bits == 64 {
            a.sub(rsp, 0x28)?;
            a.call(G)?;
        } else {
            a.call(G32)?;
        }
        op(a)?;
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

/// `int g(S *s) { return s->vt->get(s); }`: the result of a call nobody
/// knows.
fn indirect(bits: u32) -> SsaFunc {
    build(bits, |a| {
        if bits == 64 {
            a.sub(rsp, 0x28)?;
            a.mov(rax, qword_ptr(rcx))?;
            a.call(qword_ptr(rax))?;
            a.add(rsp, 0x28)?;
        } else {
            a.mov(eax, dword_ptr(ecx))?;
            a.push(ecx)?;
            a.call(dword_ptr(eax))?;
            a.add(esp, 4)?;
        }
        a.ret()
    })
}

/// `int h(S *s) { return g(s); }` with `g` at `G`/`G32`: by a call (`-Od`
/// shape) or by a tail alone (`mov rcx, [rcx+8]; jmp g` — no whole-body
/// jump). The address of the call or jump with it.
fn forwarder(bits: u32, tail: bool) -> (SsaFunc, u64) {
    let ssa = build(bits, |a| match (bits, tail) {
        (64, false) => {
            a.sub(rsp, 0x28)?;
            a.call(G)?;
            a.add(rsp, 0x28)?;
            a.ret()
        }
        (64, true) => {
            a.mov(rcx, qword_ptr(rcx + 8))?;
            a.jmp(G)
        }
        (_, false) => {
            a.call(G32)?;
            a.ret()
        }
        (_, true) => {
            a.mov(ecx, dword_ptr(ecx + 4))?;
            a.jmp(G32)
        }
    });
    let at = if tail {
        let frame = analyze_frame(&ssa, &Abi::for_bits(bits), budget()).value;
        vect_decomp::tail_targets(&ssa, &frame)[0].0
    } else {
        calls(&ssa)[0]
    };
    (ssa, at)
}

#[test]
fn a_guessed_width_stays_a_guess_to_every_caller_handing_it_on() {
    // `g` forwards an indirect call's result: an `Int:ptr` whose width is a
    // guess, read by `cmp eax, 1000`. `h: return g(s);` and `h2: return
    // h(s);` with the same reader: each a guess too — counted as a sure
    // width, x64 `h` was `Int:8 Confirmed` for a source `int`, one level
    // above the guess (x86 `Int:4 Confirmed`).
    for bits in [64, 32] {
        let ptr = Abi::for_bits(bits).ptr;
        let cmp = [site(&reader(bits, |a| a.cmp(eax, 1000)), bits)];
        let g = sig_with(bits, &indirect(bits), &[], &cmp, &complete());
        let guess = Some((ValueKind::Int, ptr, Confidence::Hypothesis));
        assert_eq!(shape(g.ret), guess, "{bits}: g");
        assert!(g.ret_width_guessed, "{bits}: {g:?}");
        for tail in [false, true] {
            let tag = format!("{bits} tail {tail}");
            let (h, at) = forwarder(bits, tail);
            let h_sig = sig_with(bits, &h, &[(at, &g)], &cmp, &complete());
            assert_eq!(shape(h_sig.ret), guess, "{tag}: h");
            assert!(h_sig.ret_width_guessed, "{tag}: {h_sig:?}");
            let h2 = sig_with(bits, &h, &[(at, &h_sig)], &cmp, &complete());
            assert_eq!(shape(h2.ret), guess, "{tag}: h2");
        }
    }
}

#[test]
fn a_hypothesis_callee_proves_no_width() {
    // `g`'s own `Int:ptr` nobody reads (a local signature, the callee of a
    // forwarder whose readers it does not see): a `Hypothesis` proves
    // nothing (review 3c504270, the invariant), so a forwarding `h` with a
    // reader confirms the kind and not `g`'s width — on x64 only a reader
    // taking all of `rax` proves eight bytes by itself (was `Confirmed` on
    // x86 too: "as `g`'s first reader would"). A pending member outside its
    // component (the bottom handed on) is a guess.
    for bits in [64, 32] {
        let ptr = Abi::for_bits(bits).ptr;
        let cmp = [site(&reader(bits, |a| a.cmp(eax, 1000)), bits)];
        let whole = if bits == 64 {
            [site(&reader(bits, |a| a.cmp(rax, 1000)), bits)]
        } else {
            cmp.clone()
        };
        let mut g = Signature::bottom(&Abi::for_bits(bits));
        g.confidence = Confidence::Hypothesis;
        g.ret =
            Some(Return { kind: ValueKind::Int, size: ptr, confidence: Confidence::Hypothesis });
        for tail in [false, true] {
            let tag = format!("{bits} tail {tail}");
            let (h, at) = forwarder(bits, tail);
            let sure = sig_with(bits, &h, &[(at, &g)], &whole, &complete());
            let by_reader = if bits == 64 { Confidence::Confirmed } else { Confidence::Hypothesis };
            assert_eq!(shape(sure.ret), Some((ValueKind::Int, ptr, by_reader)), "{tag}");
            assert_eq!(sure.ret_width_guessed, bits == 32, "{tag}: {sure:?}");
            let mut pending = g.clone();
            pending.ret_pending = true;
            pending.ret_width_guessed = true;
            let s = sig_with(bits, &h, &[(at, &pending)], &cmp, &complete());
            assert_eq!(
                shape(s.ret),
                Some((ValueKind::Int, ptr, Confidence::Hypothesis)),
                "{tag}: pending"
            );
            assert!(s.ret_width_guessed, "{tag}: pending: {s:?}");
            // The readers unseen: the guess alone decides — on x64 a reader of
            // the low dword makes eight bytes a guess by itself (review
            // a84fc72a #11).
            let s = sig_with(bits, &h, &[(at, &pending)], &[], &complete());
            assert_eq!(
                shape(s.ret),
                Some((ValueKind::Int, ptr, Confidence::Hypothesis)),
                "{tag}: pending, unseen"
            );
            let s = sig_with(bits, &h, &[(at, &g)], &[], &complete());
            assert_eq!(
                shape(s.ret),
                Some((ValueKind::Int, ptr, Confidence::Hypothesis)),
                "{tag}: hypothesis, unseen"
            );
        }
    }
}

/// `return imp(x);` through an import slot: `call [slot]` then `ret`.
fn import_wrapper(bits: u32) -> SsaFunc {
    build(bits, |a| {
        let mut slot = a.create_label();
        if bits == 64 {
            a.sub(rsp, 0x28)?;
            a.call(qword_ptr(slot))?;
            a.add(rsp, 0x28)?;
        } else {
            a.call(dword_ptr(G32 as u32 + 0x800))?;
        }
        a.ret()?;
        a.set_label(&mut slot)?;
        a.dq(&[0])
    })
}

#[test]
fn a_declared_import_result_is_a_known_callee() {
    // `struct tm *gmtime(const time_t *t) { return _gmtime64(t); }`, the
    // CRT's inline wrapper: `_gmtime64` is declared to return a pointer, so
    // the register's width is no guess — `Int:ptr Confirmed` by a reader, as
    // a found callee's confirmed return (was a `Hypothesis`, as a call
    // nobody knows) — x64 by a reader of all of `rax`, a pointer's reader.
    // Undeclared, it stays one.
    for bits in [64, 32] {
        let ptr = Abi::for_bits(bits).ptr;
        let cmp = [site(&reader(bits, |a| a.cmp(eax, 1000)), bits)];
        let whole = if bits == 64 {
            [site(&reader(bits, |a| a.cmp(rax, 1000)), bits)]
        } else {
            cmp.clone()
        };
        let f = import_wrapper(bits);
        let at = calls(&f)[0];
        let declared = |size: u16| ReturnHints {
            declared: vec![(
                at,
                Return { kind: ValueKind::Int, size, confidence: Confidence::Confirmed },
            )],
            ..complete()
        };
        let s = sig_with(bits, &f, &[], &whole, &declared(ptr));
        assert_eq!(shape(s.ret), Some((ValueKind::Int, ptr, Confidence::Confirmed)), "{bits}");
        assert!(!s.ret_width_guessed, "{bits}: {s:?}");
        let s = sig_with(bits, &f, &[], &cmp, &complete());
        assert_eq!(shape(s.ret), Some((ValueKind::Int, ptr, Confidence::Hypothesis)), "{bits}");
        assert!(s.ret_width_guessed, "{bits}: {s:?}");
    }
    // `if (!fgets(buf, n, f)) return 0; ...; return 1;`: the `rax` of the
    // tested call is left at the exit for the `0` — a value the function
    // reads, so the declaration's pointer width is no sure width of an `int`
    // (`pushline` came out `Int:8 Confirmed`).
    for bits in [64, 32] {
        let cmp = [site(&reader(bits, |a| a.cmp(eax, 1000)), bits)];
        let f = build(bits, |a| {
            let (mut slot, mut out) = (a.create_label(), a.create_label());
            if bits == 64 {
                a.sub(rsp, 0x28)?;
                a.call(qword_ptr(slot))?;
                a.test(rax, rax)?;
            } else {
                a.call(dword_ptr(G32 as u32 + 0x800))?;
                a.test(eax, eax)?;
            }
            a.je(out)?;
            a.mov(eax, 1)?;
            a.set_label(&mut out)?;
            if bits == 64 {
                a.add(rsp, 0x28)?;
            }
            a.ret()?;
            a.set_label(&mut slot)?;
            a.dq(&[0])
        });
        let ptr = Abi::for_bits(bits).ptr;
        let at = calls(&f)[0];
        let hints = ReturnHints {
            declared: vec![(
                at,
                Return { kind: ValueKind::Int, size: ptr, confidence: Confidence::Confirmed },
            )],
            ..complete()
        };
        let s = sig_with(bits, &f, &[], &cmp, &hints);
        let r = s.ret.expect("int");
        assert_eq!(r.kind, ValueKind::Int, "{bits}");
        // x86: the `1` is as wide as the register — a sure `int`.
        let want =
            if bits == 64 { (8, Confidence::Hypothesis) } else { (4, Confidence::Confirmed) };
        assert_eq!((r.size, r.confidence), want, "{bits}: {s:?}");
    }
    // x86 `time_t time(time_t *t) { return _time64(t); }`: `_time64` is
    // declared eight bytes, so the `edx` after it is the high half — the
    // result is `edx:eax` (a `Hypothesis` until a caller reads `edx`).
    // Undeclared, `edx` after a call nobody knows is a clobber.
    let f = import_wrapper(32);
    let at = calls(&f)[0];
    let wide = ReturnHints {
        declared: vec![(
            at,
            Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed },
        )],
        ..Default::default()
    };
    assert_eq!(sig_with(32, &f, &[], &[], &wide).ret.map(|r| r.size), Some(8));
    assert_eq!(sig_with(32, &f, &[], &[], &ReturnHints::default()).ret.map(|r| r.size), Some(4));
}
