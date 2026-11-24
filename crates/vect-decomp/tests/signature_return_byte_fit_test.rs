//! Which own values fit a byte (`exit_values::byte_fit`), so that callers
//! reading only `al` make a byte return: sign extensions, constants, masks
//! and `sbb`'s borrow mask beside the zero extensions; a byte return handed
//! on through a callee whose own value fits one; and an x86 `edx:eax` result
//! narrowed by its callers only when they are every call.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, HighHalf, Return, ReturnHints, Signature, ValueKind,
    analyze_frame, caller_site, infer_signature_with,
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

fn ret_with(
    bits: u32,
    ssa: &SsaFunc,
    callees: &[(u64, &Signature)],
    callers: &[CallerSite],
    hints: &ReturnHints,
) -> Option<Return> {
    sig_with(bits, ssa, callees, callers, hints).ret
}

fn read() -> ReturnHints {
    ReturnHints { demand: Demand::Read, ..Default::default() }
}

/// [`read`], with the callers given every call of the function.
fn complete() -> ReturnHints {
    ReturnHints { callers_complete: true, ..read() }
}

/// A caller of `G`: `if (g()) *p = 1; return 0;` with the result tested by
/// `test al, al` (`byte`) or `test eax, eax`.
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

/// A function of `bits` whose only leaf is `leaf`, the pointer argument in
/// `rcx`/`ecx`.
fn own(bits: u32, leaf: impl FnOnce(&mut CodeAssembler, bool) -> Result<(), IcedError>) -> SsaFunc {
    build(bits, |a| {
        leaf(a, bits == 64)?;
        a.ret()
    })
}

/// The width the byte-reading callers give the leaf: `1` where it fits a
/// byte, `4` where it does not; never narrowed while an unseen caller may
/// read the register.
fn by_byte_readers(bits: u32, ssa: &SsaFunc) -> u16 {
    let byte = site(&tester(bits, true), bits);
    let callers = std::slice::from_ref(&byte);
    let unseen = ret_with(bits, ssa, &[], callers, &read());
    assert_eq!(shape(unseen), Some((ValueKind::Int, 4, Confidence::Confirmed)), "{bits} unseen");
    let r = ret_with(bits, ssa, &[], callers, &complete()).expect("int");
    assert_eq!((r.kind, r.confidence), (ValueKind::Int, Confidence::Confirmed), "{bits}");
    r.size
}

#[test]
fn a_sign_extended_byte_fits_a_byte() {
    // MSVC's `char` load: `movsx eax, byte [m]` — its low byte is the `char`.
    for bits in [64, 32] {
        let movsx =
            own(
                bits,
                |a, x64| {
                    if x64 { a.movsx(eax, byte_ptr(rcx)) } else { a.movsx(eax, byte_ptr(ecx)) }
                },
            );
        assert_eq!(by_byte_readers(bits, &movsx), 1, "{bits} movsx byte");
        // A zero- or sign-extended word carries a second byte of its own.
        let word =
            own(
                bits,
                |a, x64| {
                    if x64 { a.movzx(eax, word_ptr(rcx)) } else { a.movzx(eax, word_ptr(ecx)) }
                },
            );
        assert_eq!(by_byte_readers(bits, &word), 4, "{bits} movzx word");
        let sword =
            own(
                bits,
                |a, x64| {
                    if x64 { a.movsx(eax, word_ptr(rcx)) } else { a.movsx(eax, word_ptr(ecx)) }
                },
            );
        assert_eq!(by_byte_readers(bits, &sword), 4, "{bits} movsx word");
    }
}

#[test]
fn a_constant_of_a_byte_fits_a_byte() {
    for bits in [64, 32] {
        for (value, size) in [(1u32, 1), (0xFF, 1), (0xFFFF_FFFF, 1), (0xFFFF_FF80, 1)] {
            let c = own(bits, |a, _| a.mov(eax, value));
            assert_eq!(by_byte_readers(bits, &c), size, "{bits} {value:#x}");
        }
        for value in [0x100u32, 0xFFFF_FF7F, 0x1_0001] {
            let c = own(bits, |a, _| a.mov(eax, value));
            assert_eq!(by_byte_readers(bits, &c), 4, "{bits} {value:#x}");
        }
    }
}

#[test]
fn a_mask_of_at_most_a_byte_fits_a_byte() {
    for bits in [64, 32] {
        let masked = |mask: u32| {
            own(bits, move |a, x64| {
                if x64 {
                    a.mov(eax, dword_ptr(rcx + 8))?;
                } else {
                    a.mov(eax, dword_ptr(ecx + 8))?;
                }
                a.and(eax, mask)
            })
        };
        assert_eq!(by_byte_readers(bits, &masked(1)), 1, "{bits} and 1");
        assert_eq!(by_byte_readers(bits, &masked(0xFF)), 1, "{bits} and 0xFF");
        assert_eq!(by_byte_readers(bits, &masked(0x1FF)), 4, "{bits} and 0x1FF");
    }
}

#[test]
fn a_borrow_mask_and_its_negation_fit_a_byte() {
    for bits in [64, 32] {
        // `return a < b;` as `cmp; sbb eax, eax; neg eax`: 0 or 1.
        let one = own(bits, |a, _| {
            a.cmp(ecx, edx)?;
            a.sbb(eax, eax)?;
            a.neg(eax)
        });
        assert_eq!(by_byte_readers(bits, &one), 1, "{bits} sbb; neg");
        // `return a < b ? -1 : 0;` as `cmp; sbb eax, eax`: 0 or −1.
        let mask = own(bits, |a, _| {
            a.cmp(ecx, edx)?;
            a.sbb(eax, eax)
        });
        assert_eq!(by_byte_readers(bits, &mask), 1, "{bits} sbb");
        // `sbb eax, ecx` subtracts another register: any value.
        let other = own(bits, |a, _| {
            a.cmp(ecx, edx)?;
            a.sbb(eax, ecx)
        });
        assert_eq!(by_byte_readers(bits, &other), 4, "{bits} sbb other");
        // The negation of a loaded value: any value.
        let neg = own(bits, |a, x64| {
            if x64 {
                a.mov(eax, dword_ptr(rcx))?;
            } else {
                a.mov(eax, dword_ptr(ecx))?;
            }
            a.neg(eax)
        });
        assert_eq!(by_byte_readers(bits, &neg), 4, "{bits} neg load");
    }
}

#[test]
fn a_guessed_width_beside_a_fitting_leaf_stays_a_hypothesis() {
    // `return c ? g() : (short)(char)*p;` with `g` only guessed `Int:4`: the
    // guess decides the width past the own two-byte `movsx ax, byte [m]` —
    // no confirmation while not every caller is known to read only `al`;
    // nor where every one reads only `al`: the guess is no evidence of a
    // byte, and the width stays the guess's.
    let ssa = build(64, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        a.sub(rsp, 0x28)?;
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.call(G)?;
        a.jmp(exit)?;
        a.set_label(&mut other)?;
        a.movsx(ax, byte_ptr(rdx))?;
        a.set_label(&mut exit)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let mut guess = Signature::bottom(&Abi::for_bits(64));
    guess.confidence = Confidence::Hypothesis;
    guess.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Hypothesis });
    let at = calls(&ssa)[0];
    let byte = site(&tester(64, true), 64);
    let callers = std::slice::from_ref(&byte);
    let r = ret_with(64, &ssa, &[(at, &guess)], callers, &read());
    assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Hypothesis)), "unseen");
    let r = ret_with(64, &ssa, &[(at, &guess)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Hypothesis)), "complete");
}

// ── A byte handed on ─────────────────────────────────────────────────────

/// `return g();` with `g` at `G`, by a call or by a tail.
fn forward(tail: bool) -> SsaFunc {
    build(64, |a| {
        if tail {
            return a.jmp(G);
        }
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.add(rsp, 0x28)?;
        a.ret()
    })
}

#[test]
fn a_byte_handed_on_by_a_callee_whose_value_fits_stays_a_byte() {
    // `bool g()` (`xor eax, eax; cmp; setne al`) with two callers: `f`,
    // `return g();` (a forwarding caller), and `h`, `test al, al`. `f`
    // keeps `g` from narrowing: `g` stays `Int:4 Confirmed`, but its own
    // value fits a byte.
    let g_ssa = own(64, |a, _| {
        a.xor(eax, eax)?;
        a.cmp(ecx, edx)?;
        a.setne(al)
    });
    let f = forward(false);
    let fwd = site(&f, 64);
    assert_eq!(fwd.ret_lo, HighHalf::Forwarded);
    let h = site(&tester(64, true), 64);
    let g = sig_with(64, &g_ssa, &[], &[fwd.clone(), h.clone()], &complete());
    assert_eq!(shape(g.ret), Some((ValueKind::Int, 4, Confidence::Confirmed)));
    assert!(g.ret_byte_fit, "g's own value fits a byte");
    // Every caller of `f` reads only `al`: `f` is a byte, by a call or a tail.
    let callers = std::slice::from_ref(&h);
    let at = calls(&f)[0];
    let r = ret_with(64, &f, &[(at, &g)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Confirmed)), "call");
    let tail = forward(true);
    let frame = analyze_frame(&tail, &Abi::for_bits(64), budget()).value;
    let at_tail = vect_decomp::tail_targets(&tail, &frame)[0].0;
    let r = ret_with(64, &tail, &[(at_tail, &g)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Confirmed)), "tail");
    // The bit goes on: `f` itself fits a byte.
    assert!(sig_with(64, &f, &[(at, &g)], callers, &complete()).ret_byte_fit);
    // A `g` whose own value is a full `int` (`mov eax, [rcx+8]`) keeps `f`
    // at its width.
    let wide_ssa = own(64, |a, _| a.mov(eax, dword_ptr(rcx + 8)));
    let wide = sig_with(64, &wide_ssa, &[], &[fwd, h.clone()], &complete());
    assert_eq!(shape(wide.ret), Some((ValueKind::Int, 4, Confidence::Confirmed)));
    assert!(!wide.ret_byte_fit);
    let r = ret_with(64, &f, &[(at, &wide)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)), "wide call");
    let r = ret_with(64, &tail, &[(at_tail, &wide)], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)), "wide tail");
}

// ── x86 `edx:eax` and its callers ────────────────────────────────────────

#[test]
fn callers_ignoring_edx_narrow_a_wide_result_only_when_they_are_every_call() {
    // `uint64_t f(uint32_t a, uint32_t b) { return (uint64_t)a * b; }`.
    let wide = build(32, |a| {
        a.mov(eax, ecx)?;
        a.mul(edx)?;
        a.ret()
    });
    // `if (g()) *p = 1; return 0;` as `test eax, eax` with `edx` zeroed
    // before `ret` (a caller leaving it as it came hands it on).
    let tester = build(32, |a| {
        let mut skip = a.create_label();
        a.call(G32)?;
        a.test(eax, eax)?;
        a.je(skip)?;
        a.mov(dword_ptr(ebx), 1)?;
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        a.xor(edx, edx)?;
        a.ret()
    });
    let dword = site(&tester, 32);
    assert_eq!(dword.ret_hi, HighHalf::Unused);
    let callers = std::slice::from_ref(&dword);
    // Address taken (a vtable slot, a callback): an unseen caller may read
    // `edx` — the eight bytes stay.
    let r = ret_with(32, &wide, &[], callers, &read());
    assert_eq!(shape(r), Some((ValueKind::Int, 8, Confidence::Hypothesis)), "unseen");
    // Every call seen, none reading `edx`: a word.
    let r = ret_with(32, &wide, &[], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)), "complete");
}

// ── A byte only by evidence ──────────────────────────────────────────────

/// x86 `return g(..);` with `g` at `G32`, by a call or by a tail.
fn forward32(tail: bool) -> SsaFunc {
    build(32, |a| {
        if tail {
            return a.jmp(G32);
        }
        a.call(G32)?;
        a.ret()
    })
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

/// [`reader`] of x86.
fn reader32(op: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    reader(32, op)
}

/// `int g(S *s) { return s->vt->get(s); }`: the result of a call nobody
/// knows.
fn indirect32() -> SsaFunc {
    build(32, |a| {
        a.mov(eax, dword_ptr(ecx))?;
        a.push(ecx)?;
        a.call(dword_ptr(eax))?;
        a.add(esp, 4)?;
        a.ret()
    })
}

#[test]
fn a_value_nobody_knows_is_no_byte_to_a_forwarding_caller() {
    // `g` forwards an indirect call's result; its callers are `f`, `return
    // g(s);`, and one comparing `cmp eax, 1000`: `g` is `Int:4 Confirmed`,
    // and nothing of its own says a byte — the indirect callee only lacks
    // evidence against one.
    let f = forward32(false);
    let fwd = site(&f, 32);
    assert_eq!(fwd.ret_lo, HighHalf::Forwarded);
    let cmp = site(&reader32(|a| a.cmp(eax, 1000)), 32);
    let g = sig_with(32, &indirect32(), &[], &[fwd, cmp], &complete());
    assert_eq!(shape(g.ret), Some((ValueKind::Int, 4, Confidence::Confirmed)));
    assert!(!g.ret_byte_fit, "an indirect callee's result is no byte");
    // Every caller of `f` reads `test al, 4`: `f` keeps `g`'s confirmed
    // four bytes, by a call or by a tail.
    let mask = site(&reader32(|a| a.test(al, 4)), 32);
    assert!(mask.ret_byte);
    let callers = std::slice::from_ref(&mask);
    let at = calls(&f)[0];
    let call = sig_with(32, &f, &[(at, &g)], callers, &complete());
    assert_eq!(shape(call.ret), Some((ValueKind::Int, 4, Confidence::Confirmed)), "call");
    assert!(!call.ret_byte_fit, "call");
    let tail = forward32(true);
    let frame = analyze_frame(&tail, &Abi::for_bits(32), budget()).value;
    let at_tail = vect_decomp::tail_targets(&tail, &frame)[0].0;
    let by_tail = sig_with(32, &tail, &[(at_tail, &g)], callers, &complete());
    assert_eq!(shape(by_tail.ret), Some((ValueKind::Int, 4, Confidence::Confirmed)), "tail");
    assert!(!by_tail.ret_byte_fit, "tail");
}

#[test]
fn an_unknown_leaf_beside_a_fitting_one_is_no_byte() {
    // `return c ? (bool)x : s->vt->get(s);`: one exit fits, the other is
    // nobody's knowledge — no positive evidence at every leaf.
    let ssa = build(32, |a| {
        let mut other = a.create_label();
        a.test(edx, edx)?;
        a.je(other)?;
        a.xor(eax, eax)?;
        a.cmp(ecx, edx)?;
        a.setne(al)?;
        a.ret()?;
        a.set_label(&mut other)?;
        a.mov(eax, dword_ptr(ecx))?;
        a.push(ecx)?;
        a.call(dword_ptr(eax))?;
        a.add(esp, 4)?;
        a.ret()
    });
    let cmp = site(&reader32(|a| a.cmp(eax, 1000)), 32);
    let s = sig_with(32, &ssa, &[], std::slice::from_ref(&cmp), &complete());
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 4, Confidence::Confirmed)));
    assert!(!s.ret_byte_fit);
}

/// Iterate `f`'s signature against its recursive callee's, `f`'s own of the
/// previous round, from the cycle head's bottom, as the Salsa fixpoint does
/// (the call listed in [`ReturnHints::recursive`], as the base lists a call
/// into the own component): every `ret_byte_fit` on the way, and the
/// fixpoint's signature.
fn fixpoint(bits: u32, f: &SsaFunc, callers: &[CallerSite], tail: bool) -> (Vec<bool>, Signature) {
    let abi = Abi::for_bits(bits);
    let at = if tail {
        let frame = analyze_frame(f, &abi, budget()).value;
        vect_decomp::tail_targets(f, &frame)[0].0
    } else {
        calls(f)[0]
    };
    fixpoint_at(bits, f, callers, at, None)
}

/// [`fixpoint`] with the recursion at `at` and another callee beside it.
fn fixpoint_at(
    bits: u32,
    f: &SsaFunc,
    callers: &[CallerSite],
    at: u64,
    other: Option<(u64, &Signature)>,
) -> (Vec<bool>, Signature) {
    let abi = Abi::for_bits(bits);
    let hints = ReturnHints { recursive: vec![at], ..complete() };
    let mut prev = Signature::bottom(&abi);
    let mut seen = Vec::new();
    for _ in 0..8 {
        let callees: Vec<(u64, &Signature)> = [(at, &prev)].into_iter().chain(other).collect();
        let next = sig_with(bits, f, &callees, callers, &hints);
        seen.push(next.ret_byte_fit);
        if next == prev {
            return (seen, next);
        }
        prev = next;
    }
    panic!("no fixpoint: {seen:?}");
}

/// `int f(S *s) { if (s->next) return f2(s->next); return <base>; }` with
/// `s` in `rcx`/`ecx`, the recursion by a call or by a tail into `f2` at
/// `G`/`G32`, a twin of `f` (mutual recursion: a jump to its own entry would
/// be a loop, no tail) — [`fixpoint`] gives `f2` the signature `f` had.
fn recursive(
    bits: u32,
    tail: bool,
    base: impl FnOnce(&mut CodeAssembler, bool) -> Result<(), IcedError>,
) -> SsaFunc {
    build(bits, move |a| {
        let x64 = bits == 64;
        let mut done = a.create_label();
        if x64 {
            a.mov(rax, qword_ptr(rcx + 8))?;
            a.test(rax, rax)?;
            a.je(done)?;
            a.mov(rcx, rax)?;
            if tail {
                a.jmp(G)?;
            } else {
                a.sub(rsp, 0x28)?;
                a.call(G)?;
                a.add(rsp, 0x28)?;
                a.ret()?;
            }
        } else {
            a.mov(eax, dword_ptr(ecx + 4))?;
            a.test(eax, eax)?;
            a.je(done)?;
            a.mov(ecx, eax)?;
            if tail {
                a.jmp(G32)?;
            } else {
                a.call(G32)?;
                a.ret()?;
            }
        }
        a.set_label(&mut done)?;
        base(a, x64)?;
        a.ret()
    })
}

/// An indirect call's result as the base case: `s->vt->get(s)`.
fn indirect_base(a: &mut CodeAssembler, x64: bool) -> Result<(), IcedError> {
    if x64 {
        a.sub(rsp, 0x28)?;
        a.mov(rax, qword_ptr(rcx))?;
        a.call(qword_ptr(rax))?;
        a.add(rsp, 0x28)
    } else {
        a.mov(eax, dword_ptr(ecx))?;
        a.push(ecx)?;
        a.call(dword_ptr(eax))?;
        a.add(esp, 4)
    }
}

/// A byte of its own as the base case: `movzx eax, byte [s]`.
fn byte_base(a: &mut CodeAssembler, x64: bool) -> Result<(), IcedError> {
    if x64 { a.movzx(eax, byte_ptr(rcx)) } else { a.movzx(eax, byte_ptr(ecx)) }
}

/// A full `int` of its own as the base case: `mov eax, [s+8]`.
fn wide_base(a: &mut CodeAssembler, x64: bool) -> Result<(), IcedError> {
    if x64 { a.mov(eax, dword_ptr(rcx + 8)) } else { a.mov(eax, dword_ptr(ecx + 8)) }
}

#[test]
fn a_recursive_function_settles_on_a_byte_only_by_evidence() {
    for bits in [64, 32] {
        // The base case an indirect call's result, the callers comparing
        // `eax`: no iteration sees a byte — the bottom is no evidence of
        // one, the base case none either.
        let cmp = site(&reader(bits, |a| a.cmp(eax, 1000)), bits);
        let callers = std::slice::from_ref(&cmp);
        for tail in [false, true] {
            let f = recursive(bits, tail, indirect_base);
            let (seen, _) = fixpoint(bits, &f, callers, tail);
            assert!(seen.iter().all(|&b| !b), "{bits} tail {tail}: {seen:?}");
        }
        // A base case of its own byte, the callers reading only `al`: the
        // self call at the bottom neither proves nor disproves a byte, and
        // the fixpoint settles on one at once.
        let mask = site(&reader(bits, |a| a.test(al, 4)), bits);
        let callers = std::slice::from_ref(&mask);
        for tail in [false, true] {
            let f = recursive(bits, tail, byte_base);
            let (seen, sig) = fixpoint(bits, &f, callers, tail);
            assert!(seen.iter().all(|&b| b), "{bits} tail {tail}: {seen:?}");
            assert_eq!(shape(sig.ret), Some((ValueKind::Int, 1, Confidence::Confirmed)));
        }
    }
}

#[test]
fn a_recursive_function_forwarding_its_own_result_fits_only_by_its_base() {
    // `return f2(s->next);` is itself a caller of `f2` (= `f`) handing the
    // result on: beside a caller testing `al` it keeps `f` from narrowing —
    // `f` stays a confirmed full register (the bottom's width, a register
    // nobody knows) — but a byte base case still makes the own value fit a
    // byte, from the bottom on.
    for bits in [64, 32] {
        let full = Some((ValueKind::Int, Abi::for_bits(bits).ptr, Confidence::Confirmed));
        let mask = site(&reader(bits, |a| a.test(al, 4)), bits);
        let f = recursive(bits, false, byte_base);
        let fwd = site(&f, bits);
        assert_eq!(fwd.ret_lo, HighHalf::Forwarded, "{bits}");
        let callers = [mask.clone(), fwd.clone()];
        let (seen, sig) = fixpoint(bits, &f, &callers, false);
        assert_eq!(shape(sig.ret), full, "{bits}");
        assert!(seen.iter().all(|&b| b), "{bits}: {seen:?}");
        // Forwarding a full `int` or an indirect call's result: no byte at
        // any iteration, by a call or by a tail.
        for base in [wide_base, indirect_base] {
            let f = recursive(bits, false, base);
            let callers = [mask.clone(), site(&f, bits)];
            let (seen, sig) = fixpoint(bits, &f, &callers, false);
            assert_eq!(shape(sig.ret), full, "{bits}");
            assert!(seen.iter().all(|&b| !b), "{bits}: {seen:?}");
            let f = recursive(bits, true, base);
            let (seen, sig) = fixpoint(bits, &f, std::slice::from_ref(&mask), true);
            let r = sig.ret.expect("int");
            assert!(r.kind == ValueKind::Int && r.size > 1, "{bits} tail: {r:?}");
            assert_eq!(r.confidence, Confidence::Confirmed, "{bits} tail");
            assert!(seen.iter().all(|&b| !b), "{bits} tail: {seen:?}");
        }
    }
}

// ── Extensions that are no extension of the low byte ─────────────────────

#[test]
fn a_zero_extended_word_of_a_sign_extended_byte_does_not_fit() {
    for bits in [64, 32] {
        let m = |x64: bool| if x64 { byte_ptr(rcx) } else { byte_ptr(ecx) };
        // `0x0000FF80` for the byte `0x80`: the word is the sign extension.
        let sext = own(bits, |a, x64| {
            a.movsx(eax, m(x64))?;
            a.movzx(eax, ax)
        });
        assert_eq!(by_byte_readers(bits, &sext), 4, "{bits} movsx; movzx ax");
        // `0x0000FFFF` or 0.
        let borrow = own(bits, |a, _| {
            a.cmp(ecx, edx)?;
            a.sbb(ax, ax)?;
            a.movzx(eax, ax)
        });
        assert_eq!(by_byte_readers(bits, &borrow), 4, "{bits} sbb ax; movzx ax");
        // `0x0000FF80`.
        let constant = own(bits, |a, _| {
            a.mov(ax, 0xFF80u32)?;
            a.movzx(eax, ax)
        });
        assert_eq!(by_byte_readers(bits, &constant), 4, "{bits} mov ax, -128; movzx ax");
        // The byte itself extended: a byte either way.
        let movzx = own(bits, |a, x64| a.movzx(eax, m(x64)));
        assert_eq!(by_byte_readers(bits, &movzx), 1, "{bits} movzx byte");
        let movsx = own(bits, |a, x64| a.movsx(eax, m(x64)));
        assert_eq!(by_byte_readers(bits, &movsx), 1, "{bits} movsx byte");
    }
}

#[test]
fn or_with_all_ones_fits_a_byte() {
    // `return -1;` as `or eax, -1`: −1 whatever `eax` held.
    for bits in [64, 32] {
        let or = own(bits, |a, _| a.or(eax, -1));
        assert_eq!(by_byte_readers(bits, &or), 1, "{bits} or eax, -1");
        // Another constant keeps the bits of `eax` it does not set.
        let other = own(bits, |a, _| a.or(eax, 0x80));
        assert_eq!(by_byte_readers(bits, &other), 4, "{bits} or eax, 0x80");
    }
    // `or rax, -1`: all eight bytes −1, a byte by the readers of `al`.
    let or = own(64, |a, _| a.or(rax, -1));
    let byte = site(&tester(64, true), 64);
    let callers = std::slice::from_ref(&byte);
    let r = ret_with(64, &or, &[], callers, &complete());
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Confirmed)), "or rax, -1");
    assert!(sig_with(64, &or, &[], callers, &read()).ret_byte_fit, "or rax, -1");
}

// ── A low byte read is no byte return ────────────────────────────────────

/// A caller of `G`/`G32` storing the result's low byte: `*p = (char)g();
/// return 0;` as `mov [rbx], al`.
fn storer(bits: u32) -> SsaFunc {
    build(bits, |a| {
        if bits == 64 {
            a.sub(rsp, 0x28)?;
            a.call(G)?;
            a.mov(byte_ptr(rbx), al)?;
            a.add(rsp, 0x28)?;
        } else {
            a.call(G32)?;
            a.mov(byte_ptr(ebx), al)?;
        }
        a.xor(eax, eax)?;
        a.ret()
    })
}

#[test]
fn a_masking_or_truncating_caller_narrows_no_value_nobody_knows() {
    // `int g(S *s) { return s->vt->get(s); }` with every caller testing a
    // bit (`test al, 4`) or storing the low byte (`mov [m], al`): they read
    // a byte of an `int` as well, and the indirect callee's result is no
    // evidence of a byte — `g` stays a confirmed full register.
    for bits in [64, 32] {
        let full = Some((ValueKind::Int, Abi::for_bits(bits).ptr, Confidence::Confirmed));
        let g = own(bits, indirect_base);
        for caller in [reader(bits, |a| a.test(al, 4)), storer(bits)] {
            let s = site(&caller, bits);
            assert!(s.ret_byte, "{bits}");
            let sig = sig_with(bits, &g, &[], std::slice::from_ref(&s), &complete());
            assert_eq!(shape(sig.ret), full, "{bits}");
            assert!(!sig.ret_byte_fit, "{bits}");
            // The same callers over a byte of its own: a byte.
            let b = own(bits, byte_base);
            let r = ret_with(bits, &b, &[], std::slice::from_ref(&s), &complete());
            assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Confirmed)), "{bits}");
        }
    }
}

#[test]
fn a_masking_caller_narrows_no_guess() {
    // `return g();` with `g` only guessed `Int:4`: the guess is no evidence
    // of a byte, and `test al, 4` confirms the kind, not a byte.
    for bits in [64, 32] {
        let f = if bits == 64 { forward(false) } else { forward32(false) };
        let mut guess = Signature::bottom(&Abi::for_bits(bits));
        guess.confidence = Confidence::Hypothesis;
        guess.ret =
            Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Hypothesis });
        let at = calls(&f)[0];
        let mask = site(&reader(bits, |a| a.test(al, 4)), bits);
        let sig = sig_with(bits, &f, &[(at, &guess)], std::slice::from_ref(&mask), &complete());
        let r = sig.ret.expect("int");
        assert_eq!((r.kind, r.size), (ValueKind::Int, 4), "{bits}");
        assert!(!sig.ret_byte_fit, "{bits}");
    }
}

#[test]
fn an_inner_zero_extension_sliced_back_is_transparent() {
    // x64 `movsx ecx, byte [rcx]; mov eax, ecx`: `rcx` is the zero
    // extension of the 32-bit sign extension, and `eax` reads its low four
    // bytes back — the `char` itself.
    let copy = own(64, |a, _| {
        a.movsx(ecx, byte_ptr(rcx))?;
        a.mov(eax, ecx)
    });
    assert_eq!(by_byte_readers(64, &copy), 1, "movsx ecx; mov eax, ecx");
    // A zero extension of the word over the sign extension stays no byte.
    let word = own(64, |a, _| {
        a.movsx(ecx, byte_ptr(rcx))?;
        a.movzx(eax, cx)
    });
    assert_eq!(by_byte_readers(64, &word), 4, "movsx ecx; movzx eax, cx");
}

#[test]
fn a_recursive_tail_beside_another_tail_is_no_evidence_at_the_bottom() {
    // `if (s->next) return f2(s->next); return h(s);` by two tails, `h`'s
    // own value a byte (`ret_byte_fit`), the callers testing `al`: every
    // exit is a tail, and the recursive one at the bottom decides nothing
    // of a byte — the leftover `eax` at its jump is no evidence.
    for bits in [64, 32] {
        let (g, h) = if bits == 64 { (G, G + 0x100) } else { (G32, G32 + 0x100) };
        let f = build(bits, |a| {
            let mut other = a.create_label();
            if bits == 64 {
                a.mov(rax, qword_ptr(rcx + 8))?;
                a.test(rax, rax)?;
                a.je(other)?;
                a.mov(rcx, rax)?;
            } else {
                a.mov(eax, dword_ptr(ecx + 4))?;
                a.test(eax, eax)?;
                a.je(other)?;
                a.mov(ecx, eax)?;
            }
            a.jmp(g)?;
            a.set_label(&mut other)?;
            a.jmp(h)
        });
        let frame = analyze_frame(&f, &Abi::for_bits(bits), budget()).value;
        let tails = vect_decomp::tail_targets(&f, &frame);
        let at = |target: u64| tails.iter().find(|&&(_, t)| t == target).expect("tail").0;
        let mut byte = Signature::bottom(&Abi::for_bits(bits));
        byte.confidence = Confidence::Confirmed;
        byte.ret =
            Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
        byte.ret_byte_fit = true;
        let mask = site(&reader(bits, |a| a.test(al, 4)), bits);
        let callers = std::slice::from_ref(&mask);
        let (seen, sig) = fixpoint_at(bits, &f, callers, at(g), Some((at(h), &byte)));
        assert!(seen.iter().all(|&b| b), "{bits}: {seen:?}");
        assert_eq!(shape(sig.ret), Some((ValueKind::Int, 1, Confidence::Confirmed)), "{bits}");
        // `h` a full `int` of its own: no byte at any iteration.
        byte.ret_byte_fit = false;
        let (seen, _) = fixpoint_at(bits, &f, callers, at(g), Some((at(h), &byte)));
        assert!(seen.iter().all(|&b| !b), "{bits}: {seen:?}");
    }
}
