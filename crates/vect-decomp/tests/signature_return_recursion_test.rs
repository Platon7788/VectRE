//! A recursive function's integer return under the Salsa fixpoint: a call
//! or tail into the own call-graph component still at the bottom
//! (`ReturnHints::recursive`) is no evidence of a byte or of a width, so a
//! recursive function settles on what its other leaves prove; a member
//! computed against the bottom alone is pending (`Signature::ret_pending`)
//! and read as the bottom by the component, so mutual recursion settles on
//! the same signatures whichever member is the cycle head. x86 and x64.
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
/// Where a forwarder `g` calls `f` (any address but its own entry).
const F: u64 = common::ORIGIN + 0x2000;
const F32: u64 = ORIGIN32 + 0x2000;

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
    // `f` stays the four bytes its base case writes, on x64 as on x86 (the
    // recursive call at the bottom is no evidence of a width: counted as a
    // full register, x64 settled on a confirmed `Int:8` nothing wrote) — and
    // a byte base case still makes the own value fit a byte, from the bottom
    // on.
    type Base = fn(&mut CodeAssembler, bool) -> Result<(), IcedError>;
    for bits in [64, 32] {
        let int4 = Some((ValueKind::Int, 4, Confidence::Confirmed));
        let mask = site(&reader(bits, |a| a.test(al, 4)), bits);
        let f = recursive(bits, false, byte_base);
        let fwd = site(&f, bits);
        assert_eq!(fwd.ret_lo, HighHalf::Forwarded, "{bits}");
        let callers = [mask.clone(), fwd.clone()];
        let (seen, sig) = fixpoint(bits, &f, &callers, false);
        assert_eq!(shape(sig.ret), int4, "{bits}");
        assert!(seen.iter().all(|&b| b), "{bits}: {seen:?}");
        // Forwarding a full `int` or an indirect call's result: no byte at
        // any iteration, by a call or by a tail. The `int` keeps its four
        // bytes; the indirect result is a register of a width nobody knows.
        let guess = Some((ValueKind::Int, Abi::for_bits(bits).ptr, Confidence::Hypothesis));
        for (base, want) in [(wide_base as Base, int4), (indirect_base, guess)] {
            let f = recursive(bits, false, base);
            let callers = [mask.clone(), site(&f, bits)];
            let (seen, sig) = fixpoint(bits, &f, &callers, false);
            assert_eq!(shape(sig.ret), want, "{bits}");
            assert!(seen.iter().all(|&b| !b), "{bits}: {seen:?}");
            let f = recursive(bits, true, base);
            let (seen, sig) = fixpoint(bits, &f, std::slice::from_ref(&mask), true);
            assert_eq!(shape(sig.ret), want, "{bits} tail");
            assert!(seen.iter().all(|&b| !b), "{bits} tail: {seen:?}");
        }
    }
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

// ── Mutual recursion: the same fixed point whichever member is the head ──

/// `return f(s);` of a pure forwarder `g` by a call — its only integer leaf
/// a call into the own component.
fn forwarder(bits: u32) -> SsaFunc {
    build(bits, |a| {
        if bits == 64 {
            a.sub(rsp, 0x28)?;
            a.call(F)?;
            a.add(rsp, 0x28)?;
        } else {
            a.call(F32)?;
        }
        a.ret()
    })
}

/// The Salsa fixpoint of a two-member component `{f, g}`, `f` calling `g`
/// at `f_at` and `g` calling `f` at `g_at`, with `head` the member queried
/// first: it starts at `Signature::bottom`, the other member is computed
/// against the head's value of the round, the head against it, until the
/// head's value repeats. `(f, g)` at the fixpoint.
fn mutual(
    bits: u32,
    (f, f_at, f_callers): (&SsaFunc, u64, &[CallerSite]),
    (g, g_at, g_callers): (&SsaFunc, u64, &[CallerSite]),
    head_f: bool,
) -> (Signature, Signature) {
    let abi = Abi::for_bits(bits);
    let f_hints = ReturnHints { recursive: vec![f_at], ..complete() };
    let g_hints = ReturnHints { recursive: vec![g_at], ..complete() };
    let run_f = |g_sig: &Signature| sig_with(bits, f, &[(f_at, g_sig)], f_callers, &f_hints);
    let run_g = |f_sig: &Signature| sig_with(bits, g, &[(g_at, f_sig)], g_callers, &g_hints);
    let mut head = Signature::bottom(&abi);
    for _ in 0..8 {
        let (other, next) = if head_f {
            let g_sig = run_g(&head);
            let f_sig = run_f(&g_sig);
            (g_sig, f_sig)
        } else {
            let f_sig = run_f(&head);
            let g_sig = run_g(&f_sig);
            (f_sig, g_sig)
        };
        if next == head {
            return if head_f { (next, other) } else { (other, next) };
        }
        head = next;
    }
    panic!("no fixpoint");
}

#[test]
fn mutual_recursion_through_a_forwarder_does_not_depend_on_the_cycle_head() {
    // `f`: `if (s->next) return g(s->next); return <base>;`, by a call or a
    // tail; `g`: `return f(s);`. Each forwards the other's result to a caller
    // testing `al`. Queried first, `f` is the head and `g` is computed
    // against its bottom alone: `g` hands on nothing yet
    // (`Signature::ret_pending`), and `f` reads it as the bottom — counted
    // as `g`'s own "no byte", `f` lost the byte its base proves, and only
    // when `f` was queried first.
    type Base = fn(&mut CodeAssembler, bool) -> Result<(), IcedError>;
    for bits in [64, 32] {
        let ptr = Abi::for_bits(bits).ptr;
        let int4 = Some((ValueKind::Int, 4, Confidence::Confirmed));
        let guess = Some((ValueKind::Int, ptr, Confidence::Hypothesis));
        let mask = site(&reader(bits, |a| a.test(al, 4)), bits);
        let g = forwarder(bits);
        let g_at = calls(&g)[0];
        let g_fwd = site(&g, bits);
        assert_eq!(g_fwd.ret_lo, HighHalf::Forwarded, "{bits}");
        let cases = [
            (byte_base as Base, true, int4),
            (wide_base, false, int4),
            (indirect_base, false, guess),
        ];
        for (base, byte, want) in cases {
            for tail in [false, true] {
                let f = recursive(bits, tail, base);
                let f_at = if tail {
                    let frame = analyze_frame(&f, &Abi::for_bits(bits), budget()).value;
                    vect_decomp::tail_targets(&f, &frame)[0].0
                } else {
                    calls(&f)[0]
                };
                let f_callers = [mask.clone(), g_fwd.clone()];
                // A tail is no call site of `f`'s: `g`'s callers are the
                // mask alone then.
                let g_callers =
                    if tail { vec![mask.clone()] } else { vec![mask.clone(), site(&f, bits)] };
                let fm = (&f, f_at, &f_callers[..]);
                let gm = (&g, g_at, &g_callers[..]);
                let (f_head, g_of_f) = mutual(bits, fm, gm, true);
                let (f_of_g, g_head) = mutual(bits, fm, gm, false);
                let tag = format!("{bits} tail {tail} byte {byte}");
                assert_eq!(f_head, f_of_g, "{tag}: f by the head");
                assert_eq!(g_of_f, g_head, "{tag}: g by the head");
                assert_eq!(f_head.ret_byte_fit, byte, "{tag}: {f_head:?}");
                assert_eq!(g_head.ret_byte_fit, byte, "{tag}: {g_head:?}");
                assert!(!f_head.ret_pending && !g_head.ret_pending, "{tag}");
                assert_eq!(shape(f_head.ret), want, "{tag}: f");
                if !tail {
                    assert_eq!(shape(g_head.ret), want, "{tag}: g");
                }
            }
        }
    }
}

#[test]
fn two_pure_forwarders_stay_pending_and_prove_nothing() {
    // `f: return g(s);`, `g: return f(s);` — no leaf of either is evidence:
    // the same pending result whichever is the head, no byte, no confirmed
    // width.
    for bits in [64, 32] {
        let mask = site(&reader(bits, |a| a.test(al, 4)), bits);
        let f = forwarder(bits);
        let at = calls(&f)[0];
        let callers = [mask.clone(), site(&f, bits)];
        let m = (&f, at, &callers[..]);
        let by_f = mutual(bits, m, m, true);
        let by_g = mutual(bits, m, m, false);
        assert_eq!(by_f, by_g, "{bits}");
        let (s, _) = by_f;
        assert!(s.ret_pending && !s.ret_byte_fit, "{bits}: {s:?}");
        assert!(s.ret.is_none_or(|r| r.confidence != Confidence::Confirmed), "{bits}: {s:?}");
    }
}
