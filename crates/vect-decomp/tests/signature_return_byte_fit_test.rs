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
    // every one reading only `al` decides a confirmed byte over the fitting
    // leaf and the guess.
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
    assert_eq!(shape(r), Some((ValueKind::Int, 1, Confidence::Confirmed)), "complete");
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
