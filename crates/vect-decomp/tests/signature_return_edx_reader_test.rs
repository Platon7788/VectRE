//! x86: what a caller reading or handing on `edx` after a call says of the
//! callee's high half — a reader proves nothing where the callee may leave
//! the reader's own `edx` at every exit (a fastcall argument passed
//! through, an `/LTCG` caller keeping `edx` across the call), and `edx` is
//! handed on only together with the same call's `eax` at the same `Return`.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, HighHalf, Return, ReturnHints, Signature, ValueKind,
    analyze_frame, caller_site, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G32: u64 = ORIGIN32 + 0x1000;

type Shape = Option<(ValueKind, u16, Confidence)>;

fn shape(r: Option<Return>) -> Shape {
    r.map(|r| (r.kind, r.size, r.confidence))
}

fn site(ssa: &SsaFunc) -> CallerSite {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let at = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).unwrap().addr;
    caller_site(ssa, &frame, &abi, at).expect("site")
}

fn sig_with(
    ssa: &SsaFunc,
    callees: &[(u64, &Signature)],
    callers: &[CallerSite],
    hints: &ReturnHints,
) -> Shape {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    shape(infer_signature_with(ssa, &frame, &abi, callees, callers, hints, budget()).value.ret)
}

/// Some callers seen, the result needed.
fn some_callers() -> ReturnHints {
    ReturnHints { demand: Demand::Read, ..Default::default() }
}

/// The callers given every call of the function, the result needed.
fn complete() -> ReturnHints {
    ReturnHints { callers_complete: true, ..some_callers() }
}

/// A found callee returning `Int:size`.
fn int_callee(size: u16) -> Signature {
    let mut g = Signature::bottom(&Abi::for_bits(32));
    g.confidence = Confidence::Confirmed;
    g.ret = Some(Return { kind: ValueKind::Int, size, confidence: Confidence::Confirmed });
    g
}

/// The calls and tails of `ssa`, by address.
fn exits_at(ssa: &SsaFunc, code: OpCode) -> Vec<u64> {
    ssa.blocks.iter().flat_map(|b| &b.ops).filter(|o| o.code == code).map(|o| o.addr).collect()
}

/// `mov ecx, [esi]; mov edx, [esi+4]; call g; mov [edi], eax; mov [edi+4],
/// edx`: the caller of a fastcall `make64(lo, hi)` storing both halves.
fn pair_reader() -> CallerSite {
    let s = site(&build(32, |a| {
        a.mov(ecx, dword_ptr(esi))?;
        a.mov(edx, dword_ptr(esi + 4))?;
        a.call(G32)?;
        a.mov(dword_ptr(edi), eax)?;
        a.mov(dword_ptr(edi + 4), edx)?;
        a.xor(eax, eax)?;
        a.ret()
    }));
    assert_eq!((s.ret_lo, s.ret_hi), (HighHalf::Read, HighHalf::Read), "{s:?}");
    s
}

/// `/LTCG` `push edx; call f; add esp, 4; mov ecx, [edx+5]; ..`: a caller
/// keeping a pointer in `edx` across the call (`getgclist`'s).
fn keeper() -> CallerSite {
    let s = site(&build(32, |a| {
        a.push(edx)?;
        a.call(G32)?;
        a.add(esp, 4)?;
        a.mov(ecx, dword_ptr(edx + 5))?;
        a.add(eax, ecx)?;
        a.mov(dword_ptr(ebx), eax)?;
        a.xor(eax, eax)?;
        a.ret()
    }));
    assert_eq!(s.ret_hi, HighHalf::Read, "{s:?}");
    s
}

#[test]
fn x86_an_edx_passed_through_proves_no_width() {
    // review a84fc72a #6/#9: `unsigned __int64 __fastcall make64(unsigned lo,
    // unsigned hi) { return ((unsigned __int64)hi << 32) | lo; }` is `mov
    // eax, ecx; ret`, `hi` left in `edx`; a Delphi register-convention
    // `MakeInt64(Lo, Hi)` is a bare `ret`. A caller reading `edx` reads the
    // high half there as well as its own `edx` kept across an `/LTCG` call:
    // the callee keeps `edx`, so the reader widens nothing — and confirms
    // nothing either (was `Int:4 Confirmed`).
    let reads = [pair_reader()];
    let make64 = build(32, |a| {
        a.mov(eax, ecx)?;
        a.ret()
    });
    let word = Some((ValueKind::Int, 4, Confidence::Hypothesis));
    assert_eq!(sig_with(&make64, &[], &reads, &some_callers()), word, "make64");
    assert_eq!(sig_with(&make64, &[], &reads, &complete()), word, "make64, every caller");
    let bare = build(32, |a| a.ret());
    assert_eq!(sig_with(&bare, &[], &reads, &some_callers()), word, "a bare ret");
    // A callee computing `edx` itself: no caller keeps `edx` across it, and
    // the reader's `edx` is the high half.
    let writes = build(32, |a| {
        a.mov(eax, ecx)?;
        a.mov(edx, 5)?;
        a.ret()
    });
    let wide = Some((ValueKind::Int, 8, Confidence::Confirmed));
    assert_eq!(sig_with(&writes, &[], &reads, &some_callers()), wide, "edx written");
    // Without a reader of `edx` the word stands.
    let eax_only = site(&build(32, |a| {
        a.call(G32)?;
        a.mov(dword_ptr(edi), eax)?;
        a.xor(eax, eax)?;
        a.ret()
    }));
    let sure = Some((ValueKind::Int, 4, Confidence::Confirmed));
    assert_eq!(sig_with(&make64, &[], &[eax_only], &some_callers()), sure, "eax reader");
}

#[test]
fn x86_a_tail_or_a_call_that_may_keep_edx_proves_no_width() {
    // review a84fc72a #10: `/LTCG` `int f(o) { if (o->k) return g(o); return
    // o->n; }` — `cmp dword [ecx], 0; je z; jmp g; z: mov eax, [ecx+4];
    // ret` with `g` a found `int` never writing `edx`: the side tail turned
    // the kept `edx` off, and a caller reading its own `edx` made `f` `Int:8
    // Confirmed`.
    let reads = [keeper()];
    let g = int_callee(4);
    let tail = build(32, |a| {
        let mut z = a.create_label();
        a.cmp(dword_ptr(ecx), 0)?;
        a.je(z)?;
        a.jmp(G32)?;
        a.set_label(&mut z)?;
        a.mov(eax, dword_ptr(ecx + 4))?;
        a.ret()
    });
    let at = exits_at(&tail, OpCode::Branch);
    assert_eq!(at.len(), 1, "{at:?}");
    let word = Some((ValueKind::Int, 4, Confidence::Hypothesis));
    assert_eq!(sig_with(&tail, &[(at[0], &g)], &reads, &some_callers()), word, "side tail");
    // `edx` at the `Return` is what a found `int` callee left there (`g(o);
    // return o->n;`): that callee may keep it, the reader proves nothing.
    let call = build(32, |a| {
        a.push(ecx)?;
        a.call(G32)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esi))?;
        a.ret()
    });
    let at = exits_at(&call, OpCode::Call);
    let r = sig_with(&call, &[(at[0], &g)], &reads, &some_callers());
    assert_eq!(r.map(|r| r.2), Some(Confidence::Hypothesis), "call leaf: {r:?}");
    // A callee returning `edx:eax` there: its `edx` is the high half.
    let wide = int_callee(8);
    let r = sig_with(&call, &[(at[0], &wide)], &reads, &some_callers());
    assert_eq!(r, Some((ValueKind::Int, 8, Confidence::Confirmed)), "wide callee");
}

#[test]
fn x86_an_edx_handed_on_needs_the_same_call_s_eax_at_the_exit() {
    // review a84fc72a #2: `if (c) g(c); return 0;` — `g`'s `edx` merges with
    // the entry's at the `Return`, `eax` is the caller's own zero: `edx` is
    // a leftover, not handed on (was `Forwarded`, so every caller known no
    // longer narrowed `g`'s own upper word to the word).
    let merge = build(32, |a| {
        let mut l = a.create_label();
        a.test(ecx, ecx)?;
        a.je(l)?;
        a.push(ecx)?;
        a.call(G32)?;
        a.add(esp, 4)?;
        a.set_label(&mut l)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let merged = site(&merge);
    assert_eq!(merged.ret_hi, HighHalf::Unused, "{merged:?}");
    // `for (..) g(i); return 1;`.
    let looped = site(&build(32, |a| {
        let mut l = a.create_label();
        a.mov(esi, 10)?;
        a.set_label(&mut l)?;
        a.push(esi)?;
        a.call(G32)?;
        a.add(esp, 4)?;
        a.dec(esi)?;
        a.jne(l)?;
        a.mov(eax, 1)?;
        a.ret()
    }));
    assert_eq!(looped.ret_hi, HighHalf::Unused, "{looped:?}");
    // Two `Return`s: one hands `g`'s `eax` on beside an own `edx`, the other
    // leaves `g`'s `edx` beside an own `eax` — no exit returns both.
    let apart = site(&build(32, |a| {
        let mut b = a.create_label();
        a.call(G32)?;
        a.test(ecx, ecx)?;
        a.je(b)?;
        a.xor(edx, edx)?;
        a.ret()?;
        a.set_label(&mut b)?;
        a.mov(eax, 1)?;
        a.ret()
    }));
    assert_eq!((apart.ret_lo, apart.ret_hi), (HighHalf::Forwarded, HighHalf::Unused), "{apart:?}");
    // `g` = `mov eax, [esp+4]; imul dword [esp+8]; ret`: the product's upper
    // word nobody reads. Every caller known, none reading or handing on
    // `edx`: the word — a guess against the own upper word: the callers
    // prove only that this image needs the low word (C truncates a 64-bit
    // result its caller knows fits).
    let g = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.imul(dword_ptr(esp + 8))?;
        a.ret()
    });
    let reader = site(&build(32, |a| {
        a.push(ecx)?;
        a.call(G32)?;
        a.add(esp, 4)?;
        a.mov(dword_ptr(ebx), eax)?;
        a.xor(eax, eax)?;
        a.ret()
    }));
    let guess = Some((ValueKind::Int, 4, Confidence::Hypothesis));
    let r = sig_with(&g, &[], &[reader.clone(), merged.clone()], &complete());
    assert_eq!(r, guess, "{r:?}");
    let one = std::slice::from_ref(&reader);
    assert_eq!(sig_with(&g, &[], one, &some_callers()).map(|r| r.1), Some(8));
    // `_aullrem`'s word divisor path (MASM CRT, `edx:eax` = the 64-bit
    // remainder): `xor edx, edx; div ecx; ..; mov eax, edx; xor edx, edx;
    // ret 16`. `hashint` reads `eax` alone of `ui % ((sizenode(t)-1)|1)`:
    // the word, a guess (was `Int:4 Confirmed`).
    let rem = build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 12))?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.xor(edx, edx)?;
        a.div(ecx)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.div(ecx)?;
        a.mov(eax, edx)?;
        a.xor(edx, edx)?;
        a.ret_1(16)
    });
    assert_eq!(sig_with(&rem, &[], &[reader.clone(), merged], &complete()), guess, "_aullrem");
    // A word of its own (`mov eax, [esp+4]; ret`) the same callers confirm.
    let word = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    let sure = Some((ValueKind::Int, 4, Confidence::Confirmed));
    assert_eq!(sig_with(&word, &[], &[reader], &complete()), sure, "own word");
}
