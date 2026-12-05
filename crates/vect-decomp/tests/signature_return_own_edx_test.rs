//! Review c9a9b390: on x86 an exit's `edx` is the function's own only by
//! what it positively is — a constant, an import's or an indirect call's
//! result, an operation of own values, a frame slot below the incoming
//! argument area that nothing but the function's placed stores may write.
//! Every other value may be what an `/LTCG` caller keeping `edx` across
//! the call (`push edx; call f; ..; mov ecx, [edx+5]`) handed in and reads
//! back: a pointer to the argument area kept in a local (`va_list`) or a
//! global, a found callee's result whatever it takes (a global it reads,
//! the argument's address), the high part of a computed `Piece` (`div`'s
//! dividend `edx:eax`).
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::signature::ret_proof_violations;
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, HighHalf, ImportRegs, Param, ParamLoc, Return,
    ReturnHints, Signature, ValueKind, analyze_frame, caller_site, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G32: u64 = ORIGIN32 + 0x1000;

/// `/LTCG` `push edx; call f; add esp, 4; mov ecx, [edx+5]; ..`: a caller
/// keeping a pointer in `edx` across the call.
fn keeper() -> CallerSite {
    let ssa = build(32, |a| {
        a.push(edx)?;
        a.call(G32)?;
        a.add(esp, 4)?;
        a.mov(ecx, dword_ptr(edx + 5))?;
        a.add(eax, ecx)?;
        a.mov(dword_ptr(ebx), eax)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let at = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).unwrap().addr;
    let s = caller_site(&ssa, &frame, &abi, at).expect("site");
    assert_eq!(s.ret_hi, HighHalf::Read, "{s:?}");
    s
}

/// The return of `ssa` read by [`keeper`], its first call to `callee`
/// (`None`: an import or no call); its indirect calls through import
/// slots.
fn x86(ssa: &SsaFunc, callee: Option<&Signature>) -> Signature {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let at =
        ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).map(|o| o.addr);
    let callees: Vec<(u64, &Signature)> = match (callee, at) {
        (Some(g), Some(at)) => vec![(at, g)],
        _ => Vec::new(),
    };
    // Every `call [m]` here is through an import slot.
    let imports: Vec<(u64, ImportRegs)> = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| o.code == OpCode::CallInd)
        .map(|o| (o.addr, ImportRegs::ANY))
        .collect();
    let hints = ReturnHints { demand: Demand::Read, imports, ..Default::default() };
    let s = infer_signature_with(ssa, &frame, &abi, &callees, &[keeper()], &hints, budget()).value;
    assert!(ret_proof_violations(&s, 32).is_empty(), "{s:?}");
    s
}

fn confirmed(s: &Signature) -> bool {
    s.ret.is_some_and(|r| r.confidence == Confidence::Confirmed)
}

/// A found callee `int g(..)`, `Confirmed`: a stack parameter (`stack`) or
/// none.
fn found_int(stack: bool) -> Signature {
    let abi = Abi::for_bits(32);
    let mut g = Signature::bottom(&abi);
    g.confidence = Confidence::Confirmed;
    g.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    if stack {
        g.params.push(Param {
            index: 0,
            loc: ParamLoc::Stack { offset: 4 },
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Confirmed,
        });
    }
    g
}

#[test]
fn x86_a_pointer_to_the_argument_area_through_memory_is_the_caller_s() {
    // #1, /Od `va_arg`: the address of the argument area kept in a local,
    // reloaded, dereferenced — the keeper's pushed `edx`.
    let va_list = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 4)?;
        a.lea(eax, dword_ptr(ebp + 8))?;
        a.mov(dword_ptr(ebp - 4), eax)?;
        a.mov(ecx, dword_ptr(ebp - 4))?;
        a.mov(edx, dword_ptr(ecx))?;
        a.mov(eax, dword_ptr(edx))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&va_list, None)), "va_list");
    // The same pointer kept in a global.
    let global = build(32, |a| {
        a.lea(eax, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(0x50_0000u32), eax)?;
        a.mov(ecx, dword_ptr(0x50_0000u32))?;
        a.mov(edx, dword_ptr(ecx))?;
        a.mov(eax, dword_ptr(edx))?;
        a.ret()
    });
    assert!(!confirmed(&x86(&global, None)), "through a global");
}

#[test]
fn x86_a_found_callee_s_result_is_never_own() {
    // #2a: the argument's address handed to `int g(int *p) { return *p; }`.
    let address = build(32, |a| {
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(G32 + 0x100)?;
        a.add(esp, 4)?;
        a.mov(edx, eax)?;
        a.mov(eax, 1)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&address, Some(&found_int(true)))), "&argument");
    // #2b: the entry `edx` stored to a global a parameterless `g` reads.
    let global = build(32, |a| {
        a.mov(dword_ptr(0x50_0000u32), edx)?;
        a.call(G32 + 0x100)?;
        a.mov(edx, eax)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&global, Some(&found_int(false)))), "global");
    // The caller may have stored its `edx` there itself: nothing of `f`'s
    // own handed to `g` proves nothing either.
    let nothing = build(32, |a| {
        a.call(G32 + 0x100)?;
        a.mov(edx, eax)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&nothing, Some(&found_int(false)))), "no input");
    // An import handed nothing of the caller's — `ecx` and `edx`, which it
    // may take or leave as they are, cleared: its result is own.
    let import = build(32, |a| {
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.call(dword_ptr(0x50_1000u32))?;
        a.cdq()?;
        a.ret()
    });
    let s = x86(&import, None);
    assert!(confirmed(&s), "an import: {s:?}");
}

#[test]
fn x86_the_high_part_of_a_computed_piece_feeds_it() {
    // #3: `div ecx` of the entry `edx:eax` — the remainder depends on the
    // entry `edx` through the dividend's high part.
    let div = build(32, |a| {
        a.mov(eax, 5)?;
        a.mov(ecx, 10)?;
        a.div(ecx)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&div, None)), "div of the entry edx");
    // The dividend own (the `eax` of an import handed nothing of the
    // caller's, `xor edx, edx`): the remainder is the function's.
    let zeroed = build(32, |a| {
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.call(dword_ptr(0x50_1000u32))?;
        a.mov(ecx, 10)?;
        a.xor(edx, edx)?;
        a.div(ecx)?;
        a.ret()
    });
    let s = x86(&zeroed, None);
    assert!(confirmed(&s), "own dividend: {s:?}");
}

#[test]
fn x86_a_slot_a_pointer_may_write_reads_nothing_back() {
    // #6: an import's `edx` saved, the save slot's address laundered
    // through a global and the entry `esi` stored through it, then popped:
    // the exact round trip to the import's `edx` is broken — the value is
    // the caller's `esi`.
    let laundered = build(32, |a| {
        a.mov(esi, edx)?;
        a.call(dword_ptr(0x50_1000u32))?;
        a.push(edx)?;
        a.mov(dword_ptr(0x50_0000u32), esp)?;
        a.mov(eax, dword_ptr(0x50_0000u32))?;
        a.mov(dword_ptr(eax), esi)?;
        a.pop(edx)?;
        a.mov(eax, 1)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&laundered, None)), "laundered pointer");
    // The entry `esi` stored at an index into the frame (`[esp+ecx*4]`,
    // anywhere in it): the save slot may hold it.
    let indexed = build(32, |a| {
        a.call(dword_ptr(0x50_1000u32))?;
        a.push(edx)?;
        a.mov(ecx, dword_ptr(esp + 8))?;
        a.mov(dword_ptr(esp + ecx * 4), esi)?;
        a.pop(edx)?;
        a.mov(eax, 1)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&indexed, None)), "indexed store");
    // The save slot's address handed to a call, the entry `esi` stored
    // through another pointer: either may have written the slot.
    let escaped = build(32, |a| {
        a.call(dword_ptr(0x50_1000u32))?;
        a.push(edx)?;
        a.mov(eax, esp)?;
        a.push(eax)?;
        a.call(dword_ptr(0x50_1004u32))?;
        a.add(esp, 4)?;
        a.mov(dword_ptr(ebx), esi)?;
        a.pop(edx)?;
        a.mov(eax, 1)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&escaped, None)), "escaped save slot");
    // A found callee's `edx:eax`, `Confirmed` (its `edx` no value of the
    // caller's), saved; the slot's address stored to a global and the
    // entry `esi` stored through a pointer: the slot may hold `esi`.
    let mut wide = found_int(false);
    wide.ret = Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed });
    let stored = build(32, |a| {
        a.call(G32 + 0x100)?;
        a.push(edx)?;
        a.mov(dword_ptr(0x50_0000u32), esp)?;
        a.mov(dword_ptr(ebx), esi)?;
        a.pop(edx)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&stored, Some(&wide))), "stored through a pointer");
    // The same slot with no store through a pointer: the `edx` of an
    // import handed nothing of the caller's.
    let kept = build(32, |a| {
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.call(dword_ptr(0x50_1000u32))?;
        a.push(edx)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.mov(eax, dword_ptr(eax))?;
        a.pop(edx)?;
        a.ret()
    });
    let s = x86(&kept, None);
    assert!(confirmed(&s), "round trip: {s:?}");
}

#[test]
fn x86_a_local_a_callee_may_write_is_no_own_value() {
    // `__int64 v; get(&v); return v;` — `get` (an import: `memcpy` from a
    // pointer the caller handed in) may write anything of the caller's.
    let local_out = build(32, |a| {
        a.sub(esp, 8)?;
        a.mov(eax, esp)?;
        a.push(eax)?;
        a.call(dword_ptr(0x50_1000u32))?;
        a.add(esp, 4)?;
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(esp))?;
        a.add(esp, 8)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&local_out, None)), "local written by a callee");
    // An import's `edx` saved in a slot nothing else is stored to, the
    // slot's address handed to another call, loaded back: no exact round
    // trip to the first import's `edx` — the call may have written the
    // slot (#6).
    let saved = build(32, |a| {
        a.call(dword_ptr(0x50_1000u32))?;
        a.sub(esp, 8)?;
        a.mov(dword_ptr(esp), edx)?;
        a.mov(ecx, esp)?;
        a.push(ecx)?;
        a.call(dword_ptr(0x50_1004u32))?;
        a.add(esp, 4)?;
        a.mov(edx, dword_ptr(esp))?;
        a.add(esp, 8)?;
        a.ret()
    });
    assert!(!confirmed(&x86(&saved, None)), "save slot handed to a call");
    // The same local written by the function itself, no call: own.
    let own = build(32, |a| {
        a.sub(esp, 8)?;
        a.mov(dword_ptr(esp + 4), 3)?;
        a.mov(dword_ptr(esp), 4)?;
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(esp))?;
        a.add(esp, 8)?;
        a.ret()
    });
    let s = x86(&own, None);
    assert!(confirmed(&s), "own local: {s:?}");
}
