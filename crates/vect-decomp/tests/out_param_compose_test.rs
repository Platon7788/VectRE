//! Out-parameters written by a callee (`luaL_checklstring` hands `len` to
//! `lua_tolstring`), written field by field (`p->a = 0; p->b = 1;`), and a
//! pointer left in `edx` by a function returning a word.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Convention, OutParam, Param, ParamLoc, Signature, ValueKind, analyze_frame,
    infer_signature,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = ORIGIN32 + 0x1000;

/// `void g(int *out)`, cdecl, writing `*out` (4 bytes) when `with_out`.
fn g_sig(with_out: bool) -> Signature {
    let mut s = Signature::bottom(&Abi::for_bits(32));
    s.convention = Convention::Cdecl;
    s.convention_confidence = Confidence::Confirmed;
    s.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    if with_out {
        s.out_params.push(OutParam { index: 0, size: 4 });
    }
    s.confidence = Confidence::Confirmed;
    s
}

fn call_at(ssa: &SsaFunc) -> u64 {
    ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).expect("a call").addr
}

fn out_params(ssa: &SsaFunc, callees: &[(u64, &Signature)]) -> Vec<OutParam> {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let p = infer_signature(ssa, &frame, &abi, callees, &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value.out_params
}

/// `f(a, b, len) { g(len); return 0; }`, cdecl; `clobber` overwrites the
/// argument slot between the push and the call.
fn forwarding(clobber: bool) -> SsaFunc {
    build(32, |a| {
        a.mov(eax, dword_ptr(esp + 12))?;
        a.push(eax)?;
        if clobber {
            a.mov(dword_ptr(esp), 0)?;
        }
        a.call(G)?;
        a.add(esp, 4)?;
        a.xor(eax, eax)?;
        a.ret()
    })
}

#[test]
fn a_pointer_handed_to_a_callee_writing_through_it_is_written() {
    let ssa = forwarding(false);
    let g = g_sig(true);
    assert_eq!(out_params(&ssa, &[(call_at(&ssa), &g)]), vec![OutParam { index: 2, size: 4 }]);
}

#[test]
fn a_callee_without_the_fact_or_an_overwritten_slot_proves_nothing() {
    let ssa = forwarding(false);
    let g = g_sig(false);
    assert_eq!(out_params(&ssa, &[(call_at(&ssa), &g)]), vec![]);
    let clobbered = forwarding(true);
    let g = g_sig(true);
    assert_eq!(out_params(&clobbered, &[(call_at(&clobbered), &g)]), vec![]);
}

#[test]
fn fields_written_one_by_one_make_the_prefix() {
    // `p->a = 0; p->b = 1; return 0;`
    let ssa = build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(ecx), 0)?;
        a.mov(dword_ptr(ecx + 4), 1)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_eq!(out_params(&ssa, &[]), vec![OutParam { index: 0, size: 8 }]);
}

#[test]
fn a_field_read_first_is_left_out_of_the_prefix() {
    // `p->a = p->b; p->b = 0;` — `b` is the caller's input.
    let ssa = build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(ecx + 4))?;
        a.mov(dword_ptr(ecx), edx)?;
        a.mov(dword_ptr(ecx + 4), 0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_eq!(out_params(&ssa, &[]), vec![OutParam { index: 0, size: 4 }]);
}

#[test]
fn a_pointer_left_in_edx_of_a_word_return_is_no_return() {
    // x86 /Od: `mov edx, [p]; mov [edx], 0; mov eax, 1; ret` — `edx` is no
    // result of a function returning a word.
    let ssa = build(32, |a| {
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(edx), 0)?;
        a.mov(eax, 1)?;
        a.ret()
    });
    assert_eq!(out_params(&ssa, &[]), vec![OutParam { index: 0, size: 4 }]);
}

/// `luaL_buffinit`-like: `B->b = &B->init; B->n = 0;` then `B` handed to
/// an unknown callee; `before` writes `B->n` only after the call.
fn filled_then_leaked(before: bool) -> SsaFunc {
    build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.lea(eax, dword_ptr(ecx + 8))?;
        a.mov(dword_ptr(ecx), eax)?;
        if before {
            a.mov(dword_ptr(ecx + 4), 0)?;
        }
        a.push(ecx)?;
        a.call(G)?;
        a.add(esp, 4)?;
        if !before {
            a.mov(ecx, dword_ptr(esp + 4))?;
            a.mov(dword_ptr(ecx + 4), 0)?;
        }
        a.xor(eax, eax)?;
        a.ret()
    })
}

#[test]
fn a_pointer_leaked_after_the_prefix_is_written_keeps_the_prefix() {
    let ssa = filled_then_leaked(true);
    assert_eq!(out_params(&ssa, &[]), vec![OutParam { index: 0, size: 8 }]);
}

#[test]
fn a_leak_cuts_the_prefix_to_what_was_written_before_it() {
    let ssa = filled_then_leaked(false);
    assert_eq!(out_params(&ssa, &[]), vec![OutParam { index: 0, size: 4 }]);
}

/// `g(p)` with `p` in `ecx`, then `*p = 0`.
fn in_a_register() -> SsaFunc {
    build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.call(G)?;
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(edx), 0)?;
        a.xor(eax, eax)?;
        a.ret()
    })
}

#[test]
fn a_pointer_in_an_argument_register_at_a_call_leaks_there() {
    let ssa = in_a_register();
    assert_eq!(out_params(&ssa, &[]), vec![]);
}

#[test]
fn a_callee_taking_nothing_in_the_register_does_not_read_it() {
    let ssa = in_a_register();
    let mut g = Signature::bottom(&Abi::for_bits(32));
    g.convention = Convention::Cdecl;
    g.convention_confidence = Confidence::Confirmed;
    g.confidence = Confidence::Confirmed;
    assert_eq!(out_params(&ssa, &[(call_at(&ssa), &g)]), vec![OutParam { index: 0, size: 4 }]);
}

/// `f(L, B)`: fills `B`, swaps the arguments in place for a tail call
/// (`mov [esp+8], ecx` with `ecx` loaded from `[esp+8]`), then leaks `B`
/// into `*L` and returns it in `eax`; `other` writes a different value into
/// `B`'s slot instead.
fn swapped_for_a_tail(other: bool) -> SsaFunc {
    build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 8))?;
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(ecx), 0)?;
        if other {
            a.mov(dword_ptr(esp + 8), edx)?;
        } else {
            a.mov(dword_ptr(esp + 8), ecx)?;
        }
        a.mov(eax, dword_ptr(esp + 8))?;
        a.mov(dword_ptr(edx), eax)?;
        a.ret()
    })
}

#[test]
fn an_argument_written_back_with_its_own_value_stays_the_parameter() {
    let ssa = swapped_for_a_tail(false);
    assert_eq!(
        out_params(&ssa, &[]),
        vec![OutParam { index: 0, size: 4 }, OutParam { index: 1, size: 4 }]
    );
    let ssa = swapped_for_a_tail(true);
    assert_eq!(out_params(&ssa, &[]), vec![]);
}

#[test]
fn a_pointer_pushed_before_the_fields_leaks_at_the_call() {
    // `luaL_buffinitsize`: `push B`, then `B->a = 0; B->b = 1;`, then
    // `g(B)` — the callee sees the pushed slot only at the call.
    let ssa = build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.push(ecx)?;
        a.mov(dword_ptr(ecx), 0)?;
        a.mov(dword_ptr(ecx + 4), 1)?;
        a.call(G)?;
        a.add(esp, 4)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_eq!(out_params(&ssa, &[]), vec![OutParam { index: 0, size: 8 }]);
}
