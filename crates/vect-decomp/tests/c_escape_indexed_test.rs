//! A frame address that reaches a call through pointer-preserving
//! arithmetic — `f(&buf[i])` (`lea ecx, [esp+eax*4+16]`), an over-aligned
//! local (`lea rcx, [rsp+63]; and rcx, -64`) — is still an escape of its
//! stack base: the array is widened up to the frame top like `f(&buf)`, so
//! the callee's writes stay inside the one C array that also holds the
//! neighbouring locals. Arithmetic that yields no address (`cookie ^ rsp`)
//! widens nothing (`c_escape_extent_test`).
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c,
};

fn printed(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Decompiled {
    let ssa = build(bits, f);
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let mut sig = Signature::bottom(&abi);
    sig.ret = Some(Return {
        kind: ValueKind::Int,
        size: (bits / 8) as u16,
        confidence: Confidence::Confirmed,
    });
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    emit_c(&high.value, &st.value, &sig, ssa.entry_addr, bits, None)
}

fn undefined(c: &Decompiled) -> Option<&vect_decomp::Diagnostic> {
    c.diagnostics.iter().find(|d| d.kind == DiagnosticKind::UndefinedRead)
}

/// x86 `f(&buf[i])` with a neighbouring local written before the call and
/// read after it. The callee may write anywhere in the local area above the
/// base, the neighbour included: the base's array reaches the frame top and
/// holds the neighbour, so the C reads what the callee left there — never a
/// stale separate scalar.
#[test]
fn x86_an_indexed_address_widens_its_base_to_the_frame_top() {
    let c = printed(32, |a| {
        a.sub(esp, 32)?;
        a.mov(dword_ptr(esp + 28), 5)?;
        a.mov(eax, dword_ptr(0x40_4000))?;
        a.lea(ecx, dword_ptr(esp + eax * 4 + 8))?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 28))?;
        a.add(esp, 32)?;
        a.ret()
    });
    let t = &c.text;
    // esp = entry − 32, the neighbour = −4, the return address 0. High
    // spells the address `(esp + i * 4) + 8`: the stack base is `esp`
    // itself, so the object reaches from the frame bottom.
    assert!(t.contains("uint8_t __vect_frame_s_m32[32]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("((uint32_t)&__vect_frame_s_m32[0] + "), "{t}");
    assert!(t.contains("__vect_frame_store4(__vect_frame_s_m32, 28, 5);"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m32, 28)"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// x64 over-aligned local (`__declspec(align(64))`): `lea rcx, [rsp+63];
/// and rcx, -64; call memset`. The aligned address lies in `[rsp, rsp+63]`:
/// the array starts at the lowest byte the mask may round down to and
/// reaches the frame top.
///
/// The local at `[rsp+32]`, below the masked base, keeps the frame model
/// from taking the mask for a realigned frame (`frame::realign`); with that
/// model the frame top is not known and nothing is widened (the case of
/// `c_escape_extent_test::without_a_known_frame_top_…`).
#[test]
fn x64_an_aligned_local_passed_to_a_call_is_widened() {
    let c = printed(64, |a| {
        a.sub(rsp, 168)?;
        a.mov(dword_ptr(rsp + 32), 3)?;
        a.mov(dword_ptr(rsp + 140), 7)?;
        a.lea(rcx, qword_ptr(rsp + 0x3f))?;
        a.and(rcx, -64)?;
        a.xor(edx, edx)?;
        a.mov(r8d, 64)?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 140))?;
        a.add(rsp, 168)?;
        a.ret()
    });
    let t = &c.text;
    // rsp = entry − 168: the base rsp + 63 = −105, rounded down to ≥ −168;
    // the neighbour rsp + 140 = −28. The call's own return-address slot
    // (−176) touches the bottom and joins the array.
    assert!(t.contains("uint8_t __vect_frame_s_m176[176]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("&__vect_frame_s_m176[71] & "), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m176, 148)"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}
