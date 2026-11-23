//! A direct indexed frame access (`[esp+ecx*4]`, `buf[i] = x` with no
//! escaping address) touches an unknown element of the array at its base.
//!
//! The frame model counts it on every slot above the base up to the region
//! top (`frame::stack_slots` `reach_above`), so no neighbour looks unread —
//! an `Outgoing` slot whose stores High dropped. The printer holds the
//! array, from the lower of the printed stack term and the base up to the
//! top, in one C byte array like an escaped object's: a known-offset
//! neighbour is a byte of it, never a separate scalar the indexed store
//! misses or the indexed load reads stale. Without a bounded object (an
//! incoming argument) the printer refuses.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::frame::SlotKind;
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

fn refused(c: &Decompiled) -> bool {
    c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal)
}

/// x86 /O2 (FPO): `buf[4]` at `esp`, a scalar at `esp+16` between it and the
/// return address; only `buf[0]` is written by a known offset. `buf[i] = x`
/// with `i == 4` overwrites the scalar on the machine: the scalar is a byte
/// of the array up to the frame top, and `return` reads it there.
#[test]
fn x86_o2_an_indexed_store_holds_the_scalar_above_in_its_array() {
    let c = printed(32, |a| {
        a.sub(esp, 20)?;
        a.mov(dword_ptr(esp + 16), 7)?;
        a.mov(dword_ptr(esp), 1)?;
        a.mov(ecx, dword_ptr(esp + 24))?;
        a.mov(eax, dword_ptr(esp + 28))?;
        a.mov(dword_ptr(esp + ecx * 4), eax)?;
        a.mov(eax, dword_ptr(esp + 16))?;
        a.add(esp, 20)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("uint8_t __vect_frame_s_m20[20]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_store4(__vect_frame_s_m20, 16, 7);"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m20, 16)"), "{t}");
    assert!(!t.contains("uint32_t s_m4"), "{t}");
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
}

/// x86 /Od (EBP frame): the array lies at `ebp-24`, below the printed stack
/// term `ebp` (offset −4), and is reached only by index. The C array starts
/// at the base (−28), so `&arr[24] + i*4 - 24` stays inside it, and holds
/// the scalar at `ebp-4` that `buf[5]` overwrites.
#[test]
fn x86_od_an_indexed_store_below_the_frame_pointer_starts_the_array_at_its_base() {
    let code = |a: &mut CodeAssembler| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 24)?;
        a.mov(dword_ptr(ebp - 4), 7)?;
        a.mov(ecx, dword_ptr(ebp + 8))?;
        a.mov(eax, dword_ptr(ebp + 12))?;
        a.mov(dword_ptr(ebp + ecx * 4 - 24), eax)?;
        a.mov(eax, dword_ptr(ebp - 4))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    };
    // The frame model's object stops under the saved `ebp`: the scalar is
    // reached, the save slot is not.
    let frame = analyze_frame(&build(32, code), &Abi::for_bits(32), budget()).value;
    let at = |k: i64| frame.slots.iter().find(|s| s.offset == k).expect("slot");
    assert!(at(-8).reached && at(-8).reads == 1, "{:?}", at(-8));
    assert!(matches!(at(-4).kind, SlotKind::Saved { .. }) && !at(-4).reached, "{:?}", at(-4));
    let c = printed(32, code);
    let t = &c.text;
    assert!(t.contains("uint8_t __vect_frame_s_m28[28]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("&__vect_frame_s_m28[24]"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m28, 20)"), "{t}");
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
}

/// The audit's F3 shape (x86 /O2): `buf[1..3]` are written by known
/// offsets and read only through `buf[i]` after a call whose argument
/// window covers them. They are read (reached by the indexed load), so not
/// `Outgoing`, and their stores stay in the C.
#[test]
fn x86_o2_slots_above_an_indexed_load_are_read_and_their_stores_kept() {
    let code = |a: &mut CodeAssembler| {
        a.sub(esp, 16)?;
        a.mov(dword_ptr(esp), 1)?;
        a.mov(dword_ptr(esp + 4), 2)?;
        a.mov(dword_ptr(esp + 8), 3)?;
        a.mov(dword_ptr(esp + 12), 4)?;
        a.push(0)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 20))?;
        a.mov(eax, dword_ptr(esp + eax * 4))?;
        a.add(esp, 16)?;
        a.ret()
    };
    let frame = analyze_frame(&build(32, code), &Abi::for_bits(32), budget()).value;
    for k in [-12, -8, -4] {
        let s = frame.slots.iter().find(|s| s.offset == k).expect("slot");
        assert!(s.kind == SlotKind::Local && s.reads > 0 && s.opaque(), "{s:?}");
    }
    let c = printed(32, code);
    let t = &c.text;
    for (d, v) in [(4, 2), (8, 3), (12, 4)] {
        assert!(t.contains(&format!("__vect_frame_store4(__vect_frame_s_m16, {d}, {v});")), "{t}");
    }
    assert!(t.contains("uint8_t __vect_frame_s_m16[16]; /* frame top: 0 */"), "{t}");
}

/// x64: `buf` at `rsp+8`, a scalar at `rsp+32`; `buf[i] = x` may overwrite
/// it, so the array reaches the frame top and holds it.
#[test]
fn x64_an_indexed_store_holds_the_scalar_above_in_its_array() {
    let c = printed(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.mov(dword_ptr(rsp + 8), 1)?;
        a.movsxd(rcx, ecx)?;
        a.mov(dword_ptr(rsp + rcx * 4 + 8), edx)?;
        a.mov(eax, dword_ptr(rsp + 32))?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("uint8_t __vect_frame_s_m40[40]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m40, 32)"), "{t}");
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
}

/// x64: an indexed load next to a scalar store: `return buf[i]` may read the
/// scalar, so its store lands in the array the load reads.
#[test]
fn x64_an_indexed_load_reads_the_scalar_from_its_array() {
    let c = printed(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 8), 1)?;
        a.mov(dword_ptr(rsp + 20), 7)?;
        a.movsxd(rcx, ecx)?;
        a.mov(eax, dword_ptr(rsp + rcx * 4 + 8))?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("uint8_t __vect_frame_s_m40[40]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_store4(__vect_frame_s_m40, 20, 7);"), "{t}");
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
}

/// An indexed read of the incoming arguments: the object's top is not
/// known (the caller's arguments run on), so no C array holds it — a
/// refusal, not a read past the declared bytes.
#[test]
fn x86_an_indexed_incoming_argument_read_is_refused() {
    let c = printed(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(esp + ecx * 4 + 8))?;
        a.ret()
    });
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// `buf[1] = 5; g(); buf[i] = r;` (x86 /O2): `buf[1]` lies in `g`'s argument
/// window and is only written, but the indexed store reaches it — an
/// element, not `g`'s argument, and its store stays in the C.
#[test]
fn x86_a_slot_reached_by_an_indexed_store_is_no_outgoing_argument() {
    let code = |a: &mut CodeAssembler| {
        a.sub(esp, 16)?;
        a.mov(dword_ptr(esp + 4), 5)?;
        a.call(0x40_2000)?;
        a.mov(ecx, dword_ptr(esp + 20))?;
        a.mov(dword_ptr(esp + ecx * 4), eax)?;
        a.add(esp, 16)?;
        a.ret()
    };
    let frame = analyze_frame(&build(32, code), &Abi::for_bits(32), budget()).value;
    let s = frame.slots.iter().find(|s| s.offset == -12).expect("slot");
    assert!(s.reached && s.opaque(), "{s:?}");
    assert!(frame.calls.iter().all(|c| c.stack_args.is_empty()), "{:?}", frame.calls);
    let c = printed(32, code);
    assert!(c.text.contains("__vect_frame_store4(__vect_frame_s_m16, 4, 5);"), "{}", c.text);
}

/// MSVC x86 /O2 pushes callee-saved registers below the locals and then
/// addresses `buf` from the new `esp`: the printed stack term lies below a
/// save slot, the base above it. The array's top comes from its base, so the
/// save slot is a byte of the one C array, not its end — no refusal, and the
/// scalar above is in the array too.
#[test]
fn x86_o2_a_save_slot_between_the_stack_term_and_the_base_is_inside_the_array() {
    let c = printed(32, |a| {
        a.sub(esp, 16)?;
        a.mov(dword_ptr(esp + 12), 7)?;
        a.push(esi)?;
        a.push(edi)?;
        a.mov(esi, dword_ptr(esp + 28))?;
        a.mov(eax, dword_ptr(esp + 32))?;
        a.mov(dword_ptr(esp + esi * 4 + 8), eax)?;
        a.mov(eax, dword_ptr(esp + 20))?;
        a.pop(edi)?;
        a.pop(esi)?;
        a.add(esp, 16)?;
        a.ret()
    });
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("uint8_t __vect_frame_s_m24[24]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m24, 20)"), "{t}");
}
