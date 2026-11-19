//! The C object of an escaped frame address: a local whose address a call
//! gets is declared up to the top of the local area above it (the return
//! address or the nearest callee-saved save slot), so whatever the callee
//! writes through the pointer stays inside that one C array. Without a known
//! top (a realigned frame, an incoming argument) the array reaches only the
//! highest byte the function accesses, and the reads after the call stay
//! undefined (`c_escape_unknown_top_test.rs`).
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

/// `lua_getinfo(L, "Sl", &ar)`: the callee fills the whole `lua_Debug`
/// while this function touches only `[rsp+32]` and, after the call, a field
/// at `[rsp+48]`. Both are one array from the escaped byte up to the return
/// address; the field read after the call is defined.
#[test]
fn a_slot_above_the_escape_is_part_of_its_object_and_defined_after_the_call() {
    let c = printed(64, |a| {
        a.sub(rsp, 72)?;
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 48))?;
        a.add(rsp, 72)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("&__vect_frame_s_m40[0] /* may be written by callee */"), "{t}");
    assert!(t.contains("uint8_t __vect_frame_s_m40[40]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m40, 16)"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// x86 with an `ebp` frame: the saved `ebp` sits right under the return
/// address; the escaped local's object reaches up to it, not over it.
#[test]
fn x86_the_object_stops_below_the_saved_frame_pointer() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 16)?;
        a.lea(eax, dword_ptr(ebp - 12))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(ebp - 8))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    // ebp = SP at entry − 4; ebp − 12 = −16; the save of ebp is at −4.
    assert!(t.contains("&__vect_frame_s_m16[0] /* may be written by callee */"), "{t}");
    assert!(t.contains("uint8_t __vect_frame_s_m16[12]; /* frame top: -4 */"), "{t}");
    // The pushed argument slot (esp − 4 = −24) is consumed by the call.
    assert!(!t.contains("s_m24"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// A realigned frame (`and esp, -16`) counts its offsets from the aligned
/// SP: the top of the local area is not known, the array is not widened and
/// the read after the call keeps its diagnostic with that reason.
#[test]
fn without_a_known_frame_top_the_read_after_the_call_stays_undefined() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.and(esp, -16)?;
        a.sub(esp, 16)?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("/* may be written by callee */"), "{t}");
    assert!(!t.contains("/* frame top: "), "{t}");
    assert!(t.contains("/* extent: highest accessed byte */"), "{t}");
    let d = undefined(&c).unwrap_or_else(|| panic!("нет UndefinedRead: {:?}\n{t}", c.diagnostics));
    assert!(d.message.contains("верх объекта не доказан"), "{}", d.message);
}

/// Win64: MSVC puts a small local in the function's own home area
/// (`[entry+8, entry+40)`, `size_t l` of `luaL_checklstring(L, 1, &l)`); its
/// object reaches the end of the home area, not the caller's stack
/// arguments above.
#[test]
fn x64_a_home_area_local_reaches_the_end_of_the_home_area() {
    let c = printed(64, |a| {
        a.sub(rsp, 40)?;
        a.lea(rcx, qword_ptr(rsp + 56))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 60))?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("&__vect_frame_s16[0] /* may be written by callee */"), "{t}");
    assert!(t.contains("uint8_t __vect_frame_s16[24]; /* frame top: 40 */"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// x86: the address of an incoming stack argument — its object's size is
/// not known here, so no top, and the read after the call stays undefined.
#[test]
fn x86_an_incoming_argument_address_has_no_top() {
    let c = printed(32, |a| {
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("/* may be written by callee */"), "{t}");
    assert!(!t.contains("/* frame top: "), "{t}");
    assert!(t.contains("/* extent: highest accessed byte */"), "{t}");
    let d = undefined(&c).unwrap_or_else(|| panic!("нет UndefinedRead: {:?}\n{t}", c.diagnostics));
    assert!(d.message.contains("верх объекта не доказан"), "{}", d.message);
}

/// The callee gets `&[rsp+32]`, whose object reaches the return address and
/// so holds `[rsp+40]`, where the function stores `&[rsp+64]` (a struct
/// with a pointer field). The function never reads `[rsp+40]` itself, but
/// the callee may: the store is printed into the escaped array, never
/// elided as a bookkeeping store of a dead slot.
#[test]
fn a_stack_address_stored_inside_an_escaped_object_is_printed() {
    let c = printed(64, |a| {
        a.sub(rsp, 88)?;
        a.lea(rax, qword_ptr(rsp + 64))?;
        a.mov(qword_ptr(rsp + 40), rax)?;
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 64))?;
        a.add(rsp, 88)?;
        a.ret()
    });
    let t = &c.text;
    // rsp + 32 = entry − 56, rsp + 40 = entry − 48, rsp + 64 = entry − 24.
    assert!(t.contains("&__vect_frame_s_m56[0] /* may be written by callee */"), "{t}");
    assert!(t.contains("uint8_t __vect_frame_s_m56[56]; /* frame top: 0 */"), "{t}");
    assert!(
        t.contains(
            "__vect_frame_store8(__vect_frame_s_m56, 8, (uint64_t)&__vect_frame_s_m56[32]);"
        ),
        "the store of &[rsp+64] into [rsp+40] vanished:\n{t}"
    );
}

/// x64 with `push rbx`: the save slot of `rbx` (entry − 8) is the nearest
/// save above the escaped local (entry − 24), so the local's object stops
/// under it — 16 bytes up to the save, not 24 up to the return address.
#[test]
fn x64_the_object_stops_below_the_nearest_save_slot() {
    let c = printed(64, |a| {
        a.push(rbx)?;
        a.sub(rsp, 48)?;
        a.mov(rbx, rcx)?;
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 40))?;
        a.add(rax, rbx)?;
        a.add(rsp, 48)?;
        a.pop(rbx)?;
        a.ret()
    });
    let t = &c.text;
    // rsp + 32 = entry − 56 + 32 = entry − 24; rbx is saved at entry − 8.
    assert!(t.contains("&__vect_frame_s_m24[0] /* may be written by callee */"), "{t}");
    assert!(t.contains("uint8_t __vect_frame_s_m24[16]; /* frame top: -8 */"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// H1: x86 `f(struct S s) { s.p = &loc; g(&s); }`. The callee gets the
/// address of the incoming struct, whose object has no known top, and reads
/// `s.p`: the store of `&loc` into it is printed, not elided as a
/// bookkeeping store of a slot this function never reads.
#[test]
fn an_address_store_beside_an_escape_without_a_top_is_printed() {
    let c = printed(32, |a| {
        a.sub(esp, 8)?;
        a.lea(eax, dword_ptr(esp))?;
        a.mov(dword_ptr(esp + 16), eax)?;
        a.lea(ecx, dword_ptr(esp + 12))?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 12)?;
        a.ret()
    });
    let t = &c.text;
    // esp = entry − 8: `&loc` = −8, `s` = +4, `s.p` = +8.
    assert!(t.contains("&__vect_frame_s4[0] /* may be written by callee */"), "{t}");
    assert!(
        t.contains("__vect_frame_store4(__vect_frame_s4, 4, (uint32_t)&__vect_frame_s_m8[0]);"),
        "the store of &loc into s.p vanished:\n{t}"
    );
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// H1 in a realigned frame (`and esp, -16`): no local has a known top, yet
/// the slot beside the escaped address belongs to the callee's object.
#[test]
fn an_address_store_beside_an_escape_in_a_realigned_frame_is_printed() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.and(esp, -16)?;
        a.sub(esp, 32)?;
        a.lea(eax, dword_ptr(esp))?;
        a.mov(dword_ptr(esp + 8), eax)?;
        a.lea(ecx, dword_ptr(esp + 4))?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("&__vect_frame_s_m52[4] /* may be written by callee */"), "{t}");
    assert!(
        t.contains("__vect_frame_store4(__vect_frame_s_m52, 8, (uint32_t)&__vect_frame_s_m52[0]);"),
        "the store beside the escaped address vanished:\n{t}"
    );
}

/// M1: `g(&item.Link)` after `item.ctx = &x` — the field lies below the
/// escaped address, and the callee may step back to the record
/// (`CONTAINING_RECORD`): the store is printed.
#[test]
fn an_address_store_below_the_escaped_address_is_printed() {
    let c = printed(64, |a| {
        a.sub(rsp, 152)?;
        a.lea(rax, qword_ptr(rsp + 136))?;
        a.mov(qword_ptr(rsp + 112), rax)?;
        a.lea(rcx, qword_ptr(rsp + 120))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 136))?;
        a.add(rsp, 152)?;
        a.ret()
    });
    let t = &c.text;
    // rsp = entry − 152: `item.ctx` = −40, `&item.Link` = −32, `&x` = −16.
    assert!(t.contains("&__vect_frame_s_m40[8] /* may be written by callee */"), "{t}");
    assert!(
        t.contains(
            "__vect_frame_store8(__vect_frame_s_m40, 0, (uint64_t)&__vect_frame_s_m40[24]);"
        ),
        "the store of &x into item.ctx vanished:\n{t}"
    );
}

/// M2: a read of the slot's upper half (`mov eax, [rsp+36]`) starts inside
/// the slot `[rsp+32, +8)`: the slot is read and its address store stays.
#[test]
fn a_read_overlapping_the_slot_keeps_its_address_store() {
    let c = printed(64, |a| {
        a.sub(rsp, 72)?;
        a.mov(qword_ptr(rsp + 32), 0)?;
        a.lea(rax, qword_ptr(rsp + 48))?;
        a.mov(qword_ptr(rsp + 32), rax)?;
        a.mov(eax, dword_ptr(rsp + 36))?;
        a.add(rsp, 72)?;
        a.ret()
    });
    let t = &c.text;
    assert!(
        t.contains("__vect_frame_store8(__vect_frame_s_m40, 0, (uint64_t)&__vect_frame_s_m24[0]);"),
        "the store read back through its upper half vanished:\n{t}"
    );
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m40, 4)"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// M3: the /GS cookie `cookie ^ rsp` only computes with the frame bottom's
/// address; it widens no area. The escaped `[rsp+32]` reaches the return
/// address (holding the cookie slot `[rsp+48]` on the way), but the locals
/// are not one frame-wide array starting at the frame bottom.
#[test]
fn the_gs_cookie_does_not_widen_the_frame_bottom() {
    let c = printed(64, |a| {
        a.sub(rsp, 56)?;
        a.mov(rax, qword_ptr(0x1_4000_8000u64))?;
        a.xor(rax, rsp)?;
        a.mov(qword_ptr(rsp + 48), rax)?;
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 32))?;
        a.mov(rcx, qword_ptr(rsp + 48))?;
        a.xor(rcx, rsp)?;
        a.mov(ebx, eax)?;
        a.call(0x1_4000_3000)?;
        a.mov(eax, ebx)?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let t = &c.text;
    // rsp = entry − 56: `[rsp+32]` = −24, the cookie `[rsp+48]` = −8.
    assert!(t.contains("&__vect_frame_s_m24[0] /* may be written by callee */"), "{t}");
    assert!(t.contains("uint8_t __vect_frame_s_m24[24]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_store8(__vect_frame_s_m24, 16, "), "{t}");
    assert_eq!(t.matches("/* frame top: ").count(), 1, "only the escaped local is widened:\n{t}");
    assert!(!t.contains("__vect_frame_s_m64[64]"), "no array from the frame bottom:\n{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// Two levels: the escaped object holds `&b`, and `b` holds `&c`. Both
/// stores are printed — `b` is reachable from the callee through the first.
#[test]
fn an_address_chain_through_an_escaped_object_is_printed() {
    let c = printed(64, |a| {
        a.sub(rsp, 104)?;
        a.lea(rax, qword_ptr(rsp + 64))?;
        a.mov(qword_ptr(rsp + 40), rax)?;
        a.lea(rax, qword_ptr(rsp + 88))?;
        a.mov(qword_ptr(rsp + 64), rax)?;
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.call(0x1_4000_2000)?;
        a.add(rsp, 104)?;
        a.ret()
    });
    let t = &c.text;
    // rsp = entry − 104: the object −72, `&b` stored at −64, `b` = −40
    // holding `&c` = −16.
    assert!(t.contains("&__vect_frame_s_m72[0] /* may be written by callee */"), "{t}");
    assert!(
        t.contains(
            "__vect_frame_store8(__vect_frame_s_m72, 8, (uint64_t)&__vect_frame_s_m72[32]);"
        ),
        "first level vanished:\n{t}"
    );
    assert!(
        t.contains(
            "__vect_frame_store8(__vect_frame_s_m72, 32, (uint64_t)&__vect_frame_s_m72[56]);"
        ),
        "second level vanished:\n{t}"
    );
}

/// No frame address leaves the function: the stored `esp` (`mov [ebp-8],
/// esp`, a slot nobody reads) is still elided as bookkeeping.
#[test]
fn a_bookkeeping_address_store_is_elided_when_nothing_escapes() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 12)?;
        a.mov(dword_ptr(ebp - 4), 5)?;
        a.mov(dword_ptr(ebp - 8), esp)?;
        a.mov(eax, dword_ptr(ebp - 4))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    // ebp = entry − 4: the slot ebp − 8 = −12, the stored esp = −16.
    assert!(!t.contains("s_m12"), "the bookkeeping store is printed:\n{t}");
    assert!(!t.contains("/* frame top: "), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// L1: a returned stack address prints as `&слот`, never as the name of an
/// unassigned variable, and it counts as an escape of its slot.
#[test]
fn a_returned_stack_address_is_printed_as_the_slot_address() {
    let c = printed(64, |a| {
        a.sub(rsp, 56)?;
        a.mov(qword_ptr(rsp + 40), rcx)?;
        a.lea(rax, qword_ptr(rsp + 40))?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("return (uint64_t)&__vect_frame_s_m16[0];"), "{t}");
    assert!(t.contains("uint8_t __vect_frame_s_m16[16]; /* frame top: 0 */"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// L1 on x86: the returned stack address is `(uint32_t)&слот`.
#[test]
fn x86_a_returned_stack_address_is_printed_as_the_slot_address() {
    let c = printed(32, |a| {
        a.sub(esp, 8)?;
        a.mov(dword_ptr(esp + 4), ecx)?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.add(esp, 8)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("return (uint32_t)&__vect_frame_s_m4[0];"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// A returned value that is no stack address prints by its name, not as
/// `&слот`, and takes no frame address.
#[test]
fn x86_a_returned_non_address_prints_by_name() {
    let c = printed(32, |a| {
        a.sub(esp, 8)?;
        a.mov(eax, dword_ptr(0x40_4000))?;
        a.add(eax, 1)?;
        a.add(esp, 8)?;
        a.ret()
    });
    let t = &c.text;
    let ret = t.lines().find(|l| l.trim_start().starts_with("return ")).unwrap_or_default();
    assert!(ret.trim_start().starts_with("return v"), "{t}");
    assert!(!t.contains('&'), "{t}");
}

/// M3 without any escape: `cookie ^ rsp` only computes with a frame address,
/// yet that value is out of this analysis' sight — the unread bookkeeping
/// store of `rsp` into a frame slot is not elided.
#[test]
fn a_computed_frame_address_keeps_a_bookkeeping_store() {
    let c = printed(64, |a| {
        a.sub(rsp, 56)?;
        a.mov(rax, qword_ptr(0x1_4000_8000u64))?;
        a.xor(rax, rsp)?;
        a.mov(qword_ptr(rsp + 48), rax)?;
        a.mov(qword_ptr(rsp + 40), rsp)?;
        a.mov(rcx, qword_ptr(rsp + 48))?;
        a.xor(rcx, rsp)?;
        a.call(0x1_4000_3000)?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let t = &c.text;
    // rsp = entry − 56; the slot rsp + 40 = −16. The store is printed. The
    // x64 `rsp` after `sub` is a High temporary, which after copy
    // propagation is no different from an `lea` of a local: it escapes, and
    // the frame from −64 up is one array.
    assert!(
        t.contains(
            "__vect_frame_store8(__vect_frame_s_m64, 48, (uint64_t)&__vect_frame_s_m64[8]);"
        ),
        "{t}"
    );
    assert!(t.contains("uint8_t __vect_frame_s_m64[64]; /* frame top: 0 */"), "{t}");
}

/// M2 from below: an 8-byte read at `[rsp+28]` overlaps the slot
/// `[rsp+32, +8)` from under its start: the slot is read and its address
/// store stays.
#[test]
fn a_read_from_below_overlapping_the_slot_keeps_its_address_store() {
    let c = printed(64, |a| {
        a.sub(rsp, 72)?;
        a.mov(dword_ptr(rsp + 28), 0)?;
        a.lea(rax, qword_ptr(rsp + 48))?;
        a.mov(qword_ptr(rsp + 32), rax)?;
        a.mov(rax, qword_ptr(rsp + 28))?;
        a.add(rsp, 72)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("(uint64_t)&__vect_frame_s_m24[0]);"), "the store vanished:\n{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}
