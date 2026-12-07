//! How far a direct indexed frame access (`[esp+ecx*4]`) reaches, beyond
//! the plain "every slot above the base" of `c_indexed_frame_test`.
//!
//! - MSVC x86 /O2 pushes callee-saved registers after `sub esp, N`, below
//!   the locals, and folds a negative displacement into the base
//!   (`buf[i-2]` is `[esp+ecx*4]`): the base lies in or under the save
//!   area, and the saves before the first slot of data do not end the
//!   object — in the frame model (`reach`) and in the printer
//!   (`indexed_top`) alike.
//! - An index not proven non-negative (`neg ecx`, a 32-bit `int`) also
//!   reaches the slots below the base, down to the next save; a
//!   zero-extended one does not.
//! - In a realigned frame (`and esp, -16`) the aligned region has a real
//!   top, one past its end, for an object that lies wholly inside it.
//! - A pushed call argument the walk meets is skipped only when the
//!   callee's `ret N` proves it one; after a caller's `add esp, N` it may be
//!   a pushed local the cleanup frees too, and the printer refuses.
mod common;
use common::{budget, build, build_with_purges};
use iced_x86::code_asm::*;
use vect_decomp::frame::{Frame, Slot, SlotKind};
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c,
};
use vect_ir::{ImageHashMap, SsaFunc};

type Code = fn(&mut CodeAssembler) -> Result<(), IcedError>;

fn printed(bits: u32, f: Code) -> Decompiled {
    printed_ssa(bits, &build(bits, f))
}

/// x86 `f` whose first call's callee cleans up `n` bytes (`ret n`).
fn stdcall(f: Code, n: u32) -> SsaFunc {
    let at = frame32(f).calls[0].at;
    build_with_purges(32, f, &ImageHashMap::from_iter([(at, n)]))
}

fn printed_ssa(bits: u32, ssa: &SsaFunc) -> Decompiled {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let mut sig = Signature::bottom(&abi);
    sig.ret = Some(Return {
        kind: ValueKind::Int,
        size: (bits / 8) as u16,
        confidence: Confidence::Confirmed,
    });
    let high = build_high(ssa, &frame, &abi, &sig, &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let st = build_structure(&high.value, Some(ssa), None, budget());
    emit_c(&high.value, &st.value, &sig, ssa.entry_addr, bits, None)
}

fn frame_of(ssa: &SsaFunc) -> Frame {
    analyze_frame(ssa, &Abi::for_bits(32), budget()).value
}

fn doubtful(frame: &Frame) -> bool {
    frame.indexed.iter().any(|o| o.doubtful)
}

fn frame32(f: Code) -> Frame {
    analyze_frame(&build(32, f), &Abi::for_bits(32), budget()).value
}

fn at(frame: &Frame, k: i64) -> &Slot {
    frame.slots.iter().find(|s| s.offset == k).unwrap_or_else(|| panic!("slot {k}"))
}

fn refused(c: &Decompiled) -> bool {
    c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal)
}

/// `sub esp, 16; push esi; push edi`: `buf[0]` at −16, a scalar at −4, the
/// saves at −20 and −24. `buf[i-2] = x` is `[esp+ecx*4]`, based at the
/// lowest save.
fn two_pushes_store(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.sub(esp, 16)?;
    a.mov(dword_ptr(esp + 12), 7)?;
    a.mov(dword_ptr(esp), 1)?;
    a.push(esi)?;
    a.push(edi)?;
    a.mov(ecx, dword_ptr(esp + 28))?;
    a.mov(eax, dword_ptr(esp + 32))?;
    a.mov(dword_ptr(esp + ecx * 4), eax)?;
    a.mov(eax, dword_ptr(esp + 20))?;
    a.add(eax, dword_ptr(esp + 8))?;
    a.pop(edi)?;
    a.pop(esi)?;
    a.add(esp, 16)?;
    a.ret()
}

#[test]
fn x86_o2_a_store_based_at_the_lowest_save_reaches_the_locals_above_the_saves() {
    let frame = frame32(two_pushes_store);
    for k in [-16, -4] {
        assert!(at(&frame, k).reached && at(&frame, k).writes == 2, "{:?}", at(&frame, k));
    }
    assert!(!at(&frame, -20).reached, "{:?}", at(&frame, -20));
    let c = printed(32, two_pushes_store);
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("uint8_t __vect_frame_s_m24[24]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m24, 20)"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m24, 8)"), "{t}");
}

/// `sub esp, 16; push ebx; push esi; push edi`: a scalar at −8, the saves at
/// −20, −24, −28. `return buf[i-4]` is `[esp+ecx*4-4]`, based below every
/// save.
fn three_pushes_load(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.sub(esp, 16)?;
    a.mov(dword_ptr(esp + 8), 5)?;
    a.push(ebx)?;
    a.push(esi)?;
    a.push(edi)?;
    a.mov(ecx, dword_ptr(esp + 32))?;
    a.mov(eax, dword_ptr(esp + ecx * 4 - 4))?;
    a.pop(edi)?;
    a.pop(esi)?;
    a.pop(ebx)?;
    a.add(esp, 16)?;
    a.ret()
}

#[test]
fn x86_o2_a_load_based_under_three_saves_reads_the_locals_above_them() {
    let frame = frame32(three_pushes_load);
    let s = at(&frame, -8);
    assert!(s.reached && s.reads == 1 && s.opaque(), "{s:?}");
    for k in [-20, -24, -28] {
        let s = at(&frame, k);
        assert!(matches!(s.kind, SlotKind::Saved { .. }) && !s.reached, "{s:?}");
    }
    let c = printed(32, three_pushes_load);
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("uint8_t __vect_frame_s_m32[32]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_store4(__vect_frame_s_m32, 24, 5);"), "{t}");
}

/// The same three saves with `buf[i-3]` (`[esp+ecx*4]`, based at the
/// lowest save) read, and `buf[0]` at −16 known: the object runs through
/// the saves to the frame top.
fn three_pushes_at_save(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.sub(esp, 16)?;
    a.mov(dword_ptr(esp), 3)?;
    a.push(ebx)?;
    a.push(esi)?;
    a.push(edi)?;
    a.mov(ecx, dword_ptr(esp + 32))?;
    a.mov(eax, dword_ptr(esp + ecx * 4))?;
    a.pop(edi)?;
    a.pop(esi)?;
    a.pop(ebx)?;
    a.add(esp, 16)?;
    a.ret()
}

#[test]
fn x86_o2_a_load_based_at_the_lowest_of_three_saves_reaches_above_them() {
    let frame = frame32(three_pushes_at_save);
    assert!(at(&frame, -16).reached && at(&frame, -16).reads == 1, "{:?}", at(&frame, -16));
    let c = printed(32, three_pushes_at_save);
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("uint8_t __vect_frame_s_m28[28]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_store4(__vect_frame_s_m28, 12, 3);"), "{t}");
}

/// A save above a slot of data still ends the object: `push ebx; sub esp,
/// 8`, `buf[0]` at −12 and `buf[1]` at −8 known, `[esp+ecx*4]` based at
/// `buf[0]`. The save of `ebx` at −4 ends the object right above `buf[1]`.
fn save_above_data(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.push(ebx)?;
    a.sub(esp, 8)?;
    a.mov(dword_ptr(esp), 1)?;
    a.mov(dword_ptr(esp + 4), 2)?;
    a.mov(ecx, dword_ptr(esp + 16))?;
    a.mov(ecx, dword_ptr(esp + ecx * 4))?;
    a.mov(eax, ecx)?;
    a.add(esp, 8)?;
    a.pop(ebx)?;
    a.ret()
}

#[test]
fn x86_a_save_above_a_slot_of_data_ends_the_object() {
    let frame = frame32(save_above_data);
    assert!(at(&frame, -8).reached, "{:?}", at(&frame, -8));
    let s = at(&frame, -4);
    assert!(matches!(s.kind, SlotKind::Saved { .. }) && !s.reached, "{s:?}");
    let c = printed(32, save_above_data);
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("uint8_t __vect_frame_s_m12[8]; /* frame top: -4 */"), "{t}");
}

/// A save between two local areas (`sub esp, 8; push esi; sub esp, 8`)
/// ends an object based below it once a slot of data lies on the way:
/// `buf[0]` at −20 known, `buf[1]` at −16; the save at −12 ends `buf`, the
/// scalar at −4 is not reached.
fn save_between_locals(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.sub(esp, 8)?;
    a.mov(dword_ptr(esp + 4), 9)?;
    a.push(esi)?;
    a.sub(esp, 8)?;
    a.mov(dword_ptr(esp), 1)?;
    a.mov(dword_ptr(esp + 4), 2)?;
    a.mov(ecx, dword_ptr(esp + 24))?;
    a.mov(eax, dword_ptr(esp + ecx * 4))?;
    a.add(eax, dword_ptr(esp + 16))?;
    a.add(esp, 8)?;
    a.pop(esi)?;
    a.add(esp, 8)?;
    a.ret()
}

#[test]
fn x86_a_save_between_two_local_areas_ends_an_object_below_it() {
    let frame = frame32(save_between_locals);
    assert!(at(&frame, -16).reached, "{:?}", at(&frame, -16));
    assert!(!at(&frame, -4).reached, "{:?}", at(&frame, -4));
    let c = printed(32, save_between_locals);
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("uint8_t __vect_frame_s_m20[8]; /* frame top: -12 */"), "{t}");
}

/// An index that may be negative does not reach a pushed call argument
/// below it (`Outgoing`, written for the call): no C object holds it, and
/// it stays the call's argument.
fn pushed_argument_below(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.sub(esp, 16)?;
    a.mov(dword_ptr(esp), 1)?;
    a.push(5)?;
    a.call(0x40_2000)?;
    a.add(esp, 4)?;
    a.mov(ecx, dword_ptr(esp + 20))?;
    a.mov(dword_ptr(esp + ecx * 4 + 8), eax)?;
    a.mov(eax, dword_ptr(esp))?;
    a.add(esp, 16)?;
    a.ret()
}

#[test]
fn x86_a_pushed_argument_below_an_index_that_may_be_negative_stays_an_argument() {
    let frame = frame32(pushed_argument_below);
    assert!(at(&frame, -16).reached, "{:?}", at(&frame, -16));
    assert!(!at(&frame, -20).reached, "{:?}", at(&frame, -20));
    assert_eq!(frame.calls[0].stack_args.len(), 1, "{:?}", frame.calls);
}

/// x86 /Od, an array addressed from its end: `neg ecx; mov [ebp+ecx*4-12],
/// eax` writes `end[-i]`, below the base (−16). The elements at −28 and −24
/// are stored and read by known offsets: the store may overwrite them, so
/// the frame counts it there and the C array starts at −28.
fn negative_index(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.push(ebp)?;
    a.mov(ebp, esp)?;
    a.sub(esp, 24)?;
    a.mov(dword_ptr(ebp - 24), 1)?;
    a.mov(dword_ptr(ebp - 20), 2)?;
    a.mov(ecx, dword_ptr(ebp + 8))?;
    a.neg(ecx)?;
    a.mov(eax, dword_ptr(ebp + 12))?;
    a.mov(dword_ptr(ebp + ecx * 4 - 12), eax)?;
    a.mov(eax, dword_ptr(ebp - 24))?;
    a.add(eax, dword_ptr(ebp - 20))?;
    a.mov(esp, ebp)?;
    a.pop(ebp)?;
    a.ret()
}

#[test]
fn x86_od_an_index_that_may_be_negative_reaches_below_its_base() {
    let frame = frame32(negative_index);
    for k in [-28, -24] {
        assert!(at(&frame, k).reached && at(&frame, k).writes == 2, "{:?}", at(&frame, k));
    }
    let c = printed(32, negative_index);
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("uint8_t __vect_frame_s_m28[28]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m28, 0)"), "{t}");
}

/// A zero-extended byte index (`movzx ecx, byte [ebp+8]`) is proven
/// non-negative: nothing below the base (−12) is reached, and the scalars
/// at −28 and −24 stay out of the array, which starts at the base.
fn zero_extended_index(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.push(ebp)?;
    a.mov(ebp, esp)?;
    a.sub(esp, 24)?;
    a.mov(dword_ptr(ebp - 24), 1)?;
    a.mov(dword_ptr(ebp - 20), 2)?;
    a.movzx(ecx, byte_ptr(ebp + 8))?;
    a.mov(eax, dword_ptr(ebp + 12))?;
    a.mov(dword_ptr(ebp + ecx * 4 - 8), eax)?;
    a.mov(eax, dword_ptr(ebp - 24))?;
    a.add(eax, dword_ptr(ebp - 20))?;
    a.mov(esp, ebp)?;
    a.pop(ebp)?;
    a.ret()
}

#[test]
fn x86_a_zero_extended_index_reaches_nothing_below_its_base() {
    let frame = frame32(zero_extended_index);
    for k in [-28, -24] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    let c = printed(32, zero_extended_index);
    let t = &c.text;
    assert!(
        !refused(&c),
        "{:?}
{t}",
        c.diagnostics
    );
    assert!(t.contains("uint8_t __vect_frame_s_m12[12]; /* frame top: 0 */"), "{t}");
    assert!(!t.contains("__vect_frame_s_m28"), "{t}");
}

/// A realigned frame (`and esp, -16`): `buf` at the aligned SP, a scalar
/// at `esp+20`; term, base and top count from the aligned SP, so the
/// object has a real top one past the aligned region's end (−20).
fn realigned(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.push(ebp)?;
    a.mov(ebp, esp)?;
    a.and(esp, -16)?;
    a.sub(esp, 32)?;
    a.mov(dword_ptr(esp + 20), 7)?;
    a.mov(dword_ptr(esp), 1)?;
    a.mov(ecx, dword_ptr(ebp + 8))?;
    a.mov(eax, dword_ptr(ebp + 12))?;
    a.mov(dword_ptr(esp + ecx * 4 + 4), eax)?;
    a.mov(eax, dword_ptr(esp + 20))?;
    a.mov(esp, ebp)?;
    a.pop(ebp)?;
    a.ret()
}

#[test]
fn x86_an_indexed_local_of_a_realigned_frame_is_bounded_by_the_aligned_region() {
    let frame = frame32(realigned);
    assert!(frame.realign.is_some(), "{frame:?}");
    let c = printed(32, realigned);
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("uint8_t __vect_frame_s_m52[33]; /* frame top: -19 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m52, 20)"), "{t}");
}

/// x64, an indexed read of the home area (`[rsp+rcx*4+16]` at entry): a
/// sign-extended index may reach below it, into the return address, which
/// no C array holds — a refusal; a zero-extended one stays in the home
/// area, whose end is a real top.
#[test]
fn x64_an_indexed_home_area_read_is_refused_unless_the_index_is_non_negative() {
    let signed = printed(64, |a| {
        a.movsxd(rcx, ecx)?;
        a.mov(eax, dword_ptr(rsp + rcx * 4 + 16))?;
        a.ret()
    });
    assert!(refused(&signed), "{:?}\n{}", signed.diagnostics, signed.text);
    let unsigned = printed(64, |a| {
        a.mov(ecx, ecx)?;
        a.mov(eax, dword_ptr(rsp + rcx * 4 + 16))?;
        a.ret()
    });
    assert!(!refused(&unsigned), "{:?}\n{}", unsigned.diagnostics, unsigned.text);
}

fn frame64(f: Code) -> Frame {
    analyze_frame(&build(64, f), &Abi::for_bits(64), budget()).value
}

/// x86 /O2 `f(a, buf[i-5])`: `sub esp, 16; push esi; push edi`, `buf[0]`
/// at −16 and `buf[2]` at −8, then `push 9` (−28, the argument `a`) and the
/// indexed read `[esp+ecx*4-8]` based at −36, under the pushed argument
/// `push eax` (−32) and the saves. `f` is `stdcall` (`ret 8`): the pushed
/// arguments are no data, the object runs through them and the saves to
/// `buf`, and both stay the call's arguments. A `cdecl` `f` (`add esp, 8`):
/// the caller's cleanup proves nothing — it may free pushed locals too — so
/// the object is doubtful and the printer refuses; both stay arguments.
fn pushed_argument_under_the_saves(a: &mut CodeAssembler, cdecl: bool) -> Result<(), IcedError> {
    a.sub(esp, 16)?;
    a.mov(dword_ptr(esp + 8), 3)?;
    a.mov(dword_ptr(esp), 1)?;
    a.push(esi)?;
    a.push(edi)?;
    a.mov(ecx, dword_ptr(esp + 28))?;
    a.push(9)?;
    a.mov(eax, dword_ptr(esp + ecx * 4 - 8))?;
    a.push(eax)?;
    a.call(0x40_2000)?;
    if cdecl {
        a.add(esp, 8)?;
    }
    a.pop(edi)?;
    a.pop(esi)?;
    a.add(esp, 16)?;
    a.ret()
}

#[test]
fn x86_o2_a_pushed_argument_under_the_saves_is_no_data_of_the_object() {
    let ssa = stdcall(|a| pushed_argument_under_the_saves(a, false), 8);
    let frame = frame_of(&ssa);
    assert!(!doubtful(&frame), "{:?}", frame.indexed);
    for k in [-16, -8] {
        assert!(at(&frame, k).reached && at(&frame, k).reads == 1, "{:?}", at(&frame, k));
    }
    for k in [-32, -28] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    assert_eq!(frame.calls[0].stack_args.len(), 2, "{:?}", frame.calls);
    let c = printed_ssa(32, &ssa);
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("uint8_t __vect_frame_s_m36[36]; /* frame top: 0 */"), "{t}");
    let cdecl: Code = |a| pushed_argument_under_the_saves(a, true);
    let frame = frame32(cdecl);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    for k in [-32, -28] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    assert_eq!(frame.calls[0].stack_args.len(), 2, "{:?}", frame.calls);
    let c = printed(32, cdecl);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// The same with `buf[i-4]` read right after `push 9`: the base, −28, is the
/// pushed argument's own slot, which is no data either — proven by `ret 8`;
/// after a caller's `add esp, 8` the printer refuses.
fn based_at_a_pushed_argument(a: &mut CodeAssembler, cdecl: bool) -> Result<(), IcedError> {
    a.sub(esp, 16)?;
    a.mov(dword_ptr(esp + 8), 3)?;
    a.mov(dword_ptr(esp), 1)?;
    a.push(esi)?;
    a.push(edi)?;
    a.mov(ecx, dword_ptr(esp + 28))?;
    a.push(9)?;
    a.mov(eax, dword_ptr(esp + ecx * 4))?;
    a.push(eax)?;
    a.call(0x40_2000)?;
    if cdecl {
        a.add(esp, 8)?;
    }
    a.pop(edi)?;
    a.pop(esi)?;
    a.add(esp, 16)?;
    a.ret()
}

#[test]
fn x86_o2_a_base_at_a_pushed_argument_reaches_the_locals_above_the_saves() {
    let ssa = stdcall(|a| based_at_a_pushed_argument(a, false), 8);
    let frame = frame_of(&ssa);
    for k in [-16, -8] {
        assert!(at(&frame, k).reached && at(&frame, k).reads == 1, "{:?}", at(&frame, k));
    }
    let c = printed_ssa(32, &ssa);
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("/* frame top: 0 */"), "{t}");
    let c = printed(32, |a| based_at_a_pushed_argument(a, true));
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// A realigned frame (`and esp, -16`; the aligned region ends at −20) with
/// `end[i]` based at the aligned region's end itself (`[esp+ecx*4+16]`
/// over `buf` at −36..−20, after a call): the realignment model takes no
/// aligned access at or above the region's end (`realign` `sound`), so the
/// frame keeps the SP lost and says so, rather than placing the base in
/// either region — no reach, no C object to disagree on.
fn realigned_one_past(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.push(ebp)?;
    a.mov(ebp, esp)?;
    a.and(esp, -16)?;
    a.sub(esp, 16)?;
    a.mov(dword_ptr(esp), 1)?;
    a.mov(dword_ptr(esp + 4), 2)?;
    a.mov(dword_ptr(esp + 8), 3)?;
    a.mov(dword_ptr(esp + 12), 4)?;
    a.push(5)?;
    a.call(0x40_2000)?;
    a.add(esp, 4)?;
    a.mov(ecx, dword_ptr(ebp + 8))?;
    a.mov(eax, dword_ptr(esp + ecx * 4 + 16))?;
    a.mov(esp, ebp)?;
    a.pop(ebp)?;
    a.ret()
}

fn lost_sp(bits: u32, f: Code) {
    let frame = analyze_frame(&build(bits, f), &Abi::for_bits(bits), budget());
    assert!(frame.value.realign.is_none(), "{:?}", frame.value);
    assert!(
        frame.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced),
        "{:?}",
        frame.diagnostics
    );
}

#[test]
fn x86_realigned_a_base_at_the_aligned_end_keeps_the_frame_lost() {
    lost_sp(32, realigned_one_past);
}

/// The same on x64 (`and rsp, -32`, a `movsxd` index, `buf` at −56..−40).
#[test]
fn x64_realigned_a_base_at_the_aligned_end_keeps_the_frame_lost() {
    lost_sp(64, |a| {
        a.push(rbp)?;
        a.mov(rbp, rsp)?;
        a.and(rsp, -32)?;
        a.sub(rsp, 48)?;
        a.mov(dword_ptr(rsp + 32), 1)?;
        a.mov(dword_ptr(rsp + 36), 2)?;
        a.mov(dword_ptr(rsp + 40), 3)?;
        a.mov(dword_ptr(rsp + 44), 4)?;
        a.movsxd(rcx, ecx)?;
        a.mov(eax, dword_ptr(rsp + rcx * 4 + 48))?;
        a.mov(rsp, rbp)?;
        a.pop(rbp)?;
        a.ret()
    });
}

/// Win64 small frame: `a[0]`, `a[1]` at `rsp+20h`, `rsp+24h`, written before
/// `call g` and read only by `end[i]` (`[rsp+rcx*4+28h]`, `movsxd`). Both lie
/// in the bytes of the call's fifth argument position: they may be its
/// argument (its two halves) or the array's elements, which nothing tells
/// apart — neither is reached, and the printer refuses.
#[test]
fn x64_a_local_in_a_call_window_below_a_signed_index_is_refused() {
    let f: Code = |a| {
        a.sub(rsp, 0x38)?;
        a.mov(dword_ptr(rsp + 0x20), 1)?;
        a.mov(dword_ptr(rsp + 0x24), 2)?;
        // Every register position is written: Win64 positions are fixed (F1).
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.xor(r8d, r8d)?;
        a.xor(r9d, r9d)?;
        a.call(0x40_2000)?;
        a.movsxd(rcx, ebx)?;
        a.mov(eax, dword_ptr(rsp + rcx * 4 + 0x28))?;
        a.add(rsp, 0x38)?;
        a.ret()
    };
    let frame = frame64(f);
    for k in [-0x18, -0x14] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    assert!(frame.indexed.iter().any(|o| o.doubtful), "{:?}", frame.indexed);
    let c = printed(64, f);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 /O2 small frame: `a[0]`, `a[1]` at −12, −8 written before a call,
/// read only by `end[i]` (`[esp+ecx*4+8]`). The callee's `ret 4` proves it
/// takes one argument (−16), and no more: the locals above it are reached,
/// and their stores stay. A caller's `add esp, 4` instead bounds the
/// argument bytes — the locals are data — and proves no argument, but the
/// push of `7` lies below the SP of the read: no byte of any object, so the
/// object is printed the same. Values pushed for a call with no `add esp`
/// after it (an `ebp` frame left by `mov esp, ebp`, a `stdcall` callee
/// whose `ret N` is not known) stay above the SP: they may be its arguments
/// or locals a `push` allocated, and below a signed index the printer
/// refuses.
#[test]
fn x86_locals_in_a_call_window_below_a_signed_index_are_reached_or_refused() {
    fn small(a: &mut CodeAssembler, cdecl: bool) -> Result<(), IcedError> {
        a.sub(esp, 12)?;
        a.mov(dword_ptr(esp), 1)?;
        a.mov(dword_ptr(esp + 4), 2)?;
        a.push(7)?;
        a.call(0x40_2000)?;
        if cdecl {
            a.add(esp, 4)?;
        }
        a.mov(ecx, dword_ptr(esp + 16))?;
        a.mov(eax, dword_ptr(esp + ecx * 4 + 8))?;
        a.add(esp, 12)?;
        a.ret()
    }
    let ssa = stdcall(|a| small(a, false), 4);
    let frame = frame_of(&ssa);
    for k in [-12, -8] {
        let s = at(&frame, k);
        assert!(s.reached && s.kind == SlotKind::Local, "{s:?}");
    }
    assert!(!at(&frame, -16).reached, "{:?}", at(&frame, -16));
    assert_eq!(frame.calls[0].stack_args.len(), 1, "{:?}", frame.calls);
    let c = printed_ssa(32, &ssa);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let cdecl: Code = |a| small(a, true);
    let frame = frame32(cdecl);
    for k in [-12, -8] {
        assert!(at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    assert!(!at(&frame, -16).reached, "{:?}", at(&frame, -16));
    assert!(!doubtful(&frame), "{:?}", frame.indexed);
    assert_eq!(frame.calls[0].stack_args.len(), 1, "{:?}", frame.calls);
    let c = printed(32, cdecl);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let unproven: Code = |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 4)?;
        a.push(2)?;
        a.push(1)?;
        a.call(0x40_2000)?;
        a.mov(ecx, dword_ptr(ebp + 8))?;
        a.mov(eax, dword_ptr(esp + ecx * 4 + 12))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    };
    let frame = frame32(unproven);
    assert_eq!(frame.calls[0].cleanup, 0, "{:?}", frame.calls);
    assert!(frame.indexed.iter().any(|o| o.doubtful), "{:?}", frame.indexed);
    let c = printed(32, unproven);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// MSVC x86 with an EH frame stores the stack pointer after the saves (`mov
/// [ebp-4], esp`, the `SavedEsp`), which takes the lowest save's address:
/// the printer's save slots leave it out, the frame keeps it a save. An
/// indexed read based at it (`f(x, buf[i-3])`, `[esp+ecx*4+4]` after `push
/// edx`) is one object up to the save of `ebp` in both: `buf` at −24..−12,
/// the saved SP at −8 — `f`'s `ret 8` proving the pushes its arguments;
/// after a caller's `add esp, 8` the printer refuses.
fn saved_sp_over_the_saves(a: &mut CodeAssembler, cdecl: bool) -> Result<(), IcedError> {
    a.push(ebp)?;
    a.mov(ebp, esp)?;
    a.sub(esp, 20)?;
    a.push(ebx)?;
    a.push(esi)?;
    a.push(edi)?;
    a.mov(dword_ptr(ebp - 4), esp)?;
    a.mov(dword_ptr(ebp - 20), 1)?;
    a.mov(ecx, dword_ptr(ebp + 8))?;
    a.mov(edx, dword_ptr(ebp + 12))?;
    a.push(edx)?;
    a.mov(eax, dword_ptr(esp + ecx * 4 + 4))?;
    a.push(eax)?;
    a.call(0x40_2000)?;
    if cdecl {
        a.add(esp, 8)?;
    }
    a.pop(edi)?;
    a.pop(esi)?;
    a.pop(ebx)?;
    a.mov(esp, ebp)?;
    a.pop(ebp)?;
    a.ret()
}

#[test]
fn x86_a_save_whose_address_is_taken_ends_the_object_in_the_frame_and_the_c_alike() {
    let ssa = stdcall(|a| saved_sp_over_the_saves(a, false), 8);
    let frame = frame_of(&ssa);
    assert!(at(&frame, -24).reached, "{:?}", at(&frame, -24));
    let top = frame.indexed.iter().find(|o| o.base == -36).and_then(|o| o.top);
    assert_eq!(top, Some(-4), "{:?}", frame.indexed);
    let c = printed_ssa(32, &ssa);
    let t = &c.text;
    assert!(!refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(t.contains("uint8_t __vect_frame_s_m40[36];"), "{t}");
    let c = printed(32, |a| saved_sp_over_the_saves(a, true));
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// A long doubling chain (`add rcx, rcx` twenty times: each step one
/// `IntAdd(v, v)`) under many indexed reads: the bit-width proof weighs
/// each value once, not once per path (2^17 a read before). x86's `add ecx,
/// ecx` goes through the register's `SubPiece` and `Piece` on every step,
/// which the depth bound already cut to 2^8.
#[test]
fn x64_a_doubling_chain_under_many_indexed_reads_is_proven_in_linear_time() {
    let f: Code = |a| {
        a.mov(rcx, qword_ptr(rsp + 8))?;
        for _ in 0..20 {
            a.add(rcx, rcx)?;
        }
        a.xor(edx, edx)?;
        for _ in 0..1500 {
            a.mov(eax, dword_ptr(rsp + rcx * 4 - 64))?;
            a.add(edx, eax)?;
        }
        a.mov(eax, edx)?;
        a.ret()
    };
    let ssa = build(64, f);
    let t = std::time::Instant::now();
    let frame = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;
    let secs = t.elapsed().as_secs_f64();
    assert!(!frame.indexed.is_empty(), "{:?}", frame.indexed);
    assert!(secs < 5.0, "the index proof took {secs:.1} s");
}
