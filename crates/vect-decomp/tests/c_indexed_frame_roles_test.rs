//! What an indexed frame access's walk makes of the slots in a call's
//! argument area (`stack_slots` `roles`): a slot it meets there is data or
//! a stack argument only when proven so, and otherwise the object is
//! doubtful and the printer refuses — never C that drops a call's argument
//! or declares an array over it.
//!
//! - A push whose call is in a later block (`f(c ? buf[i-4] : 0, a)`) has
//!   no proof: doubtful.
//! - x86 arguments written with `mov [esp+N], x` (GCC, clang, mingw) are no
//!   locals: doubtful below a signed index; a local beyond the written
//!   argument positions is data.
//! - A pushed slot is a call's argument only by the callee's `ret N`; the
//!   caller's cleanup proves none (a teardown or the free of pushed locals
//!   may be merged into it), and any other pushed slot the walk meets is a
//!   doubt; an object of nothing but proven arguments is doubtful.
//! - An unproven argument above the base (a deferred cleanup) makes the
//!   object doubtful, as below it; a proven argument holding the base stays
//!   an argument.
//! - The printer finds the frame's object by the access, not by the base it
//!   sums up (`[ebp+edx-0x13]` with `edx = ecx - 1`), and takes it when it
//!   holds that base.
mod common;
use common::{budget, build, build_with_purges};
use iced_x86::code_asm::*;
use vect_decomp::frame::{Frame, Slot};
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, Meter, Return, Signature, ValueKind,
    analyze_frame, build_high, build_structure, emit_c, simplify,
};
use vect_ir::{ImageHashMap, SsaFunc};

type Code = fn(&mut CodeAssembler) -> Result<(), IcedError>;

fn printed_ssa(bits: u32, ssa: &SsaFunc) -> Decompiled {
    printed_with(bits, ssa, false)
}

/// Printed as `vect-db` prints it when `simplified`: the High simplified
/// first (`x * 1` gone, so an index's constant joins the summed base).
fn printed_with(bits: u32, ssa: &SsaFunc, simplified: bool) -> Decompiled {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let mut sig = Signature::bottom(&abi);
    sig.ret = Some(Return {
        kind: ValueKind::Int,
        size: (bits / 8) as u16,
        confidence: Confidence::Confirmed,
    });
    let mut high = build_high(ssa, &frame, &abi, &sig, &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    if simplified {
        simplify(&mut high.value, &mut Meter::new(budget())).expect("simplifies");
    }
    let st = build_structure(&high.value, Some(ssa), None, budget());
    emit_c(&high.value, &st.value, &sig, ssa.entry_addr, bits, None)
}

fn printed(bits: u32, f: Code) -> Decompiled {
    printed_ssa(bits, &build(bits, f))
}

fn frame_of(bits: u32, f: Code) -> Frame {
    analyze_frame(&build(bits, f), &Abi::for_bits(bits), budget()).value
}

fn at(frame: &Frame, k: i64) -> &Slot {
    frame.slots.iter().find(|s| s.offset == k).unwrap_or_else(|| panic!("slot {k}"))
}

fn refused(c: &Decompiled) -> bool {
    c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal)
}

fn doubtful(frame: &Frame) -> bool {
    frame.indexed.iter().any(|o| o.doubtful)
}

/// A: MSVC x86 /O2 `f(x & 1 ? buf[i-5] : 0, a)`: `push 9` (the argument
/// `a`, −28) before the branch, the indexed read `[esp+ecx*4-8]` (based at
/// −36) on one arm, `push eax; call f` in the join block. The push has no
/// call in its block: nothing proves it `f`'s argument or a local, so the
/// object is doubtful — it used to count as data, end the object at the
/// save above it and declare an array over the arguments and the saves.
fn cross_block_push(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut zero = a.create_label();
    let mut join = a.create_label();
    a.sub(esp, 16)?;
    a.mov(dword_ptr(esp + 8), 3)?;
    a.mov(dword_ptr(esp), 1)?;
    a.push(esi)?;
    a.push(edi)?;
    a.mov(ecx, dword_ptr(esp + 28))?;
    a.mov(edx, dword_ptr(esp + 32))?;
    a.push(9)?;
    a.test(edx, 1)?;
    a.jz(zero)?;
    a.mov(eax, dword_ptr(esp + ecx * 4 - 8))?;
    a.jmp(join)?;
    a.set_label(&mut zero)?;
    a.xor(eax, eax)?;
    a.set_label(&mut join)?;
    a.push(eax)?;
    a.call(0x40_2000)?;
    a.add(esp, 8)?;
    a.pop(edi)?;
    a.pop(esi)?;
    a.add(esp, 16)?;
    a.ret()
}

#[test]
fn x86_a_push_whose_call_is_in_a_later_block_makes_the_object_doubtful() {
    let frame = frame_of(32, cross_block_push);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    assert!(!at(&frame, -28).reached, "{:?}", at(&frame, -28));
    for k in [-16, -8] {
        assert!(at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    let c = printed(32, cross_block_push);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// A on Win64: the fifth argument written (`mov [rsp+20h], 9`) before the
/// branch, `buf` at `rsp+30h`, a signed index reaching down to it.
#[test]
fn x64_an_argument_written_before_a_branch_makes_the_object_doubtful() {
    let f: Code = |a| {
        let mut zero = a.create_label();
        let mut join = a.create_label();
        a.sub(rsp, 0x48)?;
        a.mov(dword_ptr(rsp + 0x30), 1)?;
        a.mov(dword_ptr(rsp + 0x38), 3)?;
        a.mov(dword_ptr(rsp + 0x20), 9)?;
        a.test(edx, 1)?;
        a.jz(zero)?;
        a.movsxd(rcx, ecx)?;
        a.mov(eax, dword_ptr(rsp + rcx * 4 + 0x30))?;
        a.jmp(join)?;
        a.set_label(&mut zero)?;
        a.xor(eax, eax)?;
        a.set_label(&mut join)?;
        a.mov(ecx, eax)?;
        a.call(0x40_2000)?;
        a.add(rsp, 0x48)?;
        a.ret()
    };
    let frame = frame_of(64, f);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    assert!(!at(&frame, -0x28).reached, "{:?}", at(&frame, -0x28));
    let c = printed(64, f);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// B: GCC/clang x86 -O2 `int buf[3] = {1, 2, 3}; f((buf + 2)[i])`: `sub
/// esp, 1Ch`, `buf` at −12..−4, the argument `mov [esp], eax` (−28) over the
/// preallocated area, no cleanup after the call. The argument written with
/// `mov` may be the call's or a local below the signed index: doubtful, and
/// it stays the call's argument — it used to be reached as a local and
/// leave the call without it.
fn gcc_mov_argument(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.sub(esp, 0x1C)?;
    a.mov(dword_ptr(esp + 0x10), 1)?;
    a.mov(dword_ptr(esp + 0x14), 2)?;
    a.mov(dword_ptr(esp + 0x18), 3)?;
    a.mov(ecx, dword_ptr(esp + 0x20))?;
    a.mov(eax, dword_ptr(esp + ecx * 4 + 0x18))?;
    a.mov(dword_ptr(esp), eax)?;
    a.call(0x40_2000)?;
    a.add(esp, 0x1C)?;
    a.ret()
}

#[test]
fn x86_gcc_a_mov_written_argument_below_a_signed_index_makes_the_object_doubtful() {
    let frame = frame_of(32, gcc_mov_argument);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    assert!(!at(&frame, -0x1C).reached, "{:?}", at(&frame, -0x1C));
    assert_eq!(frame.calls[0].stack_args.len(), 1, "{:?}", frame.calls);
    for k in [-0x0C, -0x08] {
        assert!(at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    let c = printed(32, gcc_mov_argument);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// The same with a zero-extended index (`movzx ecx, byte`), so nothing below
/// the base is reached: `buf` lies beyond the written argument positions
/// (only `[esp]` is written), so it is data and the object is printed, and
/// the argument stays.
#[test]
fn x86_gcc_a_local_beyond_the_written_argument_positions_is_data() {
    let f: Code = |a| {
        a.sub(esp, 0x1C)?;
        a.mov(dword_ptr(esp + 0x10), 1)?;
        a.mov(dword_ptr(esp + 0x14), 2)?;
        a.mov(dword_ptr(esp + 0x18), 3)?;
        a.movzx(ecx, byte_ptr(esp + 0x20))?;
        a.mov(eax, dword_ptr(esp + ecx * 4 + 0x10))?;
        a.mov(dword_ptr(esp), eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 0x1C)?;
        a.ret()
    };
    let frame = frame_of(32, f);
    assert!(!doubtful(&frame), "{:?}", frame.indexed);
    for k in [-0x08, -0x04] {
        assert!(at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    assert_eq!(frame.calls[0].stack_args.len(), 1, "{:?}", frame.calls);
    let c = printed(32, f);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// C (a): `int buf[3] = {1, 2, 3}` initialised by `push 3; push 2; push 1`,
/// `buf[i-1]` read by a signed index (based at −4), `push eax; call f; add
/// esp, 10h; ret`: a caller's cleanup proves no argument (here it is the
/// frame's teardown too), and the pushed locals may be `f`'s arguments —
/// doubtful. They used to be proven arguments: `f` got `1` and `2`, the
/// array none of its elements.
fn merged_teardown(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.push(3)?;
    a.push(2)?;
    a.push(1)?;
    a.mov(ecx, dword_ptr(esp + 0x10))?;
    a.mov(eax, dword_ptr(esp + ecx * 4 + 8))?;
    a.push(eax)?;
    a.call(0x40_2000)?;
    a.add(esp, 0x10)?;
    a.ret()
}

#[test]
fn x86_a_cleanup_merged_with_the_teardown_proves_no_argument() {
    let frame = frame_of(32, merged_teardown);
    assert_eq!(frame.calls[0].cleanup, 0x10, "{:?}", frame.calls);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    let c = printed(32, merged_teardown);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    // With a scalar `x` (−4, read by its address) above the pushed array,
    // `add esp, 14h; ret` frees all of it: the object holds `x`, and the
    // pushes are no proven arguments.
    let with_scalar: Code = |a| {
        a.sub(esp, 4)?;
        a.mov(dword_ptr(esp), 5)?;
        a.push(3)?;
        a.push(2)?;
        a.push(1)?;
        a.mov(ecx, dword_ptr(esp + 0x14))?;
        a.mov(eax, dword_ptr(esp + ecx * 4 + 8))?;
        a.add(eax, dword_ptr(esp + 0x0C))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 0x14)?;
        a.ret()
    };
    let frame = frame_of(32, with_scalar);
    assert_eq!(frame.calls[0].cleanup, 0x14, "{:?}", frame.calls);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    let c = printed(32, with_scalar);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// C (a'): the same under `push esi`, `f` a `stdcall` callee whose `ret
/// 10h` proves the four pushes its arguments: the object then holds nothing
/// but them — doubtful.
#[test]
fn x86_an_object_of_nothing_but_proven_arguments_is_doubtful() {
    let f: Code = |a| {
        a.push(esi)?;
        a.push(3)?;
        a.push(2)?;
        a.push(1)?;
        a.mov(ecx, dword_ptr(esp + 0x14))?;
        a.mov(eax, dword_ptr(esp + ecx * 4 + 8))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.pop(esi)?;
        a.ret()
    };
    let at_call = frame_of(32, f).calls[0].at;
    let ssa = build_with_purges(32, f, &ImageHashMap::from_iter([(at_call, 0x10u32)]));
    let frame = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    for k in [-0x10, -0x0C, -0x08] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    let c = printed_ssa(32, &ssa);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// C (b): the callee `h` is `stdcall` (`ret 4`), and the caller's `add esp,
/// 0Ch` after it frees the pushed locals: `h` takes four bytes — its one
/// argument stays — and the pushed `buf` is no argument of `h`; but a push
/// nothing proves an argument is never data (a later call may take it), so
/// the object is doubtful and the printer refuses. The larger of the two
/// byte counts used to make `buf[0]` and `buf[1]` arguments.
#[test]
fn x86_a_callee_that_cleans_up_takes_only_its_ret_n_bytes() {
    let f: Code = |a| {
        a.push(3)?;
        a.push(2)?;
        a.push(1)?;
        a.mov(ecx, dword_ptr(esp + 0x10))?;
        a.mov(eax, dword_ptr(esp + ecx * 4 + 8))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 0x0C)?;
        a.ret()
    };
    let at_call = frame_of(32, f).calls[0].at;
    let ssa = build_with_purges(32, f, &ImageHashMap::from_iter([(at_call, 4u32)]));
    let frame = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert_eq!((frame.calls[0].purge, frame.calls[0].cleanup), (4, 0x0C), "{:?}", frame.calls);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    assert!(!at(&frame, -0x10).reached, "{:?}", at(&frame, -0x10));
    let c = printed_ssa(32, &ssa);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// D: `f(a, buf[i-5])` with no proof of `f`'s arguments — an `ebp` frame
/// that never cleans up after the call (`lea esp, [ebp-24]`): the pushes of
/// `9` (−32) and of the read (−36) above the base (−40) may be `f`'s
/// arguments or locals: doubtful, and both stay `f`'s arguments — they used
/// to be reached as locals and leave `f` with none. MSVC's deferred cleanup
/// (`f(a, buf[i-5]); g(5); add esp, 12`) proves nothing either — a caller's
/// cleanup proves no argument: doubtful, and `f` keeps both.
#[test]
fn x86_an_unproven_argument_above_the_base_makes_the_object_doubtful() {
    let f: Code = |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 16)?;
        a.mov(dword_ptr(ebp - 8), 3)?;
        a.mov(dword_ptr(ebp - 16), 1)?;
        a.push(esi)?;
        a.push(edi)?;
        a.mov(ecx, dword_ptr(ebp + 8))?;
        a.push(9)?;
        a.mov(eax, dword_ptr(esp + ecx * 4 - 8))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.lea(esp, dword_ptr(ebp - 24))?;
        a.pop(edi)?;
        a.pop(esi)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    };
    let frame = frame_of(32, f);
    assert_eq!(frame.calls[0].cleanup, 0, "{:?}", frame.calls);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    for k in [-36, -32] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    assert_eq!(frame.calls[0].stack_args.len(), 2, "{:?}", frame.calls);
    let c = printed(32, f);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let deferred: Code = |a| {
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
        a.push(5)?;
        a.call(0x40_2100)?;
        a.add(esp, 12)?;
        a.pop(edi)?;
        a.pop(esi)?;
        a.add(esp, 16)?;
        a.ret()
    };
    let frame = frame_of(32, deferred);
    assert_eq!(frame.calls[0].cleanup, 0, "{:?}", frame.calls);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    for k in [-32, -28] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    assert_eq!(frame.calls[0].stack_args.len(), 2, "{:?}", frame.calls);
    let c = printed(32, deferred);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// D on Win64: a zero-extended index based at `rsp+1Ch`, under the fifth
/// argument at `rsp+20h`: the upward walk meets the argument nothing proves.
#[test]
fn x64_an_argument_slot_above_the_base_makes_the_object_doubtful() {
    let f: Code = |a| {
        a.sub(rsp, 0x48)?;
        a.mov(dword_ptr(rsp + 0x30), 1)?;
        a.mov(dword_ptr(rsp + 0x34), 2)?;
        a.mov(ecx, ecx)?;
        a.mov(eax, dword_ptr(rsp + rcx * 4 + 0x1C))?;
        a.mov(dword_ptr(rsp + 0x20), eax)?;
        // Every register position is written: Win64 positions are fixed (F1).
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.xor(r8d, r8d)?;
        a.xor(r9d, r9d)?;
        a.call(0x40_2000)?;
        a.add(rsp, 0x48)?;
        a.ret()
    };
    let frame = frame_of(64, f);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    assert!(!at(&frame, -0x28).reached, "{:?}", at(&frame, -0x28));
    let c = printed(64, f);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// D, the base on a proven argument: `push 9; mov eax, [esp+ecx*4]; push
/// eax; call f` with `f`'s `ret 8` — the read merged into `push 9`'s slot is
/// given back, so `f` keeps both arguments; an indexed store there instead
/// would change the argument, and the object is doubtful. After a caller's
/// `add esp, 8` nothing proves the argument: doubtful.
#[test]
fn x86_a_proven_argument_holding_the_base_stays_an_argument() {
    fn stdcall(f: Code) -> SsaFunc {
        let at_call = frame_of(32, f).calls[0].at;
        build_with_purges(32, f, &ImageHashMap::from_iter([(at_call, 8u32)]))
    }
    fn body(a: &mut CodeAssembler, store: bool, cdecl: bool) -> Result<(), IcedError> {
        a.sub(esp, 16)?;
        a.mov(dword_ptr(esp + 8), 3)?;
        a.mov(dword_ptr(esp), 1)?;
        a.push(esi)?;
        a.push(edi)?;
        a.mov(ecx, dword_ptr(esp + 28))?;
        a.push(9)?;
        if store {
            a.mov(dword_ptr(esp + ecx * 4), 7)?;
            a.mov(eax, 5)?;
        } else {
            a.mov(eax, dword_ptr(esp + ecx * 4))?;
        }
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
    let ssa = stdcall(|a| body(a, false, false));
    let frame = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert!(!doubtful(&frame), "{:?}", frame.indexed);
    assert_eq!(at(&frame, -28).reads, 0, "{:?}", at(&frame, -28));
    assert_eq!(frame.calls[0].stack_args.len(), 2, "{:?}", frame.calls);
    let c = printed_ssa(32, &ssa);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let ssa = stdcall(|a| body(a, true, false));
    let frame = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    let frame = frame_of(32, |a| body(a, false, true));
    assert!(doubtful(&frame), "{:?}", frame.indexed);
}

/// E: two byte reads of `char buf[8]` at `ebp-18h` (−28) — `[ebp+ebx-14h]`
/// with a zero-extended `ebx` (the frame's base −24, nothing below it) and
/// `[ebp+edx-13h]` with `edx = ecx - 1` and a signed `ecx` (base −23,
/// reaching `buf[0..4]` and the local `x` at −32 below). Simplified (`edx *
/// 1` is `edx`), the printer sums the index's `-1` into the base and gets
/// −24 for both; it must take the second read's own object, whose base is
/// not −24, and refuse — not the first read's, which holds no byte below
/// −24. x64 the same with `rsp`.
fn two_bases(bits: u32) -> Code {
    if bits == 32 {
        |a| {
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.sub(esp, 0x20)?;
            a.mov(dword_ptr(ebp - 0x18), 0x6463_6261)?;
            a.mov(dword_ptr(ebp - 0x14), 0x6867_6665)?;
            a.mov(dword_ptr(ebp - 0x1C), 0x11)?;
            a.movzx(ebx, byte_ptr(ebp + 12))?;
            a.mov(ecx, dword_ptr(ebp + 8))?;
            a.movzx(eax, byte_ptr(ebp + ebx - 0x14))?;
            a.lea(edx, dword_ptr(ecx - 1))?;
            a.movzx(edx, byte_ptr(ebp + edx - 0x13))?;
            a.add(eax, edx)?;
            a.add(eax, dword_ptr(ebp - 0x1C))?;
            a.mov(esp, ebp)?;
            a.pop(ebp)?;
            a.ret()
        }
    } else {
        |a| {
            a.sub(rsp, 0x38)?;
            a.mov(dword_ptr(rsp + 0x10), 0x6463_6261)?;
            a.mov(dword_ptr(rsp + 0x14), 0x6867_6665)?;
            a.mov(dword_ptr(rsp + 0x0C), 0x11)?;
            a.movzx(ebx, dl)?;
            a.movsxd(rcx, ecx)?;
            a.movzx(eax, byte_ptr(rsp + rbx + 0x10))?;
            a.lea(rdx, qword_ptr(rcx - 1))?;
            a.movzx(edx, byte_ptr(rsp + rdx + 0x11))?;
            a.add(eax, edx)?;
            a.add(eax, dword_ptr(rsp + 0x0C))?;
            a.add(rsp, 0x38)?;
            a.ret()
        }
    }
}

/// x86 High keeps `edx = ecx - 1` in a variable here, so the printer sums
/// the frame's base −23 itself: the second read's own object, which holds
/// `x` (the array from −32), or a refusal — never the first read's array
/// from −24.
#[test]
fn x86_the_printer_takes_the_object_of_the_access_not_of_its_summed_base() {
    let frame = frame_of(32, two_bases(32));
    let bases: Vec<i64> = frame.indexed.iter().map(|o| o.base).collect();
    assert_eq!(bases, [-0x18, -0x17], "{:?}", frame.indexed);
    let c = printed_with(32, &build(32, two_bases(32)), true);
    let held = c.text.contains("uint8_t __vect_frame_s_m32[32];");
    assert!(refused(&c) || held, "{:?}\n{}", c.diagnostics, c.text);
}

/// x64 sums the second read's base as −0x28, not the frame's −0x27: the
/// read's own object (down to `x` at −0x2C) holds it, so the C is one array
/// from the stack term up to the return address — never the first read's
/// array from −0x28.
#[test]
fn x64_the_printer_takes_the_object_of_the_access_not_of_its_summed_base() {
    let frame = frame_of(64, two_bases(64));
    let bases: Vec<i64> = frame.indexed.iter().map(|o| o.base).collect();
    assert_eq!(bases, [-0x28, -0x27], "{:?}", frame.indexed);
    let c = printed_with(64, &build(64, two_bases(64)), true);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let array = "uint8_t __vect_frame_s_m56[56]; /* frame top: 0 */";
    assert!(c.text.contains(array), "{}", c.text);
}

/// C for the call itself: `h` is `stdcall` (`ret 4`) and the caller's `add
/// esp, 8` after it frees two pushed scalars — `h` gets one argument, not
/// the scalar beyond its `ret N` bytes (`high::args` `placed_by_call`).
#[test]
fn x86_a_callee_that_cleans_up_is_passed_only_its_ret_n_bytes() {
    let f: Code = |a| {
        a.push(6)?;
        a.push(7)?;
        a.mov(eax, dword_ptr(esp + 12))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.ret()
    };
    let at_call = frame_of(32, f).calls[0].at;
    let ssa = build_with_purges(32, f, &ImageHashMap::from_iter([(at_call, 4u32)]));
    let frame = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert_eq!((frame.calls[0].purge, frame.calls[0].cleanup), (4, 8), "{:?}", frame.calls);
    assert_eq!(frame.calls[0].stack_args.len(), 3, "{:?}", frame.calls);
    let c = printed_ssa(32, &ssa);
    let call = c.text.lines().find(|l| l.contains("sub_402000(")).expect("the call");
    assert!(!call.contains(','), "{call}\n{}", c.text);
}
