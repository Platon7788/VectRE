//! What proves a pushed slot an argument, or a slot no argument, for an
//! indexed frame object (`stack_slots` `roles`), how the caller's cleanup
//! is measured (`frame` `calls`), and what the printer does with an access
//! whose address High keeps in a variable or sums differently
//! (`c_print` `indexed`).
//!
//! - A pushed slot is an argument only by the callee's `ret N`. The
//!   caller's cleanup proves none: a teardown merged into it ahead of `pop
//!   esi`, an instruction or a jump to a shared epilogue, or a free of
//!   pushed locals in the middle of the function. Any other pushed slot the
//!   walk meets makes the object doubtful, and the printer refuses.
//! - The caller's cleanup is the sum of the SP raises after the call (`pop
//!   ecx; pop ecx` frees 8 bytes), and a cleanup `pop` is no read of the
//!   slot. It bounds the arguments (a local beyond is data), wherever the
//!   call's block ends; a call's argument area is not capped at eight
//!   positions.
//! - The printer takes an access's own object when it holds the summed
//!   base, and refuses an access the frame keyed whose address it cannot
//!   sum up.
mod common;
use common::{budget, build, build_with_purges};
use iced_x86::code_asm::*;
use vect_decomp::frame::{Frame, Slot};
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, Meter, Param, ParamLoc, Return, Signature,
    ValueKind, analyze_frame, build_high, build_structure, emit_c, simplify,
};
use vect_ir::{ImageHashMap, SsaFunc};

type Code = fn(&mut CodeAssembler) -> Result<(), IcedError>;

fn printed_full(
    bits: u32,
    ssa: &SsaFunc,
    callees: &[(u64, Signature)],
    simplified: bool,
) -> Decompiled {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let mut sig = Signature::bottom(&abi);
    sig.ret = Some(Return {
        kind: ValueKind::Int,
        size: (bits / 8) as u16,
        confidence: Confidence::Confirmed,
    });
    let mut high = build_high(ssa, &frame, &abi, &sig, callees, budget());
    assert!(high.done, "{:?}", high.diagnostics);
    if simplified {
        simplify(&mut high.value, &mut Meter::new(budget())).expect("simplifies");
    }
    let st = build_structure(&high.value, Some(ssa), None, budget());
    emit_c(&high.value, &st.value, &sig, ssa.entry_addr, bits, None)
}

fn printed(bits: u32, f: Code) -> Decompiled {
    printed_full(bits, &build(bits, f), &[], false)
}

fn frame_of(bits: u32, f: Code) -> Frame {
    analyze_frame(&build(bits, f), &Abi::for_bits(bits), budget()).value
}

/// `f` with its first call's callee cleaning up `n` bytes (`ret n`).
fn stdcall(f: Code, n: u32) -> SsaFunc {
    let at = frame_of(32, f).calls[0].at;
    build_with_purges(32, f, &ImageHashMap::from_iter([(at, n)]))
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

/// The function refuses, its frame object doubtful.
fn refuses(bits: u32, f: Code) {
    let frame = frame_of(bits, f);
    assert!(doubtful(&frame), "{:?}", frame.indexed);
    let c = printed(bits, f);
    assert!(refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// The scalar `x` (read by its address) above the array `push 3; push 2;
/// push 1`, `buf[i]` by a signed index, `push eax; call f`, then the
/// cleanup `add esp, 14h` merged with the teardown and `tail` before `ret`.
fn scalar_and_pushed_array(a: &mut CodeAssembler, tail: Code) -> Result<(), IcedError> {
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
    tail(a)
}

/// Finding 1: the merged teardown `add esp, 14h` is followed by `add eax,
/// 1` before the `ret`, or by a `jmp` to a shared epilogue: the pushed
/// array is no proven argument — doubtful. It used to be: the C declared
/// the array over the pushes and gave `1, 2, 3` to `f`.
#[test]
fn x86_a_teardown_merged_ahead_of_other_code_proves_no_argument() {
    refuses(32, |a| {
        scalar_and_pushed_array(a, |a| {
            a.add(eax, 1)?;
            a.ret()
        })
    });
    refuses(32, |a| {
        let mut epilogue = a.create_label();
        scalar_and_pushed_array(a, |_| Ok(()))?;
        a.jmp(epilogue)?;
        a.nop()?;
        a.set_label(&mut epilogue)?;
        a.ret()
    });
}

/// Finding 5: the MSVC layout — `push esi` above the locals, the merged
/// teardown `add esp, 14h; pop esi; ret`.
#[test]
fn x86_a_teardown_merged_ahead_of_a_callee_saved_pop_proves_no_argument() {
    let f: Code = |a| {
        a.push(esi)?;
        a.sub(esp, 4)?;
        a.mov(dword_ptr(esp), 5)?;
        a.push(3)?;
        a.push(2)?;
        a.push(1)?;
        a.mov(ecx, dword_ptr(esp + 0x18))?;
        a.mov(eax, dword_ptr(esp + ecx * 4 + 8))?;
        a.add(eax, dword_ptr(esp + 0x0C))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 0x14)?;
        a.pop(esi)?;
        a.ret()
    };
    let frame = frame_of(32, f);
    assert_eq!(frame.calls[0].cleanup, 0x14, "{:?}", frame.calls);
    for k in [-0x14, -0x10, -0x0C] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    refuses(32, f);
}

/// Finding 2: the pushed array freed by a cleanup in the middle of the
/// function, the object holding the scalar `x` too. The review's shape
/// (`add esp, 14h; mov eax, [esp]; add esp, 4; ret`, which reads the return
/// address and leaves the frame unbalanced) and the corrected one (`add
/// esp, 10h`, `x` read back) both refuse.
#[test]
fn x86_a_pushed_array_freed_in_the_middle_of_the_function_refuses() {
    fn body(a: &mut CodeAssembler, cleanup: i32) -> Result<(), IcedError> {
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
        a.add(esp, cleanup)?;
        a.mov(eax, dword_ptr(esp))?;
        a.add(esp, 4)?;
        a.ret()
    }
    let review = printed(32, |a| body(a, 0x14));
    assert!(refused(&review), "{:?}\n{}", review.diagnostics, review.text);
    let corrected: Code = |a| body(a, 0x10);
    let frame = frame_of(32, corrected);
    assert_eq!(frame.calls[0].cleanup, 0x10, "{:?}", frame.calls);
    assert!(at(&frame, -4).reached, "{:?}", at(&frame, -4));
    refuses(32, corrected);
}

/// Finding 3: MSVC's `pop ecx; pop ecx` cleans up 8 bytes, and a cleanup
/// `pop` is no read: `push 9` (−28, the base's own slot) is no data, so the
/// object neither ends at the save of `edi` above it nor takes the pushes
/// in — it is doubtful.
#[test]
fn x86_a_pop_pair_cleanup_frees_eight_bytes_and_reads_no_slot() {
    let f: Code = |a| {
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
        a.pop(ecx)?;
        a.pop(ecx)?;
        a.pop(edi)?;
        a.pop(esi)?;
        a.add(esp, 16)?;
        a.ret()
    };
    let frame = frame_of(32, f);
    assert_eq!(frame.calls[0].cleanup, 8, "{:?}", frame.calls);
    for k in [-32, -28] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    refuses(32, f);
}

/// Finding 6: `buf` (bytes only) read by a signed index over the push of
/// `9` (at the SP of the read), `pop ecx; pop ecx`: the push is no data of
/// the array (it is read only by a cleanup `pop`) — doubtful. The cleanup
/// takes in the teardown `add esp, 10h` right after the pops: it bounds the
/// arguments, it proves none.
#[test]
fn x86_pushes_read_back_by_cleanup_pops_are_no_data() {
    let f: Code = |a| {
        a.sub(esp, 0x10)?;
        a.mov(ecx, dword_ptr(esp + 0x14))?;
        a.push(9)?;
        a.mov(eax, dword_ptr(esp + ecx * 4 + 4))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.pop(ecx)?;
        a.pop(ecx)?;
        a.add(esp, 0x10)?;
        a.ret()
    };
    let frame = frame_of(32, f);
    assert_eq!(frame.calls[0].cleanup, 0x18, "{:?}", frame.calls);
    for k in [-0x18, -0x14] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    refuses(32, f);
}

/// Finding 7: `if (c) f(7);` ends its block with the cleanup `add esp, 4`,
/// falling through to the join: the cleanup still bounds `f`'s argument
/// bytes, so the locals `a[0]`, `a[1]` above them are data and `end[i]`
/// (a zero-extended index) is printed.
#[test]
fn x86_a_cleanup_ending_an_if_branch_bounds_the_arguments() {
    let f: Code = |a| {
        let mut join = a.create_label();
        a.sub(esp, 8)?;
        a.mov(dword_ptr(esp), 1)?;
        a.mov(dword_ptr(esp + 4), 2)?;
        a.mov(edx, dword_ptr(esp + 0x0C))?;
        a.test(edx, edx)?;
        a.jz(join)?;
        a.push(7)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.set_label(&mut join)?;
        a.movzx(ecx, byte_ptr(esp + 0x10))?;
        a.mov(eax, dword_ptr(esp + ecx * 4))?;
        a.add(esp, 8)?;
        a.ret()
    };
    let frame = frame_of(32, f);
    assert!(!doubtful(&frame), "{:?}", frame.indexed);
    assert!(at(&frame, -4).reached, "{:?}", at(&frame, -4));
    assert_eq!(frame.calls[0].stack_args.len(), 1, "{:?}", frame.calls);
    let c = printed(32, f);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// Finding 4, x86: GCC writes `g`'s ten arguments with `mov [esp+N]` (no
/// cleanup proves their bytes), `buf` above them, a signed index reaching
/// down: the ninth and tenth arguments lie past eight positions, but still
/// in `g`'s argument area — doubts, not data of the array.
#[test]
fn x86_a_call_of_ten_arguments_takes_its_ninth_and_tenth_too() {
    let f: Code = |a| {
        a.sub(esp, 0x3C)?;
        a.mov(dword_ptr(esp + 0x30), 1)?;
        a.mov(dword_ptr(esp + 0x34), 2)?;
        a.mov(dword_ptr(esp + 0x38), 3)?;
        for i in 1..10 {
            a.mov(dword_ptr(esp + 4 * i), i)?;
        }
        a.mov(ecx, dword_ptr(esp + 0x40))?;
        a.mov(eax, dword_ptr(esp + ecx * 4 + 0x30))?;
        a.mov(dword_ptr(esp), eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 0x3C)?;
        a.ret()
    };
    let frame = frame_of(32, f);
    for k in [-0x1C, -0x18] {
        assert!(!at(&frame, k).reached, "{:?}", at(&frame, k));
    }
    refuses(32, f);
}

/// Finding 4, Win64: thirteen arguments, the thirteenth at `rsp+60h` (−18h)
/// past the eight positions after the home area.
#[test]
fn x64_a_call_of_thirteen_arguments_takes_its_last_too() {
    let f: Code = |a| {
        a.sub(rsp, 0x78)?;
        a.mov(dword_ptr(rsp + 0x70), 1)?;
        a.mov(dword_ptr(rsp + 0x74), 2)?;
        for i in 0..9 {
            a.mov(qword_ptr(rsp + 0x20 + 8 * i), i)?;
        }
        a.movsxd(rcx, ecx)?;
        a.mov(eax, dword_ptr(rsp + rcx * 4 + 0x70))?;
        a.mov(ecx, eax)?;
        // Every register position is written: Win64 positions are fixed (F1).
        a.xor(edx, edx)?;
        a.xor(r8d, r8d)?;
        a.xor(r9d, r9d)?;
        a.call(0x40_2000)?;
        a.add(rsp, 0x78)?;
        a.ret()
    };
    let frame = frame_of(64, f);
    assert!(!at(&frame, -0x18).reached, "{:?}", at(&frame, -0x18));
    refuses(64, f);
}

/// x86 `f(9, buf[i] * buf[i])` through `lea edx, [esp+ecx*4+8]` read twice
/// — High keeps the address in a variable — over `a[0]`, `a[1]` and the
/// push of `9`, `f`'s argument pushed before it: `cdecl`, the push is
/// unproven and the frame's object doubtful.
fn incremented_through_a_register(a: &mut CodeAssembler, cdecl: bool) -> Result<(), IcedError> {
    a.sub(esp, 12)?;
    a.mov(dword_ptr(esp), 1)?;
    a.mov(dword_ptr(esp + 4), 2)?;
    a.mov(ecx, dword_ptr(esp + 16))?;
    a.push(9)?;
    a.lea(edx, dword_ptr(esp + ecx * 4 + 8))?;
    a.mov(eax, dword_ptr(edx))?;
    a.imul_2(eax, dword_ptr(edx))?;
    a.push(eax)?;
    a.call(0x40_2000)?;
    if cdecl {
        a.add(esp, 8)?;
    }
    a.add(esp, 12)?;
    a.ret()
}

/// Finding 8, x86: the printer resolves the variable to the access's own
/// object and refuses a doubtful one; `stdcall` (`ret 8` proves the push)
/// it prints.
#[test]
fn x86_an_indexed_address_kept_in_a_variable_meets_its_object() {
    refuses(32, |a| incremented_through_a_register(a, true));
    let ssa = stdcall(|a| incremented_through_a_register(a, false), 8);
    let c = printed_full(32, &ssa, &[], false);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// Finding 8, Win64: `lea rax, [rsp+rcx*4+28h]` used for a load and a
/// store — High keeps the address in a variable; `a[0]`, `a[1]` at
/// `rsp+20h` lie in `g`'s fifth argument position below a signed index:
/// the object is doubtful, and the printer refuses as for a plain read.
#[test]
fn x64_an_indexed_address_kept_in_a_variable_meets_its_object() {
    refuses(64, |a| {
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
        a.lea(rax, qword_ptr(rsp + rcx * 4 + 0x28))?;
        a.mov(edx, dword_ptr(rax))?;
        a.inc(edx)?;
        a.mov(dword_ptr(rax), edx)?;
        a.mov(eax, dword_ptr(rsp + 0x28))?;
        a.add(rsp, 0x38)?;
        a.ret()
    });
}

/// Finding 9, x86: a byte index `15 - i` (`[esp+eax+10h]` with `eax = 15 -
/// ecx`): the printer sums the base as −1, the frame's object of the access
/// is based at −16 and holds it — printed, not refused.
#[test]
fn x86_the_printer_takes_an_object_that_holds_its_summed_base() {
    let f: Code = |a| {
        a.sub(esp, 0x20)?;
        a.mov(dword_ptr(esp + 0x10), 0x6463_6261)?;
        a.mov(dword_ptr(esp + 0x14), 0x6867_6665)?;
        a.mov(dword_ptr(esp + 0x18), 0x6C6B_6A69)?;
        a.mov(dword_ptr(esp + 0x1C), 0x706F_6E6D)?;
        a.mov(ecx, dword_ptr(esp + 0x24))?;
        a.mov(eax, 15)?;
        a.sub(eax, ecx)?;
        a.movzx(eax, byte_ptr(esp + eax + 0x10))?;
        a.add(esp, 0x20)?;
        a.ret()
    };
    let frame = frame_of(32, f);
    assert!(!doubtful(&frame), "{:?}", frame.indexed);
    let c = printed_full(32, &build(32, f), &[], true);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// The callee `g` with `n` stack parameters of `x86`, none confirmed: the
/// call site decides how many it is passed (`high::args` `placed_by_call`).
fn guessed(n: usize) -> Vec<(u64, Signature)> {
    let abi = Abi::for_bits(32);
    let mut sig = Signature::bottom(&abi);
    sig.params = (0..n)
        .map(|index| Param {
            index,
            loc: ParamLoc::Stack { offset: 4 + 4 * index as i64 },
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Hypothesis,
        })
        .collect();
    vec![(0x40_2000, sig)]
}

fn call_line(c: &Decompiled) -> &str {
    c.text.lines().find(|l| l.contains("sub_402000(")).expect("the call")
}

/// `placed_by_call`: a callee guessed to take three arguments is passed
/// what the call site proves — `ret 4` one argument (the caller's `add esp,
/// 8` after it frees its own pushes), a caller's `add esp, 8` two (the
/// third push is `g`'s argument, pushed before `f`'s).
#[test]
fn x86_a_guessed_callee_is_passed_the_bytes_its_call_removes() {
    fn body(a: &mut CodeAssembler) -> Result<(), IcedError> {
        a.push(6)?;
        a.push(7)?;
        a.mov(eax, dword_ptr(esp + 12))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.ret()
    }
    let ssa = stdcall(body, 4);
    let c = printed_full(32, &ssa, &guessed(3), false);
    let call = call_line(&c);
    assert!(!call.contains(','), "{call}\n{}", c.text);
    let cdecl: Code = |a| {
        a.push(5)?;
        a.push(6)?;
        a.mov(eax, dword_ptr(esp + 12))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.call(0x40_2100)?;
        a.add(esp, 4)?;
        a.ret()
    };
    assert_eq!(frame_of(32, cdecl).calls[0].stack_args.len(), 3);
    let c = printed_full(32, &build(32, cdecl), &guessed(3), false);
    let call = call_line(&c);
    assert_eq!(call.matches(',').count(), 1, "{call}\n{}", c.text);
}

/// x86 /Od: `f(7)` cleaned up by `add esp, 4`, then `buf[i]` read in a loop
/// that addresses through `ebp` and never names the SP: the loop's SP is
/// the one its predecessors leave (the lowest of them), so the push of `7`
/// lies below it — no byte of the array — and the object is printed.
#[test]
fn x86_a_block_that_never_names_the_sp_takes_it_from_its_predecessors() {
    let f: Code = |a| {
        let mut again = a.create_label();
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 8)?;
        a.mov(dword_ptr(ebp - 8), 1)?;
        a.mov(dword_ptr(ebp - 4), 2)?;
        a.push(7)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(ecx, dword_ptr(ebp + 8))?;
        a.xor(edx, edx)?;
        a.set_label(&mut again)?;
        a.add(edx, dword_ptr(ebp + ecx * 4 - 8))?;
        a.dec(ecx)?;
        a.jnz(again)?;
        a.mov(eax, edx)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    };
    let frame = frame_of(32, f);
    assert!(!doubtful(&frame), "{:?}", frame.indexed);
    assert!(!at(&frame, -16).reached, "{:?}", at(&frame, -16));
    assert_eq!(frame.calls[0].stack_args.len(), 1, "{:?}", frame.calls);
    let c = printed(32, f);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// A copy into a local (`rep movsb`, lifted as a loop over `rdi`/`edi`):
/// High keeps the loop's pointer in a variable of two definitions — the
/// local's address and itself plus the step. The frame's object of the
/// store holds it: printed. With `g`'s argument position below the local
/// (Win64 `mov [rsp+20h], 1` before the call) the object is doubtful and
/// the printer refuses, as for a folded address.
#[test]
fn a_loop_pointer_into_a_local_meets_its_object() {
    let x64: Code = |a| {
        a.sub(rsp, 0x38)?;
        a.mov(rsi, rcx)?;
        a.lea(rdi, qword_ptr(rsp + 0x20))?;
        a.mov(ecx, 8)?;
        a.rep().movsb()?;
        a.mov(eax, dword_ptr(rsp + 0x20))?;
        a.add(rsp, 0x38)?;
        a.ret()
    };
    let c = printed(64, x64);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let x86: Code = |a| {
        a.push(esi)?;
        a.push(edi)?;
        a.sub(esp, 8)?;
        a.mov(esi, dword_ptr(esp + 0x14))?;
        a.lea(edi, dword_ptr(esp))?;
        a.mov(ecx, 8)?;
        a.rep().movsb()?;
        a.mov(eax, dword_ptr(esp))?;
        a.add(esp, 8)?;
        a.pop(edi)?;
        a.pop(esi)?;
        a.ret()
    };
    let c = printed(32, x86);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    refuses(64, |a| {
        a.sub(rsp, 0x48)?;
        a.mov(dword_ptr(rsp + 0x20), 1)?;
        // Every register position is written: Win64 positions are fixed (F1).
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.xor(r8d, r8d)?;
        a.xor(r9d, r9d)?;
        a.call(0x40_2000)?;
        a.mov(rsi, rbx)?;
        a.lea(rdi, qword_ptr(rsp + 0x28))?;
        a.mov(ecx, 8)?;
        a.rep().movsb()?;
        a.mov(eax, dword_ptr(rsp + 0x28))?;
        a.add(rsp, 0x48)?;
        a.ret()
    });
}
