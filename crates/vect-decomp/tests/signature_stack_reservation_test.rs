//! MSVC debug uses push ecx as stack allocation, not as an argument read.
mod common;
use common::{budget, build, build_with_purges};
use iced_x86::code_asm::*;
use vect_decomp::{Abi, Convention, Signature, analyze_frame, infer_signature};
use vect_ir::{ImageHashMap, OpCode, SsaFunc};

fn retained(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) {
    let ssa = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.push(ecx)?;
        f(a)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    assert_eq!(sig.value.convention, Convention::Thiscall);
    assert!(
        sig.value
            .params
            .iter()
            .any(|p| p.index == 0 && p.confidence == vect_decomp::Confidence::Confirmed)
    );
}

#[test]
fn a_reserved_value_read_before_overwrite_is_a_real_input() {
    retained(|a| {
        a.mov(eax, dword_ptr(ebp - 4))?;
        a.mov(dword_ptr(ebp - 4), 7)
    })
}

#[test]
fn a_partial_overwrite_preserves_the_original_input() {
    retained(|a| {
        a.mov(byte_ptr(ebp - 4), 7)?;
        a.mov(eax, dword_ptr(ebp - 4))
    })
}

#[test]
fn an_unknown_memory_alias_prevents_the_overwrite_proof() {
    // The local's address escapes to a global, so the unknown load may read
    // the reserved `ecx` before the overwrite, and its value is returned.
    retained(|a| {
        a.lea(edx, dword_ptr(ebp - 4))?;
        a.mov(dword_ptr(0x40_5000), edx)?;
        a.mov(eax, dword_ptr(esi))?;
        a.mov(dword_ptr(ebp - 4), 7)?;
        a.add(eax, dword_ptr(ebp - 4))
    })
}

#[test]
fn a_call_prevents_the_overwrite_proof() {
    retained(|a| {
        a.call(0x500000u64)?;
        a.mov(dword_ptr(ebp - 4), 7)?;
        a.mov(eax, 1)
    })
}

#[test]
fn overwritten_push_ecx_reserves_stack_without_a_fastcall_parameter() {
    let ssa = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.push(ecx)?;
        a.movzx(eax, byte_ptr(ebp + 8))?;
        a.mov(dword_ptr(ebp - 4), eax)?;
        a.mov(eax, dword_ptr(ebp - 4))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let sig = infer_signature(&ssa, &frame.value, &abi, &[], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    assert_eq!(sig.value.convention, Convention::Cdecl, "{:?}", sig.value);
    assert_eq!(sig.value.params.len(), 1);
}

#[test]
fn a_call_with_its_arguments_below_the_reservation_keeps_the_overwrite_proof() {
    // MSVC /O2: `push ecx` reserves a local that is first written after a
    // call whose own argument lies below it — `ecx` is no input.
    let ssa = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.push(ecx)?;
        a.push(esi)?;
        a.push(5)?;
        a.call(0x500000u64)?;
        a.add(esp, 4)?;
        a.mov(dword_ptr(ebp - 4), eax)?;
        a.mov(eax, dword_ptr(ebp - 4))?;
        a.pop(esi)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let sig = infer_signature(&ssa, &frame.value, &abi, &[], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    assert_eq!(sig.value.convention, Convention::Cdecl, "{:?}", sig.value);
    assert!(sig.value.params.is_empty(), "{:?}", sig.value);
}

#[test]
fn the_overwrite_window_counts_instructions_not_operations() {
    // lua-x86-O2 sub_401000: four saved registers and two pushed arguments
    // between the reservation and its overwrite after the call — past 64
    // SSA operations (a push is six, a call adds one per volatile register),
    // well within the window in instructions.
    let ssa = build(32, |a| {
        a.push(ecx)?;
        a.push(ebx)?;
        a.push(ebp)?;
        a.push(esi)?;
        a.push(edi)?;
        a.push(dword_ptr(esp + 32))?;
        a.push(dword_ptr(esp + 28))?;
        a.call(0x500000u64)?;
        a.add(esp, 8)?;
        a.mov(dword_ptr(esp + 16), eax)?;
        a.mov(eax, dword_ptr(esp + 16))?;
        a.pop(edi)?;
        a.pop(esi)?;
        a.pop(ebp)?;
        a.pop(ebx)?;
        a.pop(ecx)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let sig = infer_signature(&ssa, &frame.value, &abi, &[], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    assert_eq!(sig.value.convention, Convention::Cdecl, "{:?}", sig.value);
}

/// `push ecx` reserving a local never written, popped back before `ret`
/// into `pop`'s register `r`; the signature's convention.
fn popped_into(r: AsmRegister32) -> Convention {
    let ssa = build(32, |a| {
        a.push(ecx)?;
        a.push(esi)?;
        a.mov(esi, dword_ptr(esp + 12))?;
        a.push(esi)?;
        a.call(0x500000u64)?;
        a.add(esp, 4)?;
        a.pop(esi)?;
        a.pop(r)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let sig = infer_signature(&ssa, &frame.value, &abi, &[], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    sig.value.convention
}

#[test]
fn a_reservation_popped_back_unread_is_no_input() {
    // lua-x86-O2 luaV_finishget: `pop ecx` before `ret` — volatile, no result.
    assert_eq!(popped_into(ecx), Convention::Cdecl);
    // Popped into the result register, the caller's `ecx` is returned.
    assert_eq!(popped_into(eax), Convention::Thiscall);
}

#[test]
fn a_reservation_overwritten_before_its_real_read_on_one_path_is_no_input() {
    // lua-x86-O2 sub_410C80: the local is written and read back on one
    // branch; on the other it is only popped back into `ecx` before `ret`.
    let ssa = build(32, |a| {
        let mut skip = a.create_label();
        let mut done = a.create_label();
        a.push(ecx)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.test(eax, eax)?;
        a.je(skip)?;
        a.mov(dword_ptr(esp), eax)?;
        a.push(eax)?;
        a.call(0x500000u64)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp))?;
        a.jmp(done)?;
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        a.set_label(&mut done)?;
        a.pop(ecx)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let sig = infer_signature(&ssa, &frame.value, &abi, &[], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    assert_eq!(sig.value.convention, Convention::Cdecl, "{:?}", sig.value);
}

type Code = fn(&mut CodeAssembler) -> Result<(), IcedError>;

/// The x86 signature of `code`, its first call's callee taking `ret N`
/// (`purge`, 0: cleans up nothing).
fn signed(code: Code, purge: u32) -> Signature {
    let first_call = |ssa: &SsaFunc| {
        ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).unwrap().addr
    };
    let mut ssa = build(32, code);
    if purge > 0 {
        let at = first_call(&ssa);
        ssa = build_with_purges(32, code, &ImageHashMap::from_iter([(at, purge)]));
    }
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let sig = infer_signature(&ssa, &frame.value, &abi, &[], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    sig.value
}

#[test]
fn a_reservation_freed_after_the_call_cleanup_is_no_input() {
    // MSVC /O2: `push ecx` reserves a local; the call's argument goes by
    // `add esp, 4`, the reservation by `pop ecx` — together eight bytes, but
    // one call's arguments go by one instruction of either kind: the window
    // of `f`'s arguments is four bytes and `ecx` no input (summed, it was a
    // false `thiscall`).
    let cleanup: Code = |a| {
        a.push(ecx)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.push(eax)?;
        a.call(0x50_0000u64)?;
        a.add(esp, 4)?;
        a.pop(ecx)?;
        a.ret()
    };
    let s = signed(cleanup, 0);
    assert_eq!(s.convention, Convention::Cdecl, "{s:?}");
    assert_eq!(s.params.len(), 1, "{s:?}");
    // `f` cleans up its own argument (`ret 4`): the caller's `pop ecx; pop
    // ecx` frees its two reservations, no argument of `f`.
    let stdcall: Code = |a| {
        a.push(ecx)?;
        a.push(ecx)?;
        a.push(dword_ptr(esp + 0x0C))?;
        a.call(0x50_0000u64)?;
        a.pop(ecx)?;
        a.pop(ecx)?;
        a.ret()
    };
    let s = signed(stdcall, 4);
    assert_eq!(s.convention, Convention::Cdecl, "{s:?}");
    assert_eq!(s.params.len(), 1, "{s:?}");
}

#[test]
fn a_register_pushed_as_an_argument_stays_an_input() {
    // `ecx` pushed as `f`'s second argument: freed with the first by one
    // `add esp, 8`, by `pop ecx; pop ecx`, or by `f`'s own `ret 8` — the
    // caller's `ecx` reaches `f`, a real input.
    let add: Code = |a| {
        a.push(ecx)?;
        a.push(5)?;
        a.call(0x50_0000u64)?;
        a.add(esp, 8)?;
        a.ret()
    };
    let pops: Code = |a| {
        a.push(ecx)?;
        a.push(5)?;
        a.call(0x50_0000u64)?;
        a.pop(ecx)?;
        a.pop(ecx)?;
        a.ret()
    };
    let stdcall: Code = |a| {
        a.push(ecx)?;
        a.push(5)?;
        a.call(0x50_0000u64)?;
        a.ret()
    };
    for (name, code, purge) in [("add", add, 0), ("pops", pops, 0), ("stdcall", stdcall, 8)] {
        let s = signed(code, purge);
        assert_eq!(s.convention, Convention::Thiscall, "{name}: {s:?}");
        assert!(s.params.iter().any(|p| p.index == 0), "{name}: {s:?}");
    }
    // A `__fastcall` forwarder to a `cdecl` `f(a, b)`: both registers.
    let forward: Code = |a| {
        a.push(edx)?;
        a.push(ecx)?;
        a.call(0x50_0000u64)?;
        a.pop(ecx)?;
        a.pop(ecx)?;
        a.ret()
    };
    let s = signed(forward, 0);
    assert_eq!(s.convention, Convention::Fastcall, "{s:?}");
    assert_eq!(s.params.len(), 2, "{s:?}");
}
