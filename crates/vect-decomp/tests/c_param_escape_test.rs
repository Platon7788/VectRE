//! A parameter slot whose address leaves the function keeps no entry value:
//! the callee may write it, so a read of the slot after the call is not the
//! parameter (`return a0;` would be wrong C). Whether an address leaves is
//! the frame-use analysis' escape set — the same one that widens the C
//! objects — however the address is carried: a `cmov` select, a store to
//! memory, a plain argument.
mod common;
use common::{Slice, budget, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::{
    Abi, Decompiled, DiagnosticKind, analyze_frame, build_high, build_structure, emit_c,
    infer_signature,
};
use vect_disasm::Disassembler;
use vect_lift::x86::X86Lifter;

fn c_of(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Decompiled {
    let mut a = CodeAssembler::new(bits).unwrap();
    f(&mut a).unwrap();
    let bytes = a.assemble(origin(bits)).unwrap();
    let code = Slice { base: origin(bits), bytes };
    let dis = Disassembler::new(bits).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(bits);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    emit_c(&high, &st, &sig, code.base, bits, None)
}

/// No read the check finds undefined: the C is honest about what the call
/// may have written.
fn honest(c: &Decompiled) {
    assert!(
        !c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}\n{}",
        c.diagnostics,
        c.text
    );
}

/// `int f(int a, int c, int *q) { g(c ? &a : q); return a; }` (x86): the
/// argument is selected by `cmove`, lifted as `(x & m) | (y & ~m)`. `g` may
/// write `a`, so the reload after the call is no copy of `a0`.
#[test]
fn x86_a_parameter_address_selected_by_cmov_is_no_alias() {
    let c = c_of(32, |a| {
        a.mov(eax, dword_ptr(esp + 8))?;
        a.mov(edx, dword_ptr(esp + 12))?;
        a.lea(ecx, dword_ptr(esp + 4))?;
        a.test(eax, eax)?;
        a.cmove(ecx, edx)?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    assert!(!c.text.contains("return a0;"), "{}", c.text);
    honest(&c);
}

/// The Win64 `/Od` shape of the same: the parameter spilled whole into its
/// home slot, the select between its address and `q`'s, the reload of the
/// home slot after the call.
#[test]
fn x64_a_home_slot_address_selected_by_cmov_is_no_alias() {
    let c = c_of(64, |a| {
        a.mov(qword_ptr(rsp + 24), r8)?;
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.sub(rsp, 40)?;
        a.lea(rax, qword_ptr(rsp + 48))?;
        a.cmp(qword_ptr(rsp + 56), 0)?;
        a.cmove(rax, qword_ptr(rsp + 64))?;
        a.mov(rcx, rax)?;
        a.call(0x1_4000_3000)?;
        a.mov(rax, qword_ptr(rsp + 48))?;
        a.add(rsp, 40)?;
        a.ret()
    });
    assert!(!c.text.contains("return a0;"), "{}", c.text);
    honest(&c);
}

/// `*p = &a; g(); return a;` (x86): the address leaves through memory, and
/// `g` may write `a` through it.
#[test]
fn x86_a_parameter_address_stored_to_memory_is_no_alias() {
    let c = c_of(32, |a| {
        a.lea(eax, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(ecx), eax)?;
        a.call(0x40_2000)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    assert!(!c.text.contains("return a0;"), "{}", c.text);
    honest(&c);
}

/// Positive control: `g(q); return a;` — no frame address leaves, the slot
/// keeps its entry value and the read is the parameter.
#[test]
fn x86_without_an_escape_the_parameter_read_is_the_parameter() {
    let c = c_of(32, |a| {
        a.mov(ecx, dword_ptr(esp + 12))?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    assert!(c.text.contains("return a0;"), "{}", c.text);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
}

/// Positive control: a local's address goes to the call. Its object ends
/// at the return address, below the argument slots, so the slot read after
/// the call keeps its entry value: the read is the parameter.
#[test]
fn x86_a_local_escape_leaves_the_parameter_slot_the_parameter() {
    let c = c_of(32, |a| {
        a.sub(esp, 8)?;
        a.lea(eax, dword_ptr(esp))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 12))?;
        a.add(esp, 8)?;
        a.ret()
    });
    assert!(c.text.contains("return a0;"), "{}", c.text);
    honest(&c);
}

/// A bare stack pointer saved into a local and read back for a call (`saved
/// = esp; g(saved)`): the value read is out of sight, so it escapes like a
/// local's address, and the neighbour read after the call is a byte of the
/// array the callee gets, not a separate variable.
#[test]
fn x86_a_saved_stack_pointer_read_back_and_passed_escapes() {
    let c = c_of(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 16)?;
        a.mov(dword_ptr(ebp - 12), 5)?;
        a.mov(dword_ptr(ebp - 4), esp)?;
        a.mov(eax, dword_ptr(ebp - 4))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(ebp - 12))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    // esp = SP at entry − 20; its object reaches the saved ebp (−4), and
    // ebp − 12 = −16 is a byte of it.
    let t = &c.text;
    assert!(t.contains("uint8_t __vect_frame_s_m20[16]; /* frame top: -4 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m20, 4)"), "{t}");
    honest(&c);
}

/// `p = c ? &a : &b` by the address difference (`neg; sbb; and; add`:
/// `&b + ((&a - &b) & m)`), then `g(p)`: either address may be the result,
/// so both escape — `a`'s neighbour read after the call is in `a`'s array.
#[test]
fn x86_an_address_selected_by_a_masked_difference_escapes() {
    let c = c_of(32, |a| {
        a.sub(esp, 64)?;
        a.mov(dword_ptr(esp + 4), 5)?;
        a.lea(edx, dword_ptr(esp))?;
        a.lea(eax, dword_ptr(esp + 48))?;
        a.sub(edx, eax)?;
        a.neg(ecx)?;
        a.sbb(ecx, ecx)?;
        a.and(ecx, edx)?;
        a.add(ecx, eax)?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.add(esp, 64)?;
        a.ret()
    });
    // `a` = `esp` = SP at entry − 64: its object reaches the return address
    // (the argument push and the call's return slot below join it), so `b`
    // at −16 is no separate array and −60 (`esp + 4`) is a byte of it.
    let t = &c.text;
    assert!(t.contains("uint8_t __vect_frame_s_m72[72]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m72, 12)"), "{t}");
    honest(&c);
}

/// `p = (char *)&buf & m` with a mask computed at run time (`and eax, ecx`),
/// then `g(p)`: no select. The address escapes from its base like any
/// other, with no downward slack — a variable mask rounding below the base
/// is not modelled (the accepted risk of a negative index) — and, its
/// offset no longer exact, it touches every parameter slot: the parameter
/// read after the call is its slot, not the parameter.
#[test]
fn x86_an_address_under_a_variable_mask_escapes_from_its_base_only() {
    let c = c_of(32, |a| {
        a.sub(esp, 24)?;
        a.mov(dword_ptr(esp + 4), 5)?;
        a.lea(eax, dword_ptr(esp + 8))?;
        a.and(eax, ecx)?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.add(eax, dword_ptr(esp + 28))?;
        a.add(esp, 24)?;
        a.ret()
    });
    let t = &c.text;
    // The base, `esp + 8` = SP at entry − 20, reaches the return address;
    // `esp + 4` (−24) below it stays a separate slot.
    assert!(t.contains("uint8_t __vect_frame_s_m20[20]; /* frame top: 0 */"), "{t}");
    // The stack parameter (`a1`; `a0` is `ecx`, the mask) is read after the
    // call through its own slot, not bound to the parameter's name.
    assert!(t.contains("uint32_t s4 = a1;"), "{t}");
    assert!(returns_sum_with(t, "s4"), "{t}");
    honest(&c);
}

/// `g(c ? &a : &b)` by a branch (x86): the argument is a φ of two parameter
/// addresses. Whatever the frame makes of it — two candidates or an offset
/// lost — the callee may write `c` between them only if its object covers
/// it; the reload of `c` after the call is honest either way.
#[test]
fn x86_a_branch_selected_parameter_address_is_honest() {
    let c = c_of(32, |a| {
        let mut l = a.create_label();
        a.mov(eax, dword_ptr(esp + 8))?;
        a.lea(ecx, dword_ptr(esp + 4))?;
        a.test(eax, eax)?;
        a.je(l)?;
        a.lea(ecx, dword_ptr(esp + 12))?;
        a.set_label(&mut l)?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.ret()
    });
    assert!(!c.text.contains("return a1;"), "{}", c.text);
    honest(&c);
}

/// The C ends `vN = (uint32_t)(vM + operand); return vN;` — the returned
/// sum of a local and `operand`, whatever the locals are numbered.
fn returns_sum_with(text: &str, operand: &str) -> bool {
    let local =
        |s: &str| s.strip_prefix('v').is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    lines.windows(2).any(|w| {
        let Some((dst, src)) = w[0].split_once(" = (uint32_t)(") else { return false };
        let Some(lhs) = src.strip_suffix(&format!(" + {operand});")) else { return false };
        local(dst) && local(lhs) && w[1] == format!("return {dst};")
    })
}

/// `masked difference` select of `a` (`esp`) and `b` (`esp + 48`) by `op`
/// (`sub; neg; sbb; and; add` or `xor; neg; sbb; and; xor`), `g(p)`, then
/// `a`'s neighbour and the stack parameter `a0` read after the call.
fn difference_select(xor: bool) -> Decompiled {
    c_of(32, |a| {
        a.sub(esp, 64)?;
        a.mov(dword_ptr(esp + 4), 5)?;
        a.lea(edx, dword_ptr(esp))?;
        a.lea(eax, dword_ptr(esp + 48))?;
        if xor {
            a.xor(edx, eax)?
        } else {
            a.sub(edx, eax)?
        }
        a.neg(ecx)?;
        a.sbb(ecx, ecx)?;
        a.and(ecx, edx)?;
        if xor {
            a.xor(ecx, eax)?
        } else {
            a.add(ecx, eax)?
        }
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.add(eax, dword_ptr(esp + 68))?;
        a.add(esp, 64)?;
        a.ret()
    })
}

/// `y ^ ((x ^ y) & m)` (`xor; and; xor`) is the same select as `y + ((x -
/// y) & m)`: either address is the result. The outer `^` alone carries no
/// address (`cookie ^ rsp`), so the select is recognized at it — `a`'s
/// neighbour read after the call is a byte of `a`'s array.
#[test]
fn x86_an_address_selected_by_a_masked_xor_difference_escapes() {
    let c = difference_select(true);
    let t = &c.text;
    assert!(t.contains("uint8_t __vect_frame_s_m72[72]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m72, 12)"), "{t}");
    honest(&c);
}

/// The mask of both difference selects is a predicate (`neg; sbb r, r`: `0
/// - (c != 0)`): the result is exactly `a` or `b`, no escape is wild, and
/// the stack parameter above the return address — outside both objects —
/// keeps its entry value: the read after the call is `a1`.
#[test]
fn x86_a_difference_select_by_a_predicate_mask_is_exact() {
    for xor in [false, true] {
        let c = difference_select(xor);
        assert!(
            returns_sum_with(&c.text, "a1"),
            "xor {xor}
{}",
            c.text
        );
        honest(&c);
    }
}

/// `g(c ? &local : q)` by `cmove`, then `return b` with `b` a stack
/// parameter kept in `esi` from the entry. The select is exactly one of its
/// arms: `&local`'s object ends at the return address, so `b`'s slot keeps
/// its entry value and the copy in `esi` is `a1`. Without the select
/// recognized the escape would be wild and `b` no alias.
#[test]
fn x86_a_cmov_select_leaves_an_unrelated_parameter_the_parameter() {
    let c = c_of(32, |a| {
        a.push(esi)?;
        a.mov(esi, dword_ptr(esp + 12))?;
        a.sub(esp, 8)?;
        a.lea(eax, dword_ptr(esp))?;
        a.mov(edx, dword_ptr(esp + 24))?;
        a.test(esi, esi)?;
        a.cmove(eax, edx)?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, esi)?;
        a.add(esp, 8)?;
        a.pop(esi)?;
        a.ret()
    });
    assert!(c.text.contains("return a1;"), "{}", c.text);
    honest(&c);
}
