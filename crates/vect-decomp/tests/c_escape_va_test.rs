//! `va_start`: an escaped address of the incoming arguments whose callee
//! reads on past the named parameters into the caller's stack arguments —
//! bytes no C object here holds. With a variadic PDB prototype every such
//! address at or above the end of the named arguments is refused, in any
//! ABI; without one, an address above every parameter known named (read
//! before the escape, or inferred by the signature).
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, Param, ParamLoc, Return, Signature, ValueKind,
    analyze_frame, build_high, build_structure, emit_c, infer_signature, types_for_func,
};
use vect_types::{Prototype, Type, TypeStore};

/// Which signature the function gets.
#[derive(Clone)]
enum Sig {
    /// [`Signature::bottom`] with an integer return: no parameters, no purge.
    Bottom,
    /// The production inference ([`infer_signature`]): confirmed stack
    /// slots, the purge of `ret N`.
    Inferred,
    /// Given by hand.
    Given(Signature),
}

fn printed(
    bits: u32,
    proto: Option<&(TypeStore, Prototype)>,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Decompiled {
    printed_with(bits, proto, Sig::Bottom, f)
}

fn printed_with(
    bits: u32,
    proto: Option<&(TypeStore, Prototype)>,
    sig: Sig,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Decompiled {
    let ssa = build(bits, f);
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = match sig {
        Sig::Bottom => {
            let mut sig = Signature::bottom(&abi);
            sig.ret = Some(Return {
                kind: ValueKind::Int,
                size: (bits / 8) as u16,
                confidence: Confidence::Confirmed,
            });
            sig
        }
        Sig::Inferred => infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value,
        Sig::Given(sig) => sig,
    };
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    let types = proto.map(|(store, proto)| types_for_func(&high.value, store, Some(proto)));
    emit_c(&high.value, &st.value, &sig, ssa.entry_addr, bits, types.as_ref())
}

/// A prototype of `n` pointer-wide integer parameters, `...` after them if
/// `variadic`.
fn prototype(bits: u32, n: usize, variadic: bool) -> (TypeStore, Prototype) {
    let mut store = TypeStore::new();
    let int = store.intern(Type::Int { signed: true, size: (bits / 8) as u16 });
    let proto =
        Prototype { params: vec![int; n], variadic, ret: Some(int), ..Prototype::default() };
    (store, proto)
}

/// The refusal ([`vect_decomp`] `memory::declarations`) at offset `k`.
fn refused_at(c: &Decompiled, k: i64) -> bool {
    c.diagnostics.iter().any(|d| {
        d.kind == DiagnosticKind::Refusal
            && d.message.contains("уходит, как у va_start")
            && d.message.contains(&format!("(смещение {k})"))
    })
}

fn refused(c: &Decompiled) -> bool {
    c.diagnostics.iter().any(|d| d.message.contains("уходит, как у va_start"))
}

/// `va_start(ap, fmt); vlog(fmt, ap); x = va_arg(ap, int);` at `/Od`
/// without a prototype: the variadic registers spilled, `&[rsp+16]` handed
/// on, then the inlined `va_arg` reads the same home slot directly. A read
/// only after the escape names no parameter: refused.
#[test]
fn x64_a_home_slot_read_only_after_the_escape_is_no_named_parameter() {
    let c = printed(64, None, |a| {
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.mov(qword_ptr(rsp + 24), r8)?;
        a.mov(qword_ptr(rsp + 32), r9)?;
        a.sub(rsp, 40)?;
        a.lea(rdx, qword_ptr(rsp + 56))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 56))?;
        a.add(rsp, 40)?;
        a.ret()
    });
    assert!(refused_at(&c, 16), "{:?}\n{}", c.diagnostics, c.text);
}

/// The same read before the call (the parameter passed on in `r8`): a named
/// parameter at the escaped slot, no refusal.
#[test]
fn x64_a_home_slot_read_before_the_escape_is_a_named_parameter() {
    let c = printed(64, None, |a| {
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.mov(qword_ptr(rsp + 24), r8)?;
        a.mov(qword_ptr(rsp + 32), r9)?;
        a.sub(rsp, 40)?;
        a.mov(r8d, dword_ptr(rsp + 56))?;
        a.lea(rdx, qword_ptr(rsp + 56))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 56))?;
        a.add(rsp, 40)?;
        a.ret()
    });
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// Win64 `f(a, b, c, d, ...)`: `va_start` is `&[entry+40]`, above the home
/// area. The variadic prototype refuses it; one without `...` does not.
#[test]
fn x64_va_start_after_four_named_parameters_is_refused() {
    let body = |a: &mut CodeAssembler| {
        a.sub(rsp, 40)?;
        a.lea(rdx, qword_ptr(rsp + 80))?;
        a.call(0x1_4000_2000)?;
        a.add(rsp, 40)?;
        a.ret()
    };
    let c = printed(64, Some(&prototype(64, 4, true)), body);
    assert!(refused_at(&c, 40), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed(64, Some(&prototype(64, 5, false)), body);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 cdecl `f(fmt, ...) { va_start(ap, fmt); vprintf(fmt, ap); }`:
/// `lea eax, [ebp+0Ch]; push eax; push [ebp+8]; call`. x86 has no home
/// area; the address past `fmt` is refused by the variadic prototype, and
/// without one too: `fmt`, read before the call, is the only named one.
#[test]
fn x86_va_start_past_the_named_parameter_is_refused() {
    let body = |a: &mut CodeAssembler| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.lea(eax, dword_ptr(ebp + 12))?;
        a.push(eax)?;
        a.push(dword_ptr(ebp + 8))?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.pop(ebp)?;
        a.ret()
    };
    let c = printed(32, Some(&prototype(32, 1, true)), body);
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed(32, None, body);
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed(32, Some(&prototype(32, 2, false)), body);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 `f(a) { g(a, &a); return a; }`: the address of a parameter read
/// before the call is no `va_start`, with or without a prototype.
#[test]
fn x86_the_address_of_a_named_parameter_is_not_refused() {
    let body = |a: &mut CodeAssembler| {
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.push(dword_ptr(esp + 8))?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    };
    let c = printed(32, None, body);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed(32, Some(&prototype(32, 1, false)), body);
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// The Win64 `va_start` of
/// [`x64_a_home_slot_read_only_after_the_escape_is_no_named_parameter`] with
/// the call on one arm only (`/O2`: `if (c) vlog(&fmt + 1); return
/// va_arg(ap, int);`): the read after the join runs after the escape on one
/// path, so it names no parameter even though the other path bypasses the
/// call. Refused.
#[test]
fn x64_a_read_after_a_join_around_the_escape_is_no_named_parameter() {
    let c = printed(64, None, |a| {
        let mut skip = a.create_label();
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.mov(qword_ptr(rsp + 24), r8)?;
        a.mov(qword_ptr(rsp + 32), r9)?;
        a.sub(rsp, 40)?;
        a.test(ecx, ecx)?;
        a.je(skip)?;
        a.lea(rdx, qword_ptr(rsp + 56))?;
        a.call(0x1_4000_2000)?;
        a.set_label(&mut skip)?;
        a.mov(eax, dword_ptr(rsp + 56))?;
        a.add(rsp, 40)?;
        a.ret()
    });
    assert!(refused_at(&c, 16), "{:?}\n{}", c.diagnostics, c.text);
}

/// The same read in a loop header, the escape in the loop body: the header
/// runs again after the call. Refused.
#[test]
fn x64_a_loop_header_read_again_after_the_escape_is_no_named_parameter() {
    let c = printed(64, None, |a| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.mov(qword_ptr(rsp + 24), r8)?;
        a.mov(qword_ptr(rsp + 32), r9)?;
        a.sub(rsp, 40)?;
        a.set_label(&mut top)?;
        a.mov(eax, dword_ptr(rsp + 56))?;
        a.test(eax, eax)?;
        a.je(done)?;
        a.lea(rdx, qword_ptr(rsp + 56))?;
        a.call(0x1_4000_2000)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    assert!(refused_at(&c, 16), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 without a prototype: a byte read at `[entry+5]` names the slot
/// `[4, 8)`, not more — `&[entry+8]` handed on is past it. Refused.
#[test]
fn x86_an_unaligned_read_names_only_its_own_slot() {
    let c = printed(32, None, |a| {
        a.movzx(eax, byte_ptr(esp + 5))?;
        a.lea(ecx, dword_ptr(esp + 8))?;
        a.push(ecx)?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.ret()
    });
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 `g(&b)` from a function nothing tells named but its `ret 8`: a
/// callee-cleanup function is never variadic, so the address is a named
/// parameter's. The same body with a plain `ret` is refused.
#[test]
fn x86_a_callee_cleanup_function_is_not_variadic() {
    let body = |purge: bool| {
        move |a: &mut CodeAssembler| {
            a.lea(eax, dword_ptr(esp + 8))?;
            a.push(eax)?;
            a.call(0x40_2000)?;
            a.add(esp, 4)?;
            if purge { a.ret_1(8) } else { a.ret() }
        }
    };
    let c = printed_with(32, None, Sig::Inferred, body(true));
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed_with(32, None, Sig::Inferred, body(false));
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 `b = 5; g(&b)`: an incoming slot written on every path before its
/// address escapes is a local reusing the argument slot (`va_start` never
/// writes the `...` area) — no refusal. Written on one path only, or not at
/// all: refused.
#[test]
fn x86_an_incoming_slot_written_before_the_escape_is_a_local() {
    let c = printed(32, None, |a| {
        a.mov(dword_ptr(esp + 8), 5)?;
        a.lea(eax, dword_ptr(esp + 8))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.ret()
    });
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed(32, None, |a| {
        let mut skip = a.create_label();
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.test(ecx, ecx)?;
        a.je(skip)?;
        a.mov(dword_ptr(esp + 8), 5)?;
        a.set_label(&mut skip)?;
        a.lea(eax, dword_ptr(esp + 8))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.ret()
    });
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed(32, None, |a| {
        a.lea(eax, dword_ptr(esp + 8))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.ret()
    });
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
}

/// lua x86 `/O2` `lstop(L, ar)` (0x422e00) without the PDB: `lua_sethook(L,
/// 0, 0, 0)`, then the unused `ar` slot reused as the `fmt` of a sibling
/// tail jump to `luaL_error`. A store into an incoming slot followed by a
/// tail jump hands no address on: no refusal, and nothing read undefined.
#[test]
fn x86_lstop_storing_a_tail_call_argument_into_an_incoming_slot_is_not_refused() {
    let c = printed_with(32, None, Sig::Inferred, |a| {
        a.push(0)?;
        a.push(0)?;
        a.push(0)?;
        a.push(dword_ptr(esp + 0x10))?;
        a.call(0x40_BA60)?;
        a.add(esp, 0x10)?;
        a.mov(dword_ptr(esp + 8), 0x43_00B4)?;
        a.jmp(0x40_3630)
    });
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    assert!(
        !c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}\n{}",
        c.diagnostics,
        c.text
    );
}

/// The same `lstop` with the body of `luaL_error` reached by the jump inside
/// the function, as the CFG of the image follows it: `lua_pushvfstring(L,
/// fmt, &fmt + 1)` is the `va_start` of `luaL_error` itself, past the reused
/// slot — the callee reads the caller's stack arguments. Refused at 12, the
/// written `fmt` slot notwithstanding — with the PDB prototype `lstop(L,
/// ar)` too: no `...`, and 12 is past both its named arguments.
#[test]
fn x86_lstop_with_the_merged_variadic_sibling_is_refused() {
    let body = |a: &mut CodeAssembler| {
        let mut error = a.create_label();
        a.push(0)?;
        a.push(0)?;
        a.push(0)?;
        a.push(dword_ptr(esp + 0x10))?;
        a.call(0x40_BA60)?;
        a.add(esp, 0x10)?;
        a.mov(dword_ptr(esp + 8), 0x43_00B4)?;
        a.jmp(error)?;
        a.set_label(&mut error)?;
        a.lea(eax, dword_ptr(esp + 12))?;
        a.push(eax)?;
        a.push(dword_ptr(esp + 12))?;
        a.push(dword_ptr(esp + 12))?;
        a.call(0x40_2070)?;
        a.add(esp, 12)?;
        a.ret()
    };
    let c = printed_with(32, None, Sig::Inferred, body);
    assert!(refused_at(&c, 12), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed_with(32, Some(&prototype(32, 2, false)), Sig::Inferred, body);
    assert!(refused_at(&c, 12), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 `s.fmt = fmt; s.ap = &fmt + 1; g(&s); h(va_arg(ap), &fmt + 1)`: the
/// address stored into `s`, whose address escapes, is handed on at that
/// store — the read after it names no parameter. Refused.
#[test]
fn x86_an_address_stored_into_an_escaped_struct_is_handed_on_there() {
    let c = printed(32, None, |a| {
        a.sub(esp, 8)?;
        a.mov(ecx, dword_ptr(esp + 12))?;
        a.lea(eax, dword_ptr(esp + 16))?;
        a.mov(dword_ptr(esp + 4), eax)?;
        a.mov(dword_ptr(esp), ecx)?;
        a.lea(edx, dword_ptr(esp))?;
        a.push(edx)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 16))?;
        a.lea(ecx, dword_ptr(esp + 16))?;
        a.push(ecx)?;
        a.push(eax)?;
        a.call(0x40_3000)?;
        a.add(esp, 16)?;
        a.ret()
    });
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 `f(a) { g(a, &a); }` with the production signature: `a`, read
/// before the call, is a confirmed stack parameter at the escaped slot. No
/// refusal.
#[test]
fn x86_a_confirmed_parameter_at_the_escaped_slot_is_named() {
    let c = printed_with(32, None, Sig::Inferred, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.lea(ecx, dword_ptr(esp + 4))?;
        a.push(ecx)?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.ret()
    });
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 `vlog(&fmt); return va_arg(ap)` with the production signature: the
/// slot read only after the escape is confirmed by the signature (it
/// confirms every slot read), which names no parameter. Refused.
#[test]
fn x86_a_parameter_confirmed_only_by_a_read_after_the_escape_is_not_named() {
    let c = printed_with(32, None, Sig::Inferred, |a| {
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    assert!(refused_at(&c, 4), "{:?}\n{}", c.diagnostics, c.text);
}

/// A stack parameter the signature only supposes (`Hypothesis`: callers
/// push it, which for a variadic function is its `...`) at the escaped
/// slot names nothing. Refused.
#[test]
fn x86_a_hypothesis_parameter_at_the_escaped_slot_is_not_named() {
    let abi = Abi::for_bits(32);
    let mut sig = Signature::bottom(&abi);
    for (index, offset, confidence) in
        [(0, 4, Confidence::Confirmed), (1, 8, Confidence::Hypothesis)]
    {
        sig.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset },
            kind: ValueKind::Int,
            size: 4,
            confidence,
        });
    }
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let c = printed_with(32, None, Sig::Given(sig), |a| {
        a.lea(eax, dword_ptr(esp + 8))?;
        a.push(eax)?;
        a.push(dword_ptr(esp + 8))?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.ret()
    });
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
}

/// Win64 `f(a)` without `...` passing `&[entry+24]`, a home slot used as
/// scratch: below the home area's end, which bounds the named arguments
/// from below whatever the prototype counts. No refusal.
#[test]
fn x64_a_home_slot_of_a_non_variadic_function_is_not_refused() {
    let c = printed(64, Some(&prototype(64, 1, false)), |a| {
        a.sub(rsp, 40)?;
        a.lea(rdx, qword_ptr(rsp + 64))?;
        a.call(0x1_4000_2000)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 `ret 8` without a prototype: the stack arguments end at `4 + 8`, so
/// `&[entry+12]` handed on is past them — the caller's frame. Refused; the
/// address of the last argument (`&[entry+8]`) is not.
#[test]
fn x86_an_address_past_the_purged_arguments_is_refused() {
    let body = |k: i32| {
        move |a: &mut CodeAssembler| {
            a.lea(eax, dword_ptr(esp + k))?;
            a.push(eax)?;
            a.call(0x40_2000)?;
            a.add(esp, 4)?;
            a.ret_1(8)
        }
    };
    let c = printed_with(32, None, Sig::Inferred, body(12));
    assert!(refused_at(&c, 12), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed_with(32, None, Sig::Inferred, body(8));
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 `/O2` `f(fmt, ...)` without a prototype: `if (c) g(va_arg(ap, int));
/// else vprintf(fmt, ap);` — the first arm reads `[entry+8]` directly, `ap`
/// in a register, and never reaches the escape. That read names nothing:
/// refused at 8.
#[test]
fn x86_a_read_on_a_path_without_the_escape_is_no_named_parameter() {
    let c = printed(32, None, |a| {
        let mut other = a.create_label();
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.push(eax)?;
        a.call(0x40_3000)?;
        a.add(esp, 4)?;
        a.ret()?;
        a.set_label(&mut other)?;
        a.lea(eax, dword_ptr(esp + 8))?;
        a.push(eax)?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.ret()
    });
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 without a prototype: `t = c == 1 ? &[entry+8] : &table` (a variable
/// of two definitions, out of the frame's sight), `vprintf(fmt, t)`, then a
/// read of `[entry+8]` and `g(v, &[entry+8])` pushed afresh. The assignment
/// of the address to `t` hands it on: the read after it names nothing.
/// Refused at 8.
#[test]
fn x86_an_address_assigned_to_a_variable_is_an_escape_site() {
    let c = printed(32, None, |a| {
        let mut call = a.create_label();
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.lea(eax, dword_ptr(esp + 8))?;
        a.cmp(ecx, 1)?;
        a.je(call)?;
        a.mov(eax, 0x43_0000)?;
        a.set_label(&mut call)?;
        a.push(eax)?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.lea(edx, dword_ptr(esp + 8))?;
        a.push(edx)?;
        a.push(eax)?;
        a.call(0x40_3000)?;
        a.add(esp, 8)?;
        a.ret()
    });
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 without a prototype: `t = &[entry+8] | 1` (a tagged address, no stack
/// address itself) assigned once and pushed twice for `h`, then a read of
/// `[entry+8]` and `g(v, &[entry+8])`. The address handed on through `t` is
/// seen through the variable's single definition: the read after it names
/// nothing. Refused at 8.
#[test]
fn x86_an_address_passed_through_a_variable_is_an_escape_site() {
    let c = printed(32, None, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.lea(eax, dword_ptr(esp + 8))?;
        a.or(eax, 1)?;
        a.push(eax)?;
        a.push(eax)?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 12)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.lea(edx, dword_ptr(esp + 8))?;
        a.push(edx)?;
        a.push(eax)?;
        a.call(0x40_3000)?;
        a.add(esp, 8)?;
        a.ret()
    });
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
}
