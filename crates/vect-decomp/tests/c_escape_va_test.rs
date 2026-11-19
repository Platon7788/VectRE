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
    Abi, Confidence, Decompiled, DiagnosticKind, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c, types_for_func,
};
use vect_types::{Prototype, Type, TypeStore};

fn printed(
    bits: u32,
    proto: Option<&(TypeStore, Prototype)>,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Decompiled {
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
