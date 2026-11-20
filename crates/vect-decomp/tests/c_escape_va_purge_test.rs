//! `va_start` and a callee-cleanup purge (`ret N`): the bound the purge
//! gives the named arguments, with and without a prototype, and where a
//! prototype or the evidence overrides it; the stack-only bound of a
//! fastcall or thiscall prototype, of a variadic one and of a vector
//! argument.
mod common;
#[path = "common/va.rs"]
mod va;
use iced_x86::code_asm::*;
use va::*;
use vect_types::{CallConv, Field, Prototype, ThisArg, Type, TypeStore};

/// An x86 prototype `ret f(int a)`: `ret` a 12-byte struct (returned
/// through a hidden pointer for certain) when `big`, else unrecorded (the
/// hidden pointer not certain either way).
fn one_int(big: bool) -> (TypeStore, Prototype) {
    let mut store = TypeStore::new();
    let int = store.intern(Type::Int { signed: true, size: 4 });
    let fields = (0..3).map(|i| Field { name: format!("f{i}"), offset: 4 * i, ty: int }).collect();
    let s = store.intern(Type::Struct { name: "S".into(), size: 12, fields });
    let ret = big.then_some(s);
    (store, Prototype { params: vec![int], ret, ..Prototype::default() })
}

/// x86 `h(a); g(&[entry+k]);` popping `purge` bytes: `a` at `[entry+8]`,
/// read before the escape — GCC's `struct S f(int a) { use(a); g(&a); }`
/// is `k` = 8, `purge` = 4 (the hidden return pointer only).
fn read_then_escape(
    k: i32,
    purge: u16,
) -> impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError> {
    move |a: &mut CodeAssembler| {
        a.mov(eax, dword_ptr(esp + 8))?;
        a.push(eax)?;
        a.call(0x40_3000)?;
        a.add(esp, 4)?;
        a.lea(eax, dword_ptr(esp + k))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        if purge == 0 { a.ret() } else { a.ret_1(i32::from(purge)) }
    }
}

/// x86 `g(&[entry+k])` popping `purge` bytes, nothing read.
fn escape(k: i32, purge: u16) -> impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError> {
    move |a: &mut CodeAssembler| {
        a.lea(eax, dword_ptr(esp + k))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        if purge == 0 { a.ret() } else { a.ret_1(i32::from(purge)) }
    }
}

/// An x86 prototype of `n` `int` parameters returning `int`, without `...`,
/// under `convention`, the first of them `this` when `this`.
fn x86_ints(n: usize, convention: CallConv, this: bool) -> (TypeStore, Prototype) {
    let mut store = TypeStore::new();
    let int = store.intern(Type::Int { signed: true, size: 4 });
    let this = if this { ThisArg::Plain } else { ThisArg::None };
    let params = vec![int; n];
    (store, Prototype { params, ret: Some(int), convention, this, ..Prototype::default() })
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

/// x86 `ret 8` without a prototype: the stack arguments end at `4 + 8`, so
/// `&[entry+12]` handed on is past them — the caller's frame. Refused; the
/// address of the last argument (`&[entry+8]`) is not.
#[test]
fn x86_an_address_past_the_purged_arguments_is_refused() {
    let c = printed_with(32, None, Sig::Inferred, escape(12, 8));
    assert!(refused_at(&c, 12), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed_with(32, None, Sig::Inferred, escape(8, 8));
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// GCC's i386 struct return without a prototype: `ret 4` pops only the
/// hidden pointer, and `a` at `[entry+8]`, read before the escape, is named
/// — the purge raises the bound of the evidence, never lowers it. `&a` is
/// not refused; `&[entry+12]`, past the evidence and the purge, is.
#[test]
fn x86_a_purge_below_the_evidence_does_not_refuse_a_named_parameter() {
    let c = printed_with(32, None, Sig::Inferred, read_then_escape(8, 4));
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed_with(32, None, Sig::Inferred, read_then_escape(12, 4));
    assert!(refused_at(&c, 12), "{:?}\n{}", c.diagnostics, c.text);
}

/// The same with the prototype `struct S f(int a)`: its own lower bound
/// (the hidden pointer and `a`, `4 + 4 + 4`) is above the purge's `4 + 4`,
/// so the purge disagrees and the prototype bounds alone. `&a` is not
/// refused, `&[entry+12]` is.
#[test]
fn x86_a_purge_below_the_prototype_leaves_the_prototype_bound() {
    let proto = one_int(true);
    let c = printed_with(32, Some(&proto), Sig::Inferred, read_then_escape(8, 4));
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed_with(32, Some(&proto), Sig::Inferred, read_then_escape(12, 4));
    assert!(refused_at(&c, 12), "{:?}\n{}", c.diagnostics, c.text);
}

/// stdcall `f(int a)` with an unrecorded return: the prototype's upper
/// bound counts a possible hidden pointer (`4 + 4 + 4`), its lower bound
/// does not (`4 + 4`). The `ret 4` agrees with the lower one and is the
/// lower of the two bounds: `&[entry+8]` refused at 8. With a plain `ret`
/// only the upper bound: not refused.
#[test]
fn x86_an_agreeing_purge_bounds_below_the_prototype() {
    let proto = one_int(false);
    let c = printed_with(32, Some(&proto), Sig::Inferred, read_then_escape(8, 4));
    assert!(refused_at(&c, 8), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed_with(32, Some(&proto), Sig::Inferred, read_then_escape(8, 0));
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 without a prototype, `a` and `b` read before `g(a, b, &[entry+12])`:
/// a balanced `ret 12` bounds the arguments at `4 + 12`, past the escape —
/// not refused. Two exits popping `8` and `12` leave the frame unbalanced,
/// no purge: the evidence alone (`a`, `b`: 12) bounds, and 12 is refused.
#[test]
fn x86_an_unbalanced_frame_has_no_purge_bound() {
    let body = |balanced: bool| {
        move |a: &mut CodeAssembler| {
            let mut other = a.create_label();
            a.mov(ecx, dword_ptr(esp + 4))?;
            a.mov(edx, dword_ptr(esp + 8))?;
            a.lea(eax, dword_ptr(esp + 12))?;
            a.push(eax)?;
            a.push(edx)?;
            a.push(ecx)?;
            a.call(0x40_2000)?;
            a.add(esp, 12)?;
            a.test(eax, eax)?;
            a.je(other)?;
            a.ret_1(if balanced { 12 } else { 8 })?;
            a.set_label(&mut other)?;
            a.ret_1(12)
        }
    };
    let c = printed_with(32, None, Sig::Inferred, body(true));
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed_with(32, None, Sig::Inferred, body(false));
    assert!(refused_at(&c, 12), "{:?}\n{}", c.diagnostics, c.text);
}

/// GCC's i386 code without a prototype or a `ret N` (cdecl, the caller
/// popping everything): `f(a) { h(a); g(&a); }` reads `a` at `[entry+8]`
/// before the escape, which names it — no purge is no reason to refuse.
/// `&[entry+12]`, past the evidence, is refused.
#[test]
fn x86_without_a_purge_the_evidence_names_the_parameter() {
    let c = printed_with(32, None, Sig::Inferred, read_then_escape(8, 0));
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    let c = printed_with(32, None, Sig::Inferred, read_then_escape(12, 0));
    assert!(refused_at(&c, 12), "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 without a prototype, `[entry+12]` read before `g(&[entry+12])` and
/// a balanced `ret 8`: the purge proves the arguments end at `4 + 8`, and a
/// purge of two slots is no struct return's lone hidden pointer — the read
/// above it names nothing. Refused at 12.
#[test]
fn x86_a_purge_of_more_than_one_slot_bounds_over_the_evidence() {
    let body = |a: &mut CodeAssembler| {
        a.mov(eax, dword_ptr(esp + 12))?;
        a.push(eax)?;
        a.call(0x40_3000)?;
        a.add(esp, 4)?;
        a.lea(eax, dword_ptr(esp + 12))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.ret_1(8)
    };
    let c = printed_with(32, None, Sig::Inferred, body);
    assert!(refused_at(&c, 12), "{:?}\n{}", c.diagnostics, c.text);
}

/// fastcall `int f(int a, int b, int c)`: `a`, `b` in `ecx`, `edx`, `c`
/// alone at `[entry+4]`. `&[entry+8]` is past `c` — refused, with `ret 4`
/// and with a plain `ret` alike; `&c` is not.
#[test]
fn x86_fastcall_register_arguments_do_not_raise_the_bound() {
    let proto = x86_ints(3, CallConv::NearFast, false);
    for purge in [4, 0] {
        let c = printed_with(32, Some(&proto), Sig::Inferred, escape(8, purge));
        assert!(refused_at(&c, 8), "ret {purge}: {:?}\n{}", c.diagnostics, c.text);
    }
    let c = printed_with(32, Some(&proto), Sig::Inferred, escape(4, 4));
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// thiscall `int C::f(int a)`: `this` in `ecx`, `a` alone at `[entry+4]`.
/// `&[entry+8]` is past `a` — refused, with `ret 4` and with a plain `ret`
/// alike; `&a` is not.
#[test]
fn x86_thiscall_this_does_not_raise_the_bound() {
    let proto = x86_ints(2, CallConv::ThisCall, true);
    for purge in [4, 0] {
        let c = printed_with(32, Some(&proto), Sig::Inferred, escape(8, purge));
        assert!(refused_at(&c, 8), "ret {purge}: {:?}\n{}", c.diagnostics, c.text);
    }
    let c = printed_with(32, Some(&proto), Sig::Inferred, escape(4, 4));
    assert!(!refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// Variadic thiscall `int C::log(const char *fmt, ...)`: MSVC makes it
/// cdecl, `this` at `[entry+4]`, `fmt` at `[entry+8]`, the `...` from
/// `[entry+12]`. `&fmt` is not refused; `&[entry+12]` is.
#[test]
fn x86_a_variadic_thiscall_pushes_this() {
    let (store, proto) = x86_ints(2, CallConv::ThisCall, true);
    let proto = (store, Prototype { variadic: true, ..proto });
    let c = printed_with(32, Some(&proto), Sig::Inferred, escape(8, 0));
    assert!(
        !refused(&c),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
    let c = printed_with(32, Some(&proto), Sig::Inferred, escape(12, 0));
    assert!(
        refused_at(&c, 12),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
}

/// x86 `int f(__m128 v, const char *fmt, ...)`: `v` may be in `xmm0`, so
/// the named arguments may end at `[entry+8]` — `&[entry+12]` is refused,
/// `&fmt` at `[entry+4]` is not.
#[test]
fn x86_a_vector_argument_does_not_raise_the_variadic_bound() {
    let mut store = TypeStore::new();
    let int = store.intern(Type::Int { signed: true, size: 4 });
    let fields = (0..4).map(|i| Field { name: format!("m{i}"), offset: 4 * i, ty: int }).collect();
    let m128 = store.intern(Type::Struct { name: "__m128".into(), size: 16, fields });
    let fmt = store.intern(Type::Ptr { pointee: int, size: 4 });
    let proto = Prototype {
        params: vec![m128, fmt],
        variadic: true,
        ret: Some(int),
        ..Prototype::default()
    };
    let proto = (store, proto);
    let c = printed_with(32, Some(&proto), Sig::Inferred, escape(12, 0));
    assert!(
        refused_at(&c, 12),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
    let c = printed_with(32, Some(&proto), Sig::Inferred, escape(4, 0));
    assert!(
        !refused(&c),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
}

/// x86 without a prototype, `[entry+12]` read before `g(&[entry+12])` and
/// a balanced `ret 6`: no struct return pops a slot and a half — the purge
/// bounds alone at `4 + 6`, the read above it naming nothing. Refused.
#[test]
fn x86_a_purge_not_a_whole_slot_bounds_alone() {
    let body = |a: &mut CodeAssembler| {
        a.mov(eax, dword_ptr(esp + 12))?;
        a.push(eax)?;
        a.call(0x40_3000)?;
        a.add(esp, 4)?;
        a.lea(eax, dword_ptr(esp + 12))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.ret_1(6)
    };
    let c = printed_with(32, None, Sig::Inferred, body);
    assert!(
        refused_at(&c, 12),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
}
