//! `va_start` and a callee-cleanup purge (`ret N`): the bound the purge
//! gives the named arguments, with and without a prototype, and where a
//! prototype or the evidence overrides it.
mod common;
#[path = "common/va.rs"]
mod va;
use iced_x86::code_asm::*;
use va::*;
use vect_types::{Field, Prototype, Type, TypeStore};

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

/// GCC's i386 struct return without a prototype: `ret 4` pops only the
/// hidden pointer, and `a` at `[entry+8]`, read before the escape, is named
/// — the purge raises the bound of the evidence, never lowers it. `&a` is
/// not refused; `&[entry+12]`, past the evidence and the purge, is.
#[test]
fn x86_a_purge_below_the_evidence_does_not_refuse_a_named_parameter() {
    let c = printed_with(32, None, Sig::Inferred, read_then_escape(8, 4));
    assert!(
        !refused(&c),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
    let c = printed_with(32, None, Sig::Inferred, read_then_escape(12, 4));
    assert!(
        refused_at(&c, 12),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
}

/// The same with the prototype `struct S f(int a)`: its own lower bound
/// (the hidden pointer and `a`, `4 + 4 + 4`) is above the purge's `4 + 4`,
/// so the purge disagrees and the prototype bounds alone. `&a` is not
/// refused, `&[entry+12]` is.
#[test]
fn x86_a_purge_below_the_prototype_leaves_the_prototype_bound() {
    let proto = one_int(true);
    let c = printed_with(32, Some(&proto), Sig::Inferred, read_then_escape(8, 4));
    assert!(
        !refused(&c),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
    let c = printed_with(32, Some(&proto), Sig::Inferred, read_then_escape(12, 4));
    assert!(
        refused_at(&c, 12),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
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
    assert!(
        refused_at(&c, 8),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
    let c = printed_with(32, Some(&proto), Sig::Inferred, read_then_escape(8, 0));
    assert!(
        !refused(&c),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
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
    assert!(
        !refused(&c),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
    let c = printed_with(32, None, Sig::Inferred, body(false));
    assert!(
        refused_at(&c, 12),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
}
