//! Escapes the frame-use analysis must not miss: an address that reaches a
//! callee through a `cmov` select, a local's address stored into an escaped
//! object, a pointer one past a realigned array. Each of them, unseen,
//! leaves a separate C variable keeping a value the callee may have
//! overwritten — wrong C the check would accept.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c, types_for_func,
};
use vect_types::{Prototype, Type, TypeStore};

fn printed(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Decompiled {
    printed_with(bits, None, f)
}

/// [`printed`] with a PDB prototype and the store its types are in.
fn printed_with(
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

/// A prototype of `n` `int64_t` parameters, `...` after them if `variadic`.
fn prototype(n: usize, variadic: bool) -> (TypeStore, Prototype) {
    let mut store = TypeStore::new();
    let long = store.intern(Type::Int { signed: true, size: 8 });
    let proto =
        Prototype { params: vec![long; n], variadic, ret: Some(long), ..Prototype::default() };
    (store, proto)
}

/// The text of the `va_start` refusal ([`vect_decomp`] `memory::declarations`).
const VA_START: &str = "уходит, как у va_start: вызываемый читает и аргументы стека вызывающего";

fn va_start_refused(c: &Decompiled) -> bool {
    c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal && d.message.contains(VA_START))
}

/// The refusal of an address leaving the aligned region of a realigned frame
/// ([`vect_decomp`] `frame_slots::refuse_leaving_region`).
fn leaves_aligned_region(c: &Decompiled) -> bool {
    c.diagnostics.iter().any(|d| {
        d.kind == DiagnosticKind::Refusal
            && d.message.contains("адрес стека выходит из выровненной области кадра")
    })
}

fn undefined(c: &Decompiled) -> Option<&vect_decomp::Diagnostic> {
    c.diagnostics.iter().find(|d| d.kind == DiagnosticKind::UndefinedRead)
}

/// `g(c ? &s : p)`: MSVC selects the argument with `cmove`, which the
/// lifter models as `(x & m) | (y & ~m)` with a non-constant mask. The
/// selected value is still `&s`: the callee may write `s` up to the return
/// address, so the field read after the call is a byte of that one array,
/// not a separate variable still holding the 2 stored before.
#[test]
fn x86_an_address_selected_by_cmov_escapes() {
    let c = printed(32, |a| {
        a.sub(esp, 24)?;
        a.mov(dword_ptr(esp + 8), 1)?;
        a.mov(dword_ptr(esp + 16), 2)?;
        a.lea(eax, dword_ptr(esp + 8))?;
        a.test(ecx, ecx)?;
        a.cmove(eax, edx)?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 16))?;
        a.add(esp, 24)?;
        a.ret()
    });
    let t = &c.text;
    // esp + 8 = SP at entry − 16; its object reaches the return address.
    assert!(t.contains("uint8_t __vect_frame_s_m16[16]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m16, 8)"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// `ctx.p = &loc; g(&ctx)` with `loc` below `ctx` (x64): `g` may write
/// `loc` through `ctx.p`. The stored `&loc` is a local's address, not the
/// bare stack pointer, so it escapes and `loc`'s object is widened too.
#[test]
fn x64_a_local_address_stored_into_an_escaped_object_escapes() {
    let c = printed(64, |a| {
        a.sub(rsp, 72)?;
        a.mov(dword_ptr(rsp + 44), 5)?;
        a.lea(rax, qword_ptr(rsp + 32))?;
        a.mov(qword_ptr(rsp + 56), rax)?;
        a.lea(rcx, qword_ptr(rsp + 56))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 44))?;
        a.add(rsp, 72)?;
        a.ret()
    });
    let t = &c.text;
    // rsp + 32 = SP at entry − 40; rsp + 44 = −28, a separate neighbour
    // unless `loc`'s object is widened, is a byte of its array.
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m40, 12)"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// x86 variant with an `ebp` frame: `ctx` at `ebp − 8`, `loc` at
/// `ebp − 24`, `ctx.p = &loc; g(&ctx)`, a neighbour of `loc` at `ebp − 16`.
#[test]
fn x86_a_local_address_stored_into_an_escaped_object_escapes() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 24)?;
        a.mov(dword_ptr(ebp - 16), 5)?;
        a.lea(eax, dword_ptr(ebp - 24))?;
        a.mov(dword_ptr(ebp - 8), eax)?;
        a.lea(eax, dword_ptr(ebp - 8))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(ebp - 16))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    // ebp − 24 = SP at entry − 28; ebp − 16 = −20 is a byte of its array.
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m28, 8)"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// x86 without a frame pointer: `loc` at `esp + 4`, its neighbour at
/// `esp + 12`, `ctx` at `esp + 20`; `ctx.p = &loc; g(&ctx)`.
#[test]
fn x86_esp_a_local_address_stored_into_an_escaped_object_escapes() {
    let c = printed(32, |a| {
        a.sub(esp, 28)?;
        a.mov(dword_ptr(esp + 12), 5)?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(esp + 20), eax)?;
        a.lea(eax, dword_ptr(esp + 20))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 12))?;
        a.add(esp, 28)?;
        a.ret()
    });
    let t = &c.text;
    // esp + 4 = SP at entry − 24; esp + 12 = −16 is a byte of its array.
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m24, 8)"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// The saved `esp` (bare stack pointer, `mov [ebp-8], esp`) is stored into
/// a local whose address then goes to a call: the callee reads it back from
/// that object and reaches the frame bottom through it. It escapes, so the
/// neighbour `[ebp-20]` read after the call is a byte of its array.
#[test]
fn x86_a_bare_stack_pointer_stored_inside_an_escaped_object_escapes() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 24)?;
        a.mov(dword_ptr(ebp - 20), 5)?;
        a.mov(dword_ptr(ebp - 8), esp)?;
        a.lea(eax, dword_ptr(ebp - 12))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(ebp - 20))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    // esp = SP at entry − 28; ebp − 20 = −24 is a byte of its array, which
    // reaches the saved ebp (−4).
    assert!(t.contains("uint8_t __vect_frame_s_m28[24]; /* frame top: -4 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m28, 4)"), "{t}");
    assert!(undefined(&c).is_none(), "{:?}\n{t}", c.diagnostics);
}

/// `f(begin, end)` over the top array of a realigned frame: `end` is one
/// past it, at the aligned region's end. It is the same C array as `begin`
/// (`&a[16]`), never a slot of the entry-counted region.
#[test]
fn x86_a_past_the_end_pointer_of_a_realigned_array_is_the_same_array() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.and(esp, -16)?;
        a.sub(esp, 32)?;
        a.mov(dword_ptr(esp + 16), 1)?;
        a.lea(eax, dword_ptr(esp + 32))?;
        a.push(eax)?;
        a.lea(ecx, dword_ptr(esp + 20))?;
        a.push(ecx)?;
        a.call(0x40_2000)?;
        a.add(esp, 8)?;
        a.mov(eax, dword_ptr(esp + 16))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    // base −4, align 16: the aligned region ends at −20; esp = −52 after the
    // `sub`, begin = −36, end = −20. Only the first word of the array is
    // touched, so nothing but the shared region joins `end` to `begin`.
    let call = t.lines().find(|l| l.contains("  sub_402000(")).unwrap_or_default();
    assert!(call.contains("&__vect_frame_s_m36[0]"), "{t}");
    assert!(call.contains("&__vect_frame_s_m36[16]"), "{t}");
    assert!(!t.contains("frame top"), "{t}");
}

/// An aligned address past the aligned region's end (`lea eax, [esp+40]`
/// above the 32 aligned bytes) lands at an unknown distance in the
/// entry-counted region: no slot is it, and the C is not complete.
#[test]
fn x86_an_aligned_address_past_the_aligned_region_names_no_slot() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.and(esp, -16)?;
        a.sub(esp, 32)?;
        a.mov(dword_ptr(esp + 16), 1)?;
        a.lea(eax, dword_ptr(esp + 40))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 16))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    // −52 + 40 = −12: neither an entry slot `s_m12` nor the return address.
    assert!(!t.contains("s_m12"), "{t}");
    assert!(!t.contains("__vect_frame_s0"), "{t}");
    assert!(leaves_aligned_region(&c), "{:?}\n{t}", c.diagnostics);
}

/// Win64 `va_start`: the variadic registers are spilled into their home
/// slots and the address of the first one goes to `vprintf`, which reads
/// on into the caller's stack arguments — bytes no C array here holds. The
/// printer refuses instead of claiming the home area's end as the top.
#[test]
fn x64_va_start_of_the_home_area_is_refused() {
    let c = printed(64, |a| {
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.mov(qword_ptr(rsp + 24), r8)?;
        a.mov(qword_ptr(rsp + 32), r9)?;
        a.sub(rsp, 40)?;
        a.lea(rdx, qword_ptr(rsp + 56))?;
        // The first position is written too: an untouched `rcx` before a
        // placed `rdx` is a marked hole now, not a shift (F1).
        a.xor(ecx, ecx)?;
        a.call(0x1_4000_2000)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let t = &c.text;
    assert!(!t.contains("/* frame top: 40 */"), "{t}");
    assert!(va_start_refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(
        c.diagnostics.iter().any(|d| d.message.contains("(смещение 16)")),
        "{:?}",
        c.diagnostics
    );
}

/// `f(T *p) { g(&p); }` at `/Od`: the home slot holds the spilled parameter,
/// an object no larger than the parameter — not a local ending at the home
/// area's end. No top is claimed (extent only), and the call defines nothing.
#[test]
fn x64_the_address_of_a_spilled_parameter_claims_no_top() {
    let c = printed(64, |a| {
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.sub(rsp, 40)?;
        a.lea(rcx, qword_ptr(rsp + 48))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 52))?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let t = &c.text;
    assert!(!t.contains("/* frame top: "), "{t}");
    assert!(t.contains("/* extent: highest accessed byte */"), "{t}");
    assert!(c.diagnostics.is_empty(), "{:?}\n{t}", c.diagnostics);
}

/// The same out-of-region address kept in a register across two calls: the
/// variable holding it is no stack address with a slot either.
#[test]
fn x86_a_register_holding_an_address_past_the_aligned_region_names_no_slot() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.and(esp, -16)?;
        a.sub(esp, 32)?;
        a.mov(dword_ptr(esp + 16), 1)?;
        a.lea(esi, dword_ptr(esp + 40))?;
        a.push(esi)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.push(esi)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 16))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    assert!(!t.contains("s_m12"), "{t}");
    assert!(!t.contains("__vect_frame_s0"), "{t}");
    assert!(leaves_aligned_region(&c), "{:?}\n{t}", c.diagnostics);
}

/// `p = &loc; ...; g(p)` (x64): the address of `loc` is stored into the
/// local `p`, read back and passed on. The stored value is an `lea` copy,
/// not the stack pointer, so it escapes even though `p`'s slot lies in no
/// escaped object; `loc`'s neighbour read after the call is in its array.
#[test]
fn x64_a_local_address_stored_and_reloaded_for_a_call_escapes() {
    let c = printed(64, |a| {
        a.sub(rsp, 72)?;
        a.mov(dword_ptr(rsp + 44), 5)?;
        a.lea(rax, qword_ptr(rsp + 32))?;
        a.mov(qword_ptr(rsp + 56), rax)?;
        a.mov(rcx, qword_ptr(rsp + 56))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 44))?;
        a.add(rsp, 72)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m40, 12)"), "{t}");
    assert!(
        undefined(&c).is_none(),
        "{:?}
{t}",
        c.diagnostics
    );
}

/// `/Od` spills of all four register parameters; `addr` goes to the call in
/// `rdx`, the home slots `before` are passed in `r8`, `r9` with it and the
/// home slots `reads` are read after it.
fn od_four_spills(
    proto: Option<&(TypeStore, Prototype)>,
    addr: i32,
    before: &'static [i32],
    reads: &'static [i32],
) -> Decompiled {
    printed_with(64, proto, move |a| {
        a.mov(qword_ptr(rsp + 32), r9)?;
        a.mov(qword_ptr(rsp + 24), r8)?;
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.sub(rsp, 40)?;
        for (&k, r) in before.iter().zip([r8, r9]) {
            a.mov(r, qword_ptr(rsp + 40 + k))?;
        }
        a.mov(rcx, qword_ptr(rsp + 48))?;
        a.lea(rdx, qword_ptr(rsp + 40 + addr))?;
        a.call(0x1_4000_2000)?;
        a.xor(eax, eax)?;
        for &k in reads {
            a.add(rax, qword_ptr(rsp + 40 + k))?;
        }
        a.add(rsp, 40)?;
        a.ret()
    })
}

/// `getobjname(p, lastpc, reg, name)` at `/Od` (lua-x64-Od `ldebug.c`):
/// every register parameter spilled, `basicgetobjname(p, &lastpc, ...)`,
/// `reg` and `name` passed on with it (read before the call), then
/// `lastpc`, `reg` and `name` read from their home slots. Not variadic: the
/// named parameters above the escaped one are read before the escape, its
/// object is widened up to the highest home byte read; no refusal, and the
/// reads after the call are bytes of the array the callee got.
#[test]
fn x64_od_the_address_of_a_named_parameter_read_later_is_not_va_start() {
    let c = od_four_spills(None, 16, &[24, 32], &[16, 24, 32]);
    let t = &c.text;
    assert!(!va_start_refused(&c), "{:?}\n{t}", c.diagnostics);
    // The home slots touch: one array from `p`'s slot, `lastpc` at 8.
    assert!(t.contains("uint8_t __vect_frame_s8[32]; /* extent: highest accessed byte */"), "{t}");
    assert!(t.contains("(uint64_t)&__vect_frame_s8[8] /* may be written by callee */"), "{t}");
    assert!(t.contains("__vect_frame_load8(__vect_frame_s8, 24)"), "{t}");
    assert!(c.diagnostics.is_empty(), "{:?}\n{t}", c.diagnostics);
}

/// `lua_pushfstring(L, fmt, ...)` at `/Od`: every register spilled,
/// `va_start` hands on `&[rsp+24]` past the named `fmt`, and only `L` and
/// `fmt` (below it) are read directly. The variadic shape is refused.
#[test]
fn x64_od_va_start_after_two_named_parameters_is_refused() {
    let c = od_four_spills(None, 24, &[], &[8, 16]);
    assert!(va_start_refused(&c), "{:?}\n{}", c.diagnostics, c.text);
    assert!(
        c.diagnostics.iter().any(|d| d.message.contains("(смещение 24)")),
        "{:?}",
        c.diagnostics
    );
}

/// The same shape with a PDB prototype that has no `...`: the address is a
/// named parameter's, no refusal. Its object is the home area up to its
/// highest accessed byte, no top claimed: the call defines nothing the C
/// reads unless it is in the array.
#[test]
fn x64_a_pdb_prototype_without_ellipsis_is_not_va_start() {
    let proto = prototype(4, false);
    let c = od_four_spills(Some(&proto), 24, &[], &[8, 16]);
    let t = &c.text;
    assert!(!va_start_refused(&c), "{:?}\n{t}", c.diagnostics);
    assert!(!t.contains("/* frame top: "), "{t}");
    assert!(t.contains("/* extent: highest accessed byte */"), "{t}");
    assert!(
        !c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}\n{t}",
        c.diagnostics
    );
}

/// A PDB prototype with `...` refuses the shape even when a home slot above
/// the escaped one is read directly (no named parameter can live there).
#[test]
fn x64_a_pdb_variadic_prototype_refuses_va_start() {
    let proto = prototype(2, true);
    let c = od_four_spills(Some(&proto), 24, &[], &[8, 16, 32]);
    assert!(va_start_refused(&c), "{:?}\n{}", c.diagnostics, c.text);
}

/// The x86 EH3 `__try` prolog (`_except_handler3`): the registration record
/// `[ebp-10h]` (next, handler, scope table, try level at `[ebp-4]`) is
/// linked into `fs:[0]` — its address escapes — and the stack pointer after
/// the callee-saved pushes is saved at `[ebp-18h]` (`SavedEsp`). Then a
/// local `[ebp-1Ch] = 5`, a call, `return local`. The saved SP is the bare
/// stack pointer stored outside every escaped object: it widens nothing, so
/// the frame does not collapse into one array from its bottom; the local is
/// a separate variable, returned as such.
#[test]
fn x86_an_eh3_prolog_keeps_its_locals_separate() {
    let c = eh3(false);
    let t = &c.text;
    // The record, `[ebp-10h]` = SP at entry − 20, up to the saved ebp.
    assert!(t.contains("uint8_t __vect_frame_s_m20[16]; /* frame top: -4 */"), "{t}");
    // The saved SP (−44, the `edi` save) is a taken address, so the bytes
    // from it up to the local share storage — but no escaped object: no top,
    // no extent, nothing the call may write.
    assert!(
        t.contains(
            "uint8_t __vect_frame_s_m44[20];
"
        ),
        "{t}"
    );
    assert_eq!(t.matches("/* frame top: ").count(), 1, "{t}");
    assert!(!t.contains("/* extent: "), "{t}");
    assert!(
        c.diagnostics.is_empty(),
        "{:?}
{t}",
        c.diagnostics
    );
}

/// The same with the local's address passed to the call (`g(&local)`,
/// `[ebp-1Ch]`): its object reaches the saved ebp and holds `SavedEsp`, so
/// the saved stack pointer escapes through it too — but its own object stops
/// under the nearest save above it (`esi`, −40): one slot, not the frame
/// from its bottom up.
#[test]
fn x86_an_eh3_prolog_with_an_escaped_local_stays_bounded() {
    let c = eh3(true);
    let t = &c.text;
    assert!(t.contains("uint8_t __vect_frame_s_m44[4]; /* frame top: -40 */"), "{t}");
    assert!(t.contains("uint8_t __vect_frame_s_m40[36]; /* frame top: -4 */"), "{t}");
    assert!(t.contains("&__vect_frame_s_m40[8] /* may be written by callee */"), "{t}");
    assert!(
        c.diagnostics.is_empty(),
        "{:?}
{t}",
        c.diagnostics
    );
}

/// The EH3 function of [`x86_an_eh3_prolog_keeps_its_locals_separate`];
/// `escape`: the local's address is the call's argument.
fn eh3(escape: bool) -> Decompiled {
    printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.push(-1)?;
        a.push(0x40_3000)?;
        a.push(0x40_1800)?;
        a.mov(eax, dword_ptr(0).fs())?;
        a.push(eax)?;
        a.mov(dword_ptr(0).fs(), esp)?;
        a.sub(esp, 12)?;
        a.push(ebx)?;
        a.push(esi)?;
        a.push(edi)?;
        a.mov(dword_ptr(ebp - 0x18), esp)?;
        a.mov(dword_ptr(ebp - 0x1c), 5)?;
        if escape {
            a.lea(eax, dword_ptr(ebp - 0x1c))?;
            a.push(eax)?;
        }
        a.call(0x40_2000)?;
        if escape {
            a.add(esp, 4)?;
        }
        a.mov(eax, dword_ptr(ebp - 0x1c))?;
        a.mov(ecx, dword_ptr(ebp - 0x10))?;
        a.mov(dword_ptr(0).fs(), ecx)?;
        a.pop(edi)?;
        a.pop(esi)?;
        a.pop(ebx)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    })
}
