//! An escaped frame address without a known top (a realigned frame, an
//! incoming stack argument): its C array reaches the end of the highest slot
//! the function itself accesses above it, so a neighbour the function writes
//! before the call and reads after it is a byte of the array the callee
//! gets — never a separate C variable keeping a value the callee may have
//! overwritten. The declaration names no frame top, and the check defines
//! none of the array's bytes after the call.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c,
};

fn printed(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Decompiled {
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
    emit_c(&high.value, &st.value, &sig, ssa.entry_addr, bits, None)
}

fn undefined(c: &Decompiled) -> Option<&vect_decomp::Diagnostic> {
    c.diagnostics.iter().find(|d| d.kind == DiagnosticKind::UndefinedRead)
}

fn realigned(neighbour: i32) -> Decompiled {
    printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.and(esp, -16)?;
        a.sub(esp, 32)?;
        a.mov(dword_ptr(esp + neighbour), 5)?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + neighbour))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    })
}

fn incoming(neighbour: i32) -> Decompiled {
    printed(32, |a| {
        a.lea(eax, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(esp + neighbour), 7)?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + neighbour))?;
        a.ret()
    })
}

/// The neighbour's read after the call goes through the escaped array
/// `array` at `displacement`; the declaration names no frame top; no stale
/// constant stands in for the read.
fn assert_neighbour_in_array(
    c: &Decompiled,
    array: &str,
    size: u32,
    displacement: u32,
    value: u32,
) {
    let t = &c.text;
    assert!(t.contains(&format!("&{array}[0] /* may be written by callee */")), "{t}");
    assert!(
        t.contains(&format!("uint8_t {array}[{size}]; /* extent: highest accessed byte */")),
        "{t}"
    );
    assert!(!t.contains("/* frame top: "), "{t}");
    assert!(t.contains(&format!("__vect_frame_store4({array}, {displacement}, {value});")), "{t}");
    let read = format!("return __vect_frame_load4({array}, {displacement});");
    let after = t.find("may be written by callee").unwrap_or(0);
    assert!(t[after..].contains(&read), "the neighbour is read through a separate slot:\n{t}");
    assert!(!t.contains(&format!("= {value};")), "{t}");
    assert!(!t.contains(&format!("return {value};")), "{t}");
}

/// Realigned x86: `&[esp+4]` escapes, `[esp+8]` is written before the call
/// and read after it — adjacent bytes of one array.
#[test]
fn realigned_adjacent_neighbour_is_a_byte_of_the_escaped_array() {
    // esp = aligned −52 after `and esp, -16; sub esp, 32`: `[esp+4]` = −48.
    assert_neighbour_in_array(&realigned(8), "__vect_frame_s_m48", 8, 4, 5);
}

/// Realigned x86 with a gap: `[esp+12]` is not adjacent to the escaped
/// `[esp+4]`, yet the callee may write it — it is in the escaped array.
#[test]
fn realigned_neighbour_past_a_gap_is_a_byte_of_the_escaped_array() {
    assert_neighbour_in_array(&realigned(12), "__vect_frame_s_m48", 12, 8, 5);
    assert_neighbour_in_array(&realigned(20), "__vect_frame_s_m48", 20, 16, 5);
}

/// x86 struct by value: `&arg0` escapes, `arg1` (`[esp+8]`) is written
/// before the call and read after it.
#[test]
fn incoming_argument_neighbour_is_a_byte_of_the_escaped_array() {
    assert_neighbour_in_array(&incoming(8), "__vect_frame_s4", 8, 4, 7);
}

/// x86 incoming argument with a gap: `[esp+16]` (arg3) is in the array of
/// `&arg0`.
#[test]
fn incoming_argument_neighbour_past_a_gap_is_a_byte_of_the_escaped_array() {
    assert_neighbour_in_array(&incoming(16), "__vect_frame_s4", 16, 12, 7);
}

/// An extent-only array names no top, so the check defines none of its
/// bytes after the call: a neighbour read after the call but never written
/// stays an undefined read with the no-top reason.
#[test]
fn an_extent_array_is_not_defined_by_the_call() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.and(esp, -16)?;
        a.sub(esp, 32)?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 12))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    // The check's verdict first: it must not depend on the note's spelling.
    let d = undefined(&c).unwrap_or_else(|| panic!("нет UndefinedRead: {:?}\n{t}", c.diagnostics));
    assert!(d.message.contains("__vect_frame_s_m48[8]"), "{}", d.message);
    assert!(d.message.contains("верх объекта не доказан"), "{}", d.message);
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m48, 8)"), "{t}");
    assert!(
        t.contains("uint8_t __vect_frame_s_m48[12]; /* extent: highest accessed byte */"),
        "{t}"
    );
}

/// Realigned, nothing the function touches lies above the escaped slot in
/// the aligned area: the array is the slot itself. The slot below it and
/// the incoming argument above the aligned area (`[ebp+8]`, counted from SP
/// at entry) stay out of it.
#[test]
fn realigned_with_nothing_above_the_escape_is_not_widened() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.and(esp, -16)?;
        a.sub(esp, 32)?;
        a.mov(dword_ptr(esp), 9)?;
        a.lea(eax, dword_ptr(esp + 8))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp))?;
        a.add(eax, dword_ptr(ebp + 8))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    // esp = aligned −52: `[esp]` = −52, `[esp+8]` = −44.
    assert!(t.contains("&__vect_frame_s_m44[0] /* may be written by callee */"), "{t}");
    assert!(
        t.contains("uint8_t __vect_frame_s_m44[4]; /* extent: highest accessed byte */"),
        "{t}"
    );
    assert!(!t.contains("/* frame top: "), "{t}");
    assert!(!t.contains("__vect_frame_s_m52"), "{t}");
    assert!(!t.contains("__vect_frame_s4"), "{t}");
}
