//! Адрес стека в напечатанном C (CS-0): значение, которое кадр доказал
//! адресом `SP входа + k`, печатается `(uintN_t)&слот` — в записи в память,
//! в аргументе вызова, в выражении. Молча пропадать оно не может; не
//! печатается только служебная запись адреса в слот кадра, который C не
//! читает. Входы машины — поставщики `__vect_entry_<reg>()`.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c, undefined_reads,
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

/// Регистрация SEH: `lea eax, [ebp-16]; mov fs:[0], eax` — запись адреса
/// записи SEH в TEB. До правки она исчезала из C (значение — адрес стека).
/// Сохранённый `esp` (`mov [ebp-4], esp`), которого C не читает, —
/// служебная запись кадра.
#[test]
fn a_stack_address_stored_through_fs_is_printed_as_the_slot_address() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 16)?;
        a.mov(dword_ptr(ebp - 4), esp)?;
        a.mov(dword_ptr(ebp - 16), 7)?;
        a.lea(eax, dword_ptr(ebp - 16))?;
        a.mov(dword_ptr(0).fs(), eax)?;
        a.mov(eax, dword_ptr(ebp - 16))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    // ebp = SP входа − 4; ebp − 16 = SP входа − 20.
    assert!(
        t.contains(" = (uint32_t)&__vect_frame_s_m20[0];"),
        "запись адреса в fs:[0] пропала:\n{t}"
    );
    assert!(t.contains("__vect_fs_base"), "{t}");
    assert!(!t.contains("s_m8 = "), "служебная запись esp не печатается:\n{t}");
    assert!(undefined_reads(t).unwrap().is_empty(), "{t}");
    assert!(c.diagnostics.is_empty(), "{:?}\n{t}", c.diagnostics);
}

/// Адрес локала — аргумент вызова: `&слот` с пометкой; чтение слота после
/// вызова без записи в C — граница с диагностикой, не выдуманное
/// определение.
#[test]
fn a_local_passed_by_address_is_a_boundary_not_a_definition() {
    let c = printed(64, |a| {
        a.sub(rsp, 56)?;
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 32))?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("(uint64_t)&__vect_frame_s_m24[0] /* may be written by callee */"), "{t}");
    let d = c
        .diagnostics
        .iter()
        .find(|d| d.kind == DiagnosticKind::UndefinedRead)
        .unwrap_or_else(|| panic!("нет UndefinedRead: {:?}\n{t}", c.diagnostics));
    assert!(d.message.contains("__vect_frame_s_m24["), "{}", d.message);
    assert!(d.message.contains("может писать вызываемый"), "{}", d.message);
}

/// Входной регистр, который ABI не определяет, и сохраняемый регистр без
/// доказанного сохранения — явные входы `__vect_entry_<reg>()`, не
/// неинициализированные локалы.
#[test]
fn entry_registers_are_explicit_providers() {
    let c = printed(32, |a| {
        a.mov(eax, ecx)?;
        a.add(eax, ebx)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("uint32_t __vect_entry_ecx(void);"), "{t}");
    assert!(t.contains("uint32_t __vect_entry_ebx(void);"), "{t}");
    assert!(t.contains("= (uint32_t)__vect_entry_ebx();"), "{t}");
    assert!(undefined_reads(t).unwrap().is_empty(), "{t}");
    assert!(c.diagnostics.is_empty(), "{:?}\n{t}", c.diagnostics);
}

/// Флаг направления на входе — 0 по ABI (Windows x86/x64), не вход.
#[test]
fn the_direction_flag_on_entry_is_zero_by_the_abi() {
    let c = printed(64, |a| {
        a.mov(rdi, rcx)?;
        a.mov(ecx, 4)?;
        a.xor(eax, eax)?;
        a.rep().stosb()?;
        a.ret()
    });
    let t = &c.text;
    assert!(!t.contains("__vect_entry_df"), "{t}");
    assert!(undefined_reads(t).unwrap().is_empty(), "{t}");
}
