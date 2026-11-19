//! Адрес стека в напечатанном C (CS-0): значение, которое кадр доказал
//! адресом `SP входа + k`, печатается `(uintN_t)&слот` — в записи в память,
//! в аргументе вызова, в выражении. Молча пропадать оно не может; не
//! печатается только служебная запись адреса в слот кадра, который C не
//! читает, в функции, из которой адрес кадра не уходит. Входы машины —
//! поставщики `__vect_entry_<reg>()`.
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
/// Адрес, записанный в память вне кадра, ушёл к чужому коду (обработчику
/// SEH), и сохранённый `esp` (`mov [ebp-24], esp`, под записью, как кладёт
/// MSVC) печатается, хотя C его не читает: обработчик восстанавливает `esp`
/// именно из этого слота, а границ объекта, чей адрес ушёл, анализ не знает
/// (`c_escape_extent_test`). Пропуск записи — косметика, печать её верна
/// всегда; C полон и без чтений без определения.
///
/// Сам сохранённый `esp` — голый SP, не адрес локала: он не расширяет
/// объект от низа кадра. Иначе каждая функция с `__try` стала бы одним
/// массивом байт от низа кадра до ближайшего сохранения: запись SEH —
/// свой массив до верха, локал `[ebp-32]` — свой слот.
#[test]
fn a_stack_address_stored_through_fs_is_printed_as_the_slot_address() {
    let c = printed(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 40)?;
        a.mov(dword_ptr(ebp - 24), esp)?;
        a.mov(dword_ptr(ebp - 16), 7)?;
        a.lea(eax, dword_ptr(ebp - 16))?;
        a.mov(dword_ptr(0).fs(), eax)?;
        a.mov(dword_ptr(ebp - 32), 9)?;
        a.mov(eax, dword_ptr(ebp - 16))?;
        a.add(eax, dword_ptr(ebp - 32))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let t = &c.text;
    // ebp = SP входа − 4; esp = SP входа − 44; запись SEH ebp − 16 = SP
    // входа − 20, её объект — до сохранённого ebp (−4).
    assert!(
        t.contains(" = (uint32_t)&__vect_frame_s_m20[0];"),
        "запись адреса в fs:[0] пропала:\n{t}"
    );
    assert!(t.contains("__vect_fs_base"), "{t}");
    assert!(t.contains("uint8_t __vect_frame_s_m20[16]; /* frame top: -4 */"), "{t}");
    // ebp − 24 = SP входа − 28: сохранённый esp печатается.
    assert!(
        t.contains("s_m28 = (uint32_t)&__vect_frame_s_m44[0];"),
        "сохранённый esp пропал:\n{t}"
    );
    // Голый SP не расширяет низ кадра: ни массива от него до верха, ни
    // локала ebp − 32 (−36) в массиве.
    assert_eq!(t.matches("/* frame top: ").count(), 1, "{t}");
    assert!(!t.contains("__vect_frame_s_m44[40]"), "кадр свёрнут в один массив:\n{t}");
    assert!(!t.contains("__vect_frame_load4(__vect_frame_s_m44"), "{t}");
    assert!(undefined_reads(t).unwrap().is_empty(), "{t}");
    assert!(c.diagnostics.is_empty(), "{:?}\n{t}", c.diagnostics);
}

/// The UndefinedRead diagnostic, if any.
fn undefined(c: &Decompiled) -> Option<&vect_decomp::Diagnostic> {
    c.diagnostics.iter().find(|d| d.kind == DiagnosticKind::UndefinedRead)
}

/// A local whose address is a call argument, read after the call returns:
/// the callee writes through that pointer into the same C array, or writes
/// nothing and the original reads the same indeterminate bytes — the read
/// is defined in C. `&слот` keeps its note.
#[test]
fn a_local_passed_by_address_and_read_after_the_call_is_defined() {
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
    // The object spans up to the return address: the callee may fill more
    // than the four bytes read here.
    assert!(t.contains("uint8_t __vect_frame_s_m24[24]; /* frame top: 0 */"), "{t}");
    assert!(undefined_reads(t).unwrap().is_empty(), "{t}");
    assert!(
        undefined(&c).is_none(),
        "{:?}
{t}",
        c.diagnostics
    );
}

/// x86: the address is `lea`'d and pushed as the stack argument; the read
/// after the call is defined the same way.
#[test]
fn x86_a_pushed_local_address_read_after_the_call_is_defined() {
    let c = printed(32, |a| {
        a.sub(esp, 16)?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.add(esp, 16)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("&__vect_frame_s_m12[0] /* may be written by callee */"), "{t}");
    assert!(
        undefined(&c).is_none(),
        "{:?}
{t}",
        c.diagnostics
    );
}

/// A read before the call that receives the address: undefined there.
#[test]
fn a_local_read_before_its_address_escapes_is_undefined() {
    let c = printed(64, |a| {
        a.sub(rsp, 56)?;
        a.mov(edx, dword_ptr(rsp + 32))?;
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 32))?;
        a.add(eax, edx)?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let t = &c.text;
    let d = undefined(&c).unwrap_or_else(|| {
        panic!(
            "нет UndefinedRead: {:?}
{t}",
            c.diagnostics
        )
    });
    assert!(d.message.contains("__vect_frame_s_m24["), "{}", d.message);
    assert!(d.message.contains("до записи и до вызова"), "{}", d.message);
}

/// The slot read for another argument of the call that receives the address
/// happens before the callee runs: undefined. The printer evaluates that
/// argument on its own line before the call; a read inside the call
/// statement itself is pinned on the text in `c_check::tests`
/// (`an_array_passed_to_a_call_is_defined_after_the_call_on_paths_through_it`).
#[test]
fn a_local_read_in_the_argument_list_of_the_escaping_call_is_undefined() {
    let c = printed(64, |a| {
        a.sub(rsp, 56)?;
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.mov(edx, dword_ptr(rsp + 32))?;
        a.call(0x1_4000_2000)?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("/* may be written by callee */, "), "{t}");
    let d = undefined(&c).unwrap_or_else(|| {
        panic!(
            "нет UndefinedRead: {:?}
{t}",
            c.diagnostics
        )
    });
    assert!(d.message.contains("__vect_frame_s_m24["), "{}", d.message);
}

/// The address escapes on one branch only; the read after the join is
/// undefined on the other path.
#[test]
fn an_escape_on_one_branch_does_not_define_the_join() {
    let c = printed(64, |a| {
        let mut skip = a.create_label();
        a.sub(rsp, 56)?;
        a.test(ecx, ecx)?;
        a.je(skip)?;
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.call(0x1_4000_2000)?;
        a.set_label(&mut skip)?;
        a.mov(eax, dword_ptr(rsp + 32))?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("/* may be written by callee */"), "{t}");
    let d = undefined(&c).unwrap_or_else(|| {
        panic!(
            "нет UndefinedRead: {:?}
{t}",
            c.diagnostics
        )
    });
    assert!(d.message.contains("__vect_frame_s_m24["), "{}", d.message);
}

/// The escaped address `[rsp+48]` reaches up the frame, never down: the
/// slot below it, `[rsp+32]`, is another object — its read after the call
/// is undefined although its neighbour escaped.
#[test]
fn a_neighbouring_slot_below_the_escape_is_not_defined_by_it() {
    let c = printed(64, |a| {
        a.sub(rsp, 72)?;
        a.lea(rcx, qword_ptr(rsp + 48))?;
        a.call(0x1_4000_2000)?;
        a.mov(eax, dword_ptr(rsp + 32))?;
        a.add(eax, dword_ptr(rsp + 48))?;
        a.add(rsp, 72)?;
        a.ret()
    });
    let t = &c.text;
    assert!(t.contains("&__vect_frame_s_m24[0] /* may be written by callee */"), "{t}");
    let d = undefined(&c).unwrap_or_else(|| {
        panic!(
            "нет UndefinedRead: {:?}
{t}",
            c.diagnostics
        )
    });
    assert!(d.message.contains("s_m40"), "{}", d.message);
    assert!(!d.message.contains("__vect_frame_s_m24["), "{}", d.message);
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
