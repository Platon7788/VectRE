//! Класс `switch` в цикле (RV-H, H1c): диспетчер конечного автомата
//! (уплощение, байткод-машина) против обычного `switch` компилятора. Каждое
//! правило `vect_decomp::dispatcher` — в обе стороны.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::frame::analyze_frame;
use vect_decomp::high::build_high;
use vect_decomp::{Abi, DiagnosticKind, Region, Signature, build_structure, stmt_coverage};
use vect_ir::SsaFunc;

/// Адрес байткода в «образе»: без `CodeSource` образ — всё не ниже `0x10000`.
const BYTECODE: u64 = 0x1_4000_3000;

/// Диагностики диспетчера дерева функции (`Flattening`/`VmDispatcher`).
fn dispatch_kinds(ssa: &SsaFunc) -> Vec<DiagnosticKind> {
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(ssa, &abi, budget()).value;
    let high = build_high(ssa, &fr, &abi, &Signature::bottom(&abi), &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let p = build_structure(&high.value, None, None, budget());
    stmt_coverage(&high.value, &p.value).unwrap();
    assert!(
        p.value.regions.iter().any(|r| matches!(r, Region::Switch { .. })),
        "no switch: {:?}",
        p.value
    );
    p.diagnostics
        .iter()
        .map(|d| d.kind.clone())
        .filter(|k| matches!(k, DiagnosticKind::Flattening | DiagnosticKind::VmDispatcher))
        .collect()
}

/// Цепочка `cmp sel, 0/1/2` → `c0`/`c1`/`c2`, иначе `out`.
fn chain(
    a: &mut CodeAssembler,
    sel: AsmRegister32,
    c: [CodeLabel; 3],
    out: CodeLabel,
) -> Result<(), IcedError> {
    for (i, l) in c.into_iter().enumerate() {
        a.cmp(sel, i as u32)?;
        a.je(l)?;
    }
    a.jmp(out)
}

/// Уплощение, состояние — регистр: руки пишут метки `case` и уходят в
/// заголовок цикла (`0 → 2 → 1`).
#[test]
fn a_register_state_written_with_case_labels_in_a_loop_is_flattening() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        let mut c = [a.create_label(), a.create_label(), a.create_label()];
        let mut out = a.create_label();
        a.xor(edx, edx)?;
        a.xor(eax, eax)?;
        a.set_label(&mut top)?;
        chain(a, edx, c, out)?;
        a.set_label(&mut c[0])?;
        a.add(eax, ecx)?;
        a.mov(edx, 2u32)?;
        a.jmp(top)?;
        a.set_label(&mut c[2])?;
        a.imul_3(eax, eax, 3)?;
        a.mov(edx, 1u32)?;
        a.jmp(top)?;
        a.set_label(&mut c[1])?;
        a.ret()?;
        a.set_label(&mut out)?;
        a.mov(eax, 0xffff_ffffu32)?;
        a.ret()
    });
    assert_eq!(dispatch_kinds(&ssa), [DiagnosticKind::Flattening]);
}

/// Уплощение `/Od`: состояние — слот кадра.
#[test]
fn a_frame_slot_state_written_with_case_labels_in_a_loop_is_flattening() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        let mut c = [a.create_label(), a.create_label(), a.create_label()];
        let mut out = a.create_label();
        a.sub(rsp, 0x28)?;
        a.mov(dword_ptr(rsp + 0x10), 0u32)?;
        a.xor(eax, eax)?;
        a.set_label(&mut top)?;
        a.mov(edx, dword_ptr(rsp + 0x10))?;
        chain(a, edx, c, out)?;
        a.set_label(&mut c[0])?;
        a.add(eax, ecx)?;
        a.mov(dword_ptr(rsp + 0x10), 2u32)?;
        a.jmp(top)?;
        a.set_label(&mut c[2])?;
        a.imul_3(eax, eax, 3)?;
        a.mov(dword_ptr(rsp + 0x10), 1u32)?;
        a.jmp(top)?;
        a.set_label(&mut c[1])?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut out)?;
        a.mov(eax, 0xffff_ffffu32)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    assert_eq!(dispatch_kinds(&ssa), [DiagnosticKind::Flattening]);
}

/// lua `luaC_runtilstate` (`singlestep` встроен): состояние в памяти за
/// указателем (`g->gcstate`), руки пишут туда константы — это данные
/// программы, а не переменная уплощения.
#[test]
fn a_state_in_memory_behind_a_pointer_is_not_flattening() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        let mut c = [a.create_label(), a.create_label(), a.create_label()];
        let mut out = a.create_label();
        a.set_label(&mut top)?;
        a.mov(edx, dword_ptr(rcx))?;
        chain(a, edx, c, out)?;
        a.set_label(&mut c[0])?;
        a.mov(dword_ptr(rcx), 2u32)?;
        a.jmp(top)?;
        a.set_label(&mut c[2])?;
        a.mov(dword_ptr(rcx), 1u32)?;
        a.jmp(top)?;
        a.set_label(&mut c[1])?;
        a.ret()?;
        a.set_label(&mut out)?;
        a.ret()
    });
    assert_eq!(dispatch_kinds(&ssa), []);
}

/// lua `singlestep`/`codenot`: руки пишут метки в состояние и выходят из
/// функции — цикла нет, диспетчер не вызывается снова.
#[test]
fn a_switch_whose_arms_write_labels_and_return_without_a_loop_is_not_flattening() {
    let ssa = build(64, |a| {
        let mut c = [a.create_label(), a.create_label(), a.create_label()];
        let mut out = a.create_label();
        a.sub(rsp, 0x28)?;
        a.mov(dword_ptr(rsp + 0x10), ecx)?;
        a.mov(edx, dword_ptr(rsp + 0x10))?;
        chain(a, edx, c, out)?;
        a.set_label(&mut c[0])?;
        a.mov(dword_ptr(rsp + 0x10), 2u32)?;
        a.mov(eax, dword_ptr(rsp + 0x10))?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut c[1])?;
        a.mov(dword_ptr(rsp + 0x10), 0u32)?;
        a.mov(eax, dword_ptr(rsp + 0x10))?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut c[2])?;
        a.mov(dword_ptr(rsp + 0x10), 1u32)?;
        a.mov(eax, dword_ptr(rsp + 0x10))?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut out)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    assert_eq!(dispatch_kinds(&ssa), []);
}

/// `for (i = 0; ; i++) switch (i)`: селектор — локальный счётчик, но руки
/// не пишут в него метки (шаг `i + 1` в общем хвосте) — не автомат.
#[test]
fn a_switch_on_a_loop_counter_is_not_flattening() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        let mut next = a.create_label();
        let mut c = [a.create_label(), a.create_label(), a.create_label()];
        let mut out = a.create_label();
        a.xor(edx, edx)?;
        a.xor(eax, eax)?;
        a.set_label(&mut top)?;
        chain(a, edx, c, out)?;
        a.set_label(&mut c[0])?;
        a.add(eax, 1u32)?;
        a.jmp(next)?;
        a.set_label(&mut c[1])?;
        a.imul_3(eax, eax, 3)?;
        a.jmp(next)?;
        a.set_label(&mut c[2])?;
        a.sub(eax, 1u32)?;
        a.set_label(&mut next)?;
        a.inc(edx)?;
        a.jmp(top)?;
        a.set_label(&mut out)?;
        a.ret()
    });
    assert_eq!(dispatch_kinds(&ssa), []);
}

/// Одна рука из трёх пишет метку (остальные — значение из памяти и шаг):
/// меньше двух рук и меньше половины — не автомат.
#[test]
fn a_single_arm_writing_a_label_is_not_flattening() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        let mut c = [a.create_label(), a.create_label(), a.create_label()];
        let mut out = a.create_label();
        a.xor(edx, edx)?;
        a.set_label(&mut top)?;
        chain(a, edx, c, out)?;
        a.set_label(&mut c[0])?;
        a.mov(edx, 2u32)?;
        a.jmp(top)?;
        a.set_label(&mut c[1])?;
        a.mov(edx, dword_ptr(rcx))?;
        a.jmp(top)?;
        a.set_label(&mut c[2])?;
        a.add(edx, 5u32)?;
        a.jmp(top)?;
        a.set_label(&mut out)?;
        a.ret()
    });
    assert_eq!(dispatch_kinds(&ssa), []);
}

/// Машина `code[pc]`: база — адрес образа, `pc` — счётчик, который цикл
/// двигает на единицу; два хендлера возвращаются к диспетчеру.
#[test]
fn a_byte_fetched_from_the_image_at_a_counter_is_a_vm_dispatcher() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        let mut c = [a.create_label(), a.create_label(), a.create_label()];
        let mut out = a.create_label();
        a.mov(r8, BYTECODE)?;
        a.xor(edx, edx)?;
        a.mov(r9d, ecx)?;
        a.set_label(&mut top)?;
        a.movzx(eax, byte_ptr(r8 + rdx))?;
        a.inc(rdx)?;
        chain(a, eax, c, out)?;
        a.set_label(&mut c[0])?;
        a.add(r9d, 2u32)?;
        a.jmp(top)?;
        a.set_label(&mut c[1])?;
        a.imul_3(r9d, r9d, 3)?;
        a.jmp(top)?;
        a.set_label(&mut c[2])?;
        a.mov(eax, r9d)?;
        a.ret()?;
        a.set_label(&mut out)?;
        a.mov(eax, 0xffff_ffffu32)?;
        a.ret()
    });
    assert_eq!(dispatch_kinds(&ssa), [DiagnosticKind::VmDispatcher]);
}

/// Машина `*pc++`: указатель до цикла получает адрес образа.
#[test]
fn a_byte_fetched_through_a_pointer_started_at_the_image_is_a_vm_dispatcher() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        let mut c = [a.create_label(), a.create_label(), a.create_label()];
        let mut out = a.create_label();
        a.mov(rsi, BYTECODE)?;
        a.mov(r9d, ecx)?;
        a.set_label(&mut top)?;
        a.movzx(eax, byte_ptr(rsi))?;
        a.inc(rsi)?;
        chain(a, eax, c, out)?;
        a.set_label(&mut c[0])?;
        a.add(r9d, 2u32)?;
        a.jmp(top)?;
        a.set_label(&mut c[1])?;
        a.imul_3(r9d, r9d, 3)?;
        a.jmp(top)?;
        a.set_label(&mut c[2])?;
        a.mov(eax, r9d)?;
        a.ret()?;
        a.set_label(&mut out)?;
        a.mov(eax, 0xffff_ffffu32)?;
        a.ret()
    });
    assert_eq!(dispatch_kinds(&ssa), [DiagnosticKind::VmDispatcher]);
}

/// lua `str_format`: `switch (*strfrmt++)` — указатель двигается, но начат
/// аргументом (строкой вызывающего), а не адресом образа.
#[test]
fn a_byte_fetched_through_a_pointer_argument_is_not_a_vm_dispatcher() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        let mut c = [a.create_label(), a.create_label(), a.create_label()];
        let mut out = a.create_label();
        a.mov(rsi, rcx)?;
        a.xor(r9d, r9d)?;
        a.set_label(&mut top)?;
        a.movzx(eax, byte_ptr(rsi))?;
        a.inc(rsi)?;
        chain(a, eax, c, out)?;
        a.set_label(&mut c[0])?;
        a.add(r9d, 2u32)?;
        a.jmp(top)?;
        a.set_label(&mut c[1])?;
        a.imul_3(r9d, r9d, 3)?;
        a.jmp(top)?;
        a.set_label(&mut c[2])?;
        a.mov(eax, r9d)?;
        a.ret()?;
        a.set_label(&mut out)?;
        a.ret()
    });
    assert_eq!(dispatch_kinds(&ssa), []);
}

/// Таблица индексов MSVC (двухуровневый `switch`): байт из образа, но по
/// значению из памяти, а не по счётчику — не байткод.
#[test]
fn a_byte_from_an_image_table_indexed_by_a_value_is_not_a_vm_dispatcher() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        let mut c = [a.create_label(), a.create_label(), a.create_label()];
        let mut out = a.create_label();
        a.mov(r8, BYTECODE)?;
        a.xor(r9d, r9d)?;
        a.set_label(&mut top)?;
        a.mov(edx, dword_ptr(rcx))?;
        a.movzx(eax, byte_ptr(r8 + rdx))?;
        chain(a, eax, c, out)?;
        a.set_label(&mut c[0])?;
        a.add(r9d, 2u32)?;
        a.add(rcx, 4)?;
        a.jmp(top)?;
        a.set_label(&mut c[1])?;
        a.imul_3(r9d, r9d, 3)?;
        a.add(rcx, 4)?;
        a.jmp(top)?;
        a.set_label(&mut c[2])?;
        a.mov(eax, r9d)?;
        a.ret()?;
        a.set_label(&mut out)?;
        a.ret()
    });
    assert_eq!(dispatch_kinds(&ssa), []);
}
