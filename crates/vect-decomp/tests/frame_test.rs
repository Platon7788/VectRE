//! `frame` (B1, задача 2): символьный SP, слоты кадра и точки вызова на
//! настоящем SSA из ассемблера — Win64 и x86, сбалансированные и нет.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{STACK, seed_machine};
use vect_decomp::DiagnosticKind;
use vect_decomp::abi::{Abi, RBX};
use vect_decomp::frame::{Rel, SlotKind, StackArg, analyze_frame, check_frame};
use vect_ir::OpCode;
use vect_vir_interp::states::states;

fn slot_kinds(f: &vect_decomp::frame::Frame) -> Vec<(i64, u32, SlotKind)> {
    f.slots.iter().map(|s| (s.offset, s.size, s.kind)).collect()
}

/// Win64 /Od-пролог: `mov [rsp+8], rcx; mov [rsp+16], rdx; push rbx; sub rsp, 32; mov ebx, [rsp+48]; mov [rsp+24], ebx; add rsp, 32; pop rbx; ret`
#[test]
fn win64_home_saved_local_and_a_balanced_exit() {
    let ssa = build(64, |a| {
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.push(rbx)?;
        a.sub(rsp, 32)?;
        a.mov(ebx, dword_ptr(rsp + 48))?; // = [entry+8]: домашний слот rcx, чтение
        a.mov(dword_ptr(rsp + 24), ebx)?; // = [entry-16]: локальная
        a.add(rsp, 32)?;
        a.pop(rbx)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let f = p.value;
    assert_eq!(f.purge, Some(0));
    assert!(f.balanced);
    assert_eq!(f.returns.len(), 1);
    assert_eq!(f.returns[0].1, Rel::Known(8));
    assert_eq!(
        slot_kinds(&f),
        vec![
            (-16, 4, SlotKind::Local),
            (-8, 8, SlotKind::Saved { reg: RBX }),
            (0, 8, SlotKind::ReturnAddress),
            (8, 8, SlotKind::Home { index: 0 }),
            (16, 8, SlotKind::Home { index: 1 }),
        ]
    );
    let home0 = f.slots.iter().find(|s| s.offset == 8).unwrap();
    assert_eq!((home0.reads, home0.writes), (1, 1));
}

/// Оракул кадра (B1, задача 3, шаг 2): на том же прологе `rel` из `analyze_frame`
/// сверяется с исполнением SSA — каждое `Known(k)` обязано быть `STACK + k`.
/// Мутация первого `Known` на `+8` обязана дать ровно одно несовпадение с
/// `expected == STACK + k + 8`.
#[test]
fn check_frame_agrees_with_execution_and_catches_a_mutated_known() {
    let ssa = build(64, |a| {
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.push(rbx)?;
        a.sub(rsp, 32)?;
        a.mov(ebx, dword_ptr(rsp + 48))?;
        a.mov(dword_ptr(rsp + 24), ebx)?;
        a.add(rsp, 32)?;
        a.pop(rbx)?;
        a.ret()
    });
    let mut frame = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;

    let mut m = seed_machine(&states()[0], 64, None);
    let (stop, values) = m.run_ssa_values(&ssa, ssa.entry_addr, ssa.end, 5000);
    stop.expect("runs to completion");
    assert!(check_frame(&frame, &values, STACK, 64).is_empty());

    let (v, k) = frame
        .rel
        .iter()
        .enumerate()
        .find_map(|(i, r)| if let Rel::Known(k) = r { Some((i, *k)) } else { None })
        .expect("at least one Known value");
    frame.rel[v] = Rel::Known(k + 8);
    let bad = check_frame(&frame, &values, STACK, 64);
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert_eq!(bad[0].value, v);
    assert_eq!(bad[0].expected, STACK.wrapping_add((k + 8) as u64));
}

/// x86 cdecl с ebp-кадром: `push ebp; mov ebp, esp; sub esp, 8; mov eax, [ebp+8]; mov [ebp-4], eax; mov esp, ebp; pop ebp; ret`
#[test]
fn x86_ebp_frame_reads_an_argument_through_ebp() {
    let ssa = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 8)?;
        a.mov(eax, dword_ptr(ebp + 8))?;
        a.mov(dword_ptr(ebp - 4), eax)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(32), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let f = p.value;
    assert_eq!(f.purge, Some(0));
    assert_eq!(f.returns[0].1, Rel::Known(4));
    assert_eq!(
        slot_kinds(&f),
        vec![
            (-8, 4, SlotKind::Local),
            (-4, 4, SlotKind::Saved { reg: vect_decomp::abi::RBP }),
            (0, 4, SlotKind::ReturnAddress),
            (4, 4, SlotKind::Arg { index: 0 }),
        ]
    );
}

/// `ret 8` — purge 8 и выход `Known(12)`.
#[test]
fn x86_ret_imm_is_the_purge() {
    let ssa = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.add(eax, dword_ptr(esp + 8))?;
        a.ret_1(8)
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert_eq!(f.purge, Some(8));
    assert!(f.balanced);
    assert_eq!(f.returns[0].1, Rel::Known(12));
    assert!(f.slots.iter().any(|s| s.kind == SlotKind::Arg { index: 1 } && s.offset == 8));
}

/// Win64: `sub rsp, 40; mov ecx, 1; mov [rsp+32], r9d; call rbx; add rsp, 40; ret` — точка вызова: sp = -40, пятый аргумент.
#[test]
fn win64_call_site_sees_its_sp_and_a_fifth_stack_argument() {
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(ecx, 1)?;
        a.mov(dword_ptr(rsp + 32), r9d)?;
        a.call(rbx)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;
    assert!(f.balanced);
    assert_eq!(f.calls.len(), 1);
    let c = &f.calls[0];
    assert_eq!(c.sp, Some(-40));
    assert_eq!(c.target, None);
    assert_eq!(c.cleanup, 0);
    assert_eq!(c.stack_args, vec![StackArg { index: 4, size: 4 }]);
    assert!(f.slots.iter().any(|s| s.offset == -8 && s.kind == SlotKind::Outgoing));
    // Адрес возврата кладёт сам `call` — слота по `[entry-48]` нет.
    assert!(!f.slots.iter().any(|s| s.offset == -48), "{:?}", slot_kinds(&f));
}

/// x86 cdecl-вызов: `push 2; push 1; call rel; add esp, 8; ret` — два стековых аргумента и cleanup 8.
#[test]
fn x86_pushes_are_outgoing_arguments_and_add_esp_is_the_cleanup() {
    let ssa = build(32, |a| {
        let mut callee = a.create_label();
        a.push(2)?;
        a.push(1)?;
        a.call(callee)?;
        a.add(esp, 8)?;
        a.ret()?;
        a.set_label(&mut callee)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert!(f.balanced, "{:?}", f.returns);
    let c = &f.calls[0];
    assert_eq!(c.sp, Some(-8));
    assert!(c.target.is_some());
    assert_eq!(c.cleanup, 8);
    assert_eq!(c.stack_args, vec![StackArg { index: 0, size: 4 }, StackArg { index: 1, size: 4 }]);
    // Адрес возврата кладёт сам `call` — слота по `[entry-12]` нет.
    assert!(!f.slots.iter().any(|s| s.offset == -12), "{:?}", slot_kinds(&f));
}

/// `and rsp, -16` делает SP неизвестным: диагностика, `balanced == false`, но ответ есть.
#[test]
fn aligning_the_stack_is_reported_not_refused() {
    let ssa = build(64, |a| {
        a.push(rbp)?;
        a.mov(rbp, rsp)?;
        a.and(rsp, -16)?;
        a.mov(qword_ptr(rsp), rcx)?;
        a.mov(rsp, rbp)?;
        a.pop(rbp)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    // Выход через rbp известен — сбалансирован; но запись `[rsp]` после `and` — не слот.
    assert!(p.value.balanced);
    assert_eq!(p.value.returns[0].1, Rel::Known(8));
    assert!(!p.value.slots.iter().any(|s| s.kind == SlotKind::Local));
    // `and rsp, -16` само по себе не диагностика: смещение потеряно, но
    // мешает это только доступу `mov [rsp], rcx` — FrameUnbalanced по адресу
    // этой записи (первый `Store` после `and`), а не по адресу `and`.
    let and_addr =
        ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::IntAnd).unwrap().addr;
    let store_addr = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| o.code == OpCode::Store && o.addr > and_addr)
        .unwrap()
        .addr;
    let unbalanced: Vec<u64> = p
        .diagnostics
        .iter()
        .filter(|d| d.kind == DiagnosticKind::FrameUnbalanced)
        .map(|d| d.addr)
        .collect();
    assert_eq!(unbalanced, vec![store_addr], "{:?}", p.diagnostics);
    assert!(!p.done);
}

/// `mov rax, rsp; and rax, 0xF; mov [DATA], rax; ret` — маска над копией SP,
/// использованная как значение, а не адрес: кадр цел, диагностик нет.
#[test]
fn a_masked_copy_of_sp_used_as_a_value_is_not_a_loss() {
    let ssa = build(64, |a| {
        a.mov(rax, rsp)?;
        a.and(rax, 0xF)?;
        a.mov(qword_ptr(0x1_4001_0000u64), rax)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert!(p.diagnostics.is_empty());
    assert!(p.value.balanced);
}

/// `sub rsp, 40; mov eax, [rsp+rcx*4+8]; add rsp, 40; ret` — индексированный
/// доступ к кадру: обычный код, слот по базе с `indexed`, диагностик нет.
#[test]
fn an_indexed_frame_access_is_a_slot_not_a_loss() {
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(eax, dword_ptr(rsp + rcx * 4 + 8))?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert!(p.diagnostics.is_empty());
    let f = p.value;
    assert!(f.balanced);
    let indexed: Vec<_> = f.slots.iter().filter(|s| s.indexed).collect();
    assert_eq!(indexed.len(), 1, "{:?}", slot_kinds(&f));
    let s = indexed[0];
    assert_eq!((s.offset, s.size, s.kind, s.reads, s.writes), (-32, 4, SlotKind::Local, 1, 0));
    assert!(f.slots.iter().all(|s| s.indexed || s.kind == SlotKind::ReturnAddress));
}

/// Двумерный доступ к кадру (`m[i][j]`, B1, задача 3 — оракул на корпусе
/// нашёл: `main` из `arrays-x64-O1.exe` без единого динамического элемента
/// кадра оказался `FrameUnbalanced`): `lea rax, [rsp+rcx*4+0x20]` — строка,
/// `Indexed`; `lea rax, [rax+rdx*8]` — столбец, второе неизвестное слагаемое
/// к уже `Indexed` базе. Обе строки — обычный код, не потеря.
#[test]
fn a_second_unknown_index_added_to_an_already_indexed_base_is_not_a_loss() {
    let ssa = build(64, |a| {
        a.sub(rsp, 0x40)?;
        a.lea(rax, qword_ptr(rsp + rcx * 4 + 0x20))?;
        a.lea(rax, qword_ptr(rax + rdx * 8))?;
        a.mov(dword_ptr(rax), ecx)?;
        a.add(rsp, 0x40)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert!(p.diagnostics.is_empty());
    assert!(p.value.balanced);
    let indexed: Vec<_> = p.value.slots.iter().filter(|s| s.indexed).collect();
    assert_eq!(indexed.len(), 1, "{:?}", slot_kinds(&p.value));
}

/// `sub rsp, rax` (alloca) и запись через новый SP: смещение потеряно —
/// FrameUnbalanced у записи; выход через rbp известен, кадр сбалансирован.
#[test]
fn an_alloca_shaped_frame_loses_the_offset_at_the_store() {
    let ssa = build(64, |a| {
        a.push(rbp)?;
        a.mov(rbp, rsp)?;
        a.sub(rsp, rax)?;
        a.mov(qword_ptr(rsp), rcx)?;
        a.mov(rsp, rbp)?;
        a.pop(rbp)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.value.balanced);
    assert!(!p.done);
    let sub_addr = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| {
            o.code == OpCode::IntSub
                && o.inputs.iter().all(|i| matches!(i, vect_ir::Operand::Value(_)))
        })
        .unwrap()
        .addr;
    let store_addr = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| o.code == OpCode::Store && o.addr > sub_addr)
        .unwrap()
        .addr;
    let unbalanced: Vec<u64> = p
        .diagnostics
        .iter()
        .filter(|d| d.kind == DiagnosticKind::FrameUnbalanced)
        .map(|d| d.addr)
        .collect();
    assert_eq!(unbalanced, vec![store_addr], "{:?}", p.diagnostics);
}

/// `sub rsp, 8; ret` — выход известен, но не сходится: `balanced == false`
/// обязан назвать причину.
#[test]
fn a_shifted_sp_at_ret_is_named_not_silent() {
    let ssa = build(64, |a| {
        a.sub(rsp, 8)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(!p.value.balanced);
    assert!(!p.done);
    assert_eq!(p.value.returns[0].1, Rel::Known(0));
    assert!(
        p.diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::FrameUnbalanced && d.addr == p.value.returns[0].0),
        "{:?}",
        p.diagnostics
    );
}

/// Функция без `Return` (`top: jmp top`) — `purge` нет, и об этом сказано.
#[test]
fn a_function_without_a_return_says_so() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        a.set_label(&mut top)?;
        a.jmp(top)
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert_eq!(p.value.purge, None);
    assert!(!p.value.balanced);
    assert!(!p.done);
    assert!(
        p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced),
        "{:?}",
        p.diagnostics
    );
}

/// Цикл с push без pop на одном из путей: φ по SP расходится → Top → Unbalanced.
#[test]
fn a_loop_that_pushes_without_popping_is_unbalanced() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        a.set_label(&mut top)?;
        a.push(rax)?;
        a.dec(ecx)?;
        a.jnz(top)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(!p.value.balanced);
    assert!(p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced));
}

/// Канарейка: `mov rax, [cookie]; xor rax, rsp; mov [rsp+0x20], rax`.
#[test]
fn a_security_cookie_store_is_classified() {
    let ssa = build(64, |a| {
        a.sub(rsp, 0x38)?;
        a.mov(rax, qword_ptr(0x1_4001_0000u64))?;
        a.xor(rax, rsp)?;
        a.mov(qword_ptr(rsp + 0x20), rax)?;
        a.add(rsp, 0x38)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;
    assert!(
        f.slots.iter().any(|s| s.kind == SlotKind::Cookie && s.offset == -0x18),
        "{:?}",
        slot_kinds(&f)
    );
}

/// Бюджет: одна операция на весь кадр — BudgetExhausted, ответ частичный.
#[test]
fn an_exhausted_budget_is_a_diagnostic_not_a_panic() {
    let ssa = build(64, |a| {
        a.sub(rsp, 8)?;
        a.add(rsp, 8)?;
        a.ret()
    });
    let tiny = vect_decomp::Budget { ops: 1, ..budget() };
    let p = analyze_frame(&ssa, &Abi::for_bits(64), tiny);
    assert!(!p.done);
    assert!(p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted));
}
