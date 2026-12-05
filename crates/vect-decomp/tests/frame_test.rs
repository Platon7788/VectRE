//! `frame` (B1, задача 2): символьный SP, слоты кадра и точки вызова на
//! настоящем SSA из ассемблера — Win64 и x86, сбалансированные и нет.

mod common;
use common::{ORIGIN, budget, build, build_from, build_with_purges};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{STACK, seed_machine};
use vect_decomp::DiagnosticKind;
use vect_decomp::abi::{Abi, RBX};
use vect_decomp::frame::{Rel, SlotKind, StackArg, analyze_frame, analyze_frame_with, check_frame};
use vect_ir::ImageHashMap;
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
/// `push esi; push edi` saved above the arguments of a call and never
/// popped (the function never returns, as after `lua_error`): the saved
/// slots are written once and never read, but they hold callee-saved entry
/// values — no arguments of the call.
#[test]
fn x86_saved_registers_never_popped_are_no_outgoing_arguments() {
    let ssa = build(32, |a| {
        let mut callee = a.create_label();
        a.push(esi)?;
        a.push(edi)?;
        a.push(2)?;
        a.push(1)?;
        a.call(callee)?;
        a.add(esp, 8)?;
        let mut stop = a.create_label();
        a.set_label(&mut stop)?;
        a.jmp(stop)?;
        a.set_label(&mut callee)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    let kinds = slot_kinds(&f);
    assert!(kinds.iter().any(|k| matches!(k.2, SlotKind::Saved { .. })), "{kinds:?}");
    let c = &f.calls[0];
    assert_eq!(c.sp, Some(-16));
    assert_eq!(c.stack_args, vec![StackArg { index: 0, size: 4 }, StackArg { index: 1, size: 4 }]);
}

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

/// Функция из одного вечного цикла (`top: jmp top`, `die` из `conv.c`) не
/// возвращается: выхода нет, балансировать нечего — кадр сбалансирован по
/// пустоте, `purge` нет, диагностики нет.
#[test]
fn a_function_that_only_loops_is_balanced_by_having_no_exit() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        a.set_label(&mut top)?;
        a.jmp(top)
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert_eq!(p.value.purge, None);
    assert!(p.value.balanced);
    assert!(p.done, "{:?}", p.diagnostics);
}

/// Блок без преемников, кончающийся вызовом: если CFG кончил его на этом
/// вызове, потому что тот не возвращается (`analyze_frame_with`), — выхода
/// нет законно; если про вызов ничего не известно (обрыв CFG на границе
/// `.pdata`), — «нет выхода», как прежде.
#[test]
fn a_block_ending_in_a_call_is_an_exit_only_when_the_call_is_known_not_to_return() {
    let ssa = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(0x1_4000_9000u64)
    });
    let call = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|op| op.code == OpCode::Call)
        .expect("a call")
        .addr;
    let unknown = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(!unknown.value.balanced);
    assert!(
        unknown.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced),
        "{:?}",
        unknown.diagnostics
    );
    let known = analyze_frame_with(&ssa, &Abi::for_bits(64), &[call], budget());
    assert!(known.value.balanced);
    assert!(known.done, "{:?}", known.diagnostics);
    assert_eq!(known.value.purge, None);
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

// ── B1, задача 3b: снятие вызываемым, хвостовые выходы, указатель в цикле ──

/// x86 `push 1; push 2; call g; ret`, где `g` — `ret 8`: без таблицы снятий
/// кадр «несбалансирован на −8», с таблицей `{call: 8}` — сбалансирован,
/// `calls[0].purge == 8`, `cleanup == 0` (вызывающий ничего не чистит).
#[test]
fn x86_callee_popped_arguments_balance_the_frame_and_are_the_call_site_purge() {
    let code = |a: &mut CodeAssembler| -> Result<(), IcedError> {
        let mut g = a.create_label();
        a.push(1)?;
        a.push(2)?;
        a.call(g)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret_1(8)
    };
    let plain = build(32, code);
    let p = analyze_frame(&plain, &Abi::for_bits(32), budget());
    assert!(!p.value.balanced, "без таблицы стек после вызова ниже входа на 8");
    assert_eq!(p.value.calls[0].purge, 0);
    assert!(p.diagnostics.iter().any(|d| d.message.contains("-8")), "{:?}", p.diagnostics);

    let at = p.value.calls[0].at;
    let purged = build_with_purges(32, code, &ImageHashMap::from_iter([(at, 8u32)]));
    let p = analyze_frame(&purged, &Abi::for_bits(32), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let f = p.value;
    assert!(f.balanced);
    assert_eq!(f.purge, Some(0));
    assert_eq!(f.calls.len(), 1);
    assert_eq!(f.calls[0].purge, 8);
    assert_eq!(f.calls[0].cleanup, 0);
    assert_eq!(f.calls[0].sp, Some(-8));
    assert_eq!(
        f.calls[0].stack_args,
        vec![StackArg { index: 0, size: 4 }, StackArg { index: 1, size: 4 }]
    );
}

/// Win64 `call rbx; ret` — у вызова purge 0: x64 ничего не снимает.
#[test]
fn win64_call_site_purge_is_zero() {
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.call(rbx)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;
    assert_eq!(f.calls[0].purge, 0);
    assert!(f.balanced);
}

/// Хвостовой вызов: `mov eax, ecx; jmp <вне функции>` — выход без `Return`,
/// SP в точке перехода равен SP входа: `tails == [(addr, Known(0))]`,
/// сбалансирован, `purge == None`, `done`.
#[test]
fn a_tail_jump_with_the_entry_sp_is_a_balanced_exit() {
    let ssa = build(64, |a| {
        a.mov(eax, ecx)?;
        a.jmp(ORIGIN + 0x1000)
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let f = p.value;
    assert_eq!(f.tails.len(), 1);
    assert_eq!(f.tails[0].1, Rel::Known(0));
    assert!(f.returns.is_empty());
    assert!(f.balanced);
    assert_eq!(f.purge, None);
}

/// `jmp` на блок *ниже* входа, который `recover_cfg` прошёл (`g: ret` лежит
/// перед `f: mov eax, ecx; jmp g`), — внутреннее ребро, не хвост: выход —
/// `ret` в `g`, кадр сбалансирован, `tails` пуст.
#[test]
fn a_jump_to_a_block_below_the_entry_is_an_edge_not_a_tail() {
    let ssa = build_from(
        64,
        1,
        |a| {
            let mut g = a.create_label();
            a.set_label(&mut g)?;
            a.ret()?;
            a.mov(eax, ecx)?;
            a.jmp(g)
        },
        &ImageHashMap::default(),
    );
    assert_eq!(ssa.entry_addr, ORIGIN + 1);
    assert!(ssa.blocks.iter().any(|b| b.start < ssa.entry_addr), "блок ниже входа");
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert!(p.value.tails.is_empty());
    assert_eq!(p.value.returns.len(), 1);
    assert!(p.value.balanced);
}

/// Условный хвост: `test ecx, ecx; jz <вне>; ret` — и `CBranch` наружу
/// выход; `Return` даёт `purge`, оба выхода сходятся.
#[test]
fn a_conditional_jump_out_of_the_function_is_a_tail_too() {
    let ssa = build(64, |a| {
        a.test(ecx, ecx)?;
        a.jz(ORIGIN + 0x1000)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert_eq!(p.value.tails, vec![(ORIGIN + 2, Rel::Known(0))]);
    assert_eq!(p.value.returns.len(), 1);
    assert_eq!(p.value.purge, Some(0));
    assert!(p.value.balanced);
}

/// Переходник импорта (`jmp [__imp_x]`, здесь `jmp [rax+…]`) — косвенный
/// хвост, выход с SP входа.
/// Прежде «нет выхода», и `done = false` у переходника переходил на каждого,
/// кто его зовёт (`lua-x64-O2`: 45 функций).
#[test]
fn an_indirect_jump_without_successors_is_a_tail() {
    let ssa = build(64, |a| a.jmp(qword_ptr(rax + 0x2000)));
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert_eq!(p.value.tails, vec![(ORIGIN, Rel::Known(0))]);
    assert!(p.value.returns.is_empty());
    assert!(p.value.balanced);
}

/// Несбалансированный хвост: `push rax; jmp <вне>` — SP в точке перехода
/// смещён, диагностика по адресу перехода, `balanced == false`.
#[test]
fn a_tail_jump_with_a_shifted_sp_is_named_not_silent() {
    let ssa = build(64, |a| {
        a.push(rax)?;
        a.jmp(ORIGIN + 0x1000)
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(!p.done);
    assert!(!p.value.balanced);
    assert_eq!(p.value.tails, vec![(ORIGIN + 1, Rel::Known(-8))]);
    assert!(
        p.diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::FrameUnbalanced && d.addr == ORIGIN + 1),
        "{:?}",
        p.diagnostics
    );
}

/// Хвост после `pop`: `push rbx; …; pop rbx; jmp <вне>` — SP в точке
/// перехода снова у входа: последняя запись SP в блоке перед переходом.
#[test]
fn a_tail_jump_reads_the_last_sp_write_before_it() {
    let ssa = build(64, |a| {
        a.push(rbx)?;
        a.mov(ebx, ecx)?;
        a.pop(rbx)?;
        a.jmp(ORIGIN + 0x1000)
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert_eq!(p.value.tails[0].1, Rel::Known(0));
}

/// `Known(k) ⊔ Indexed(k)` — `Indexed(k)`: указатель на слот, двигающийся в
/// цикле, — индексированный доступ с базой `k`, а не потеря. Разные базы —
/// по-прежнему `Lost`.
#[test]
fn joining_known_with_indexed_at_the_same_base_is_indexed() {
    assert_eq!(Rel::Known(-32).join(Rel::Indexed(-32)), Rel::Indexed(-32));
    assert_eq!(Rel::Indexed(-32).join(Rel::Known(-32)), Rel::Indexed(-32));
    assert_eq!(Rel::Known(-32).join(Rel::Indexed(-24)), Rel::Lost);
    assert_eq!(Rel::Known(8).join(Rel::Known(16)), Rel::Lost);
    assert_eq!(Rel::Bottom.join(Rel::Indexed(4)), Rel::Indexed(4));
}

/// `rep movsb` в локальный буфер: указатель назначения начинает `Known(-32)`,
/// в теле витка — `Indexed(-32)`, на φ витка сходится обратно в `Indexed`:
/// слот по −32 `indexed`, кадр `done`.
#[test]
fn a_rep_movs_into_a_local_buffer_is_an_indexed_slot_not_a_loss() {
    let ssa = build(64, |a| {
        a.sub(rsp, 32)?;
        a.mov(rsi, rcx)?;
        a.mov(rdi, rsp)?;
        a.mov(ecx, 16)?;
        a.rep().movsb()?;
        a.add(rsp, 32)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(
        p.done,
        "{:?}
{ssa}",
        p.diagnostics
    );
    let f = p.value;
    assert!(f.balanced);
    let buf = f.slots.iter().find(|s| s.offset == -32).unwrap_or_else(|| panic!("{:?}", f.slots));
    assert!(buf.indexed);
    assert_eq!(buf.kind, SlotKind::Local);
    assert!(f.rel.iter().all(|r| *r != Rel::Lost), "{:?}", f.rel);
}

// ── Задача 5b, R13: исходящий аргумент, а не всё, что попало в окно ───────

/// Локальная, записанная **после** вызова, его аргументом не является.
///
/// `sub rsp, 56; call rbx; mov [rsp+32], 7; add rsp, 56; ret` — смещение
/// записи (`-24`) лежит в окне исходящих единственной точки вызова
/// (`[-24, 40)`), но в порядке исполнения запись сделана уже после вызова, и
/// принадлежать ему не может. До R13 окна хватало, и `stack_args` объявлял
/// эту локальную пятым аргументом.
#[test]
fn a_local_written_after_the_call_is_not_its_outgoing_argument() {
    let ssa = build(64, |a| {
        a.sub(rsp, 56)?;
        a.call(rbx)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;
    assert_eq!(f.calls.len(), 1);
    assert_eq!(f.calls[0].sp, Some(-56));
    // Слот в окне есть, а аргументом он не стал.
    assert!(f.slots.iter().any(|s| s.offset == -24), "{:?}", slot_kinds(&f));
    assert_eq!(f.calls[0].stack_args, vec![]);
}

/// Локальная, которую функция читает обратно после вызова, тоже не аргумент.
///
/// `sub rsp, 56; mov [rsp+32], 7; call rbx; mov eax, [rsp+32]; add rsp, 56;
/// ret` — запись перед вызовом и в его окне, но функция читает слот обратно:
/// исходящий аргумент вызывающему больше не нужен, а этот нужен.
#[test]
fn a_local_the_function_reads_back_is_not_an_outgoing_argument() {
    let ssa = build(64, |a| {
        a.sub(rsp, 56)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.call(rbx)?;
        a.mov(eax, dword_ptr(rsp + 32))?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;
    let slot = f.slots.iter().find(|s| s.offset == -24).unwrap_or_else(|| panic!("{:?}", f.slots));
    assert_eq!((slot.reads, slot.writes), (1, 1));
    assert_eq!(f.calls[0].stack_args, vec![]);
}

/// `push ecx` makes room for a local, which only an x87 load reads back after the
/// call (the passes gave the load the stored value): no argument of the call.
#[test]
fn a_local_an_x87_load_reads_back_is_not_an_outgoing_argument() {
    let ssa = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.push(ecx)?;
        a.push(esi)?;
        a.call(ebx)?;
        a.movss(dword_ptr(ebp - 4), xmm1)?;
        a.fld(dword_ptr(ebp - 4))?;
        a.pop(esi)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    assert!(!ssa.spills.is_empty());
    let f = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert_eq!(f.calls[0].stack_args, vec![]);
    let slot = f.slots.iter().find(|s| s.offset == -8).unwrap();
    assert_eq!(slot.kind, SlotKind::Local);
}

/// The place of an argument may hold a number on its way to the x87 stack first.
#[test]
fn an_argument_stored_where_a_number_was_loaded_from_is_one() {
    let ssa = build(32, |a| {
        a.push(ecx)?;
        a.mov(dword_ptr(esp), eax)?;
        a.fild(dword_ptr(esp))?;
        a.fstp(dword_ptr(esp))?;
        a.call(ebx)?;
        a.add(esp, 4)?;
        a.ret()
    });
    assert!(!ssa.spills.is_empty());
    let f = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert_eq!(f.calls[0].stack_args, vec![StackArg { index: 0, size: 4 }]);
}

/// Popped and pushed again, the place holds an argument and then a number.
#[test]
fn an_argument_is_one_though_its_place_is_pushed_again_for_a_number() {
    let ssa = build(32, |a| {
        a.push(ecx)?;
        a.call(ebx)?;
        a.add(esp, 4)?;
        a.push(eax)?;
        a.fild(dword_ptr(esp))?;
        a.add(esp, 4)?;
        a.ret()
    });
    assert!(!ssa.spills.is_empty());
    let f = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert_eq!(f.calls[0].stack_args.len(), 1, "{:?}", f.slots);
}

/// Запись между двумя вызовами относится ко **второму**, а не к обоим.
///
/// `sub rsp, 56; mov [rsp+32], 1; call rbx; mov [rsp+40], 2; call rbx;
/// add rsp, 56; ret` — у обеих точек вызова одно и то же окно `[-24, 40)`, и
/// до R13 каждая объявляла своими аргументами обе записи.
#[test]
fn a_write_between_two_calls_belongs_to_the_second_one() {
    let ssa = build(64, |a| {
        a.sub(rsp, 56)?;
        a.mov(dword_ptr(rsp + 32), 1)?;
        a.call(rbx)?;
        a.mov(dword_ptr(rsp + 40), 2)?;
        a.call(rbx)?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;
    assert_eq!(f.calls.len(), 2, "{:?}", f.calls);
    assert_eq!(f.calls[0].sp, Some(-56));
    assert_eq!(f.calls[1].sp, Some(-56));
    assert_eq!(f.calls[0].stack_args, vec![StackArg { index: 4, size: 4 }]);
    assert_eq!(f.calls[1].stack_args, vec![StackArg { index: 5, size: 4 }]);
}

/// Домашний слот **своего** параметра исходящим аргументом не бывает.
///
/// `mov [rsp+16], rdx; sub rsp, 72; call rbx; add rsp, 72; ret` — пролог
/// -Od кладёт входной `rdx` в домашний слот (`+16`), больше его не читает, и
/// запись стоит перед вызовом. Фиксированное окно в восемь позиций от
/// `sp + shadow` (`[-40, 24)`) достаёт до него — и до R13 `main` из
/// `calls-x64-Od` объявлял домашний слот своего `argv` одиннадцатым
/// аргументом первого же вызова. Всё, что лежит по неотрицательному
/// смещению, — кадр вызывающего: адрес возврата и его аргументы; исходящий
/// аргумент всегда ниже нуля.
#[test]
fn a_home_slot_of_our_own_parameter_is_not_an_outgoing_argument() {
    let ssa = build(64, |a| {
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.sub(rsp, 72)?;
        a.call(rbx)?;
        a.add(rsp, 72)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;
    assert_eq!(f.calls[0].sp, Some(-72));
    let home = f.slots.iter().find(|s| s.offset == 16).unwrap_or_else(|| panic!("{:?}", f.slots));
    assert_eq!((home.kind, home.reads, home.writes), (SlotKind::Home { index: 1 }, 0, 1));
    assert_eq!(f.calls[0].stack_args, vec![]);
}

/// Условие 4 исходящих (`lua-x64-O2`): локальный объект в окне исходящих,
/// чей адрес передан (`lea r8, [rsp+30h]`), — не аргументы 6 и 7; пятый
/// аргумент `[rsp+20h]` под ним остаётся.
#[test]
fn a_local_whose_address_is_passed_is_no_outgoing_argument() {
    let ssa = build(64, |a| {
        a.sub(rsp, 0x48)?;
        a.lea(r8, qword_ptr(rsp + 0x30))?;
        a.mov(qword_ptr(rsp + 0x30), rdi)?;
        a.mov(byte_ptr(rsp + 0x38), 3)?;
        a.mov(qword_ptr(rsp + 0x20), rax)?;
        a.call(ORIGIN + 0x1000)?;
        a.add(rsp, 0x48)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    let call = &p.value.calls[0];
    let args: Vec<usize> = call.stack_args.iter().map(|a| a.index).collect();
    assert_eq!(args, vec![4], "{:?}", call.stack_args);
}

/// `__fastfail` (`int 29h`) не возвращается: выхода нет, и это не дисбаланс
/// (`lua-x64-O2`: переходник `__report_gsfailure`-рода, зовут его многие).
#[test]
fn a_function_ending_in_a_trap_never_returns_and_is_balanced() {
    let ssa = build(64, |a| {
        a.mov(ecx, 2u32)?;
        a.int(0x29)
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert!(p.value.balanced);
}

/// `jmp rcx` со смещённым SP — переход внутри функции (таблица `switch` не
/// прочиталась), не хвост: выход — `ret`, и кадр сбалансирован.
#[test]
fn an_indirect_jump_with_a_shifted_sp_is_no_tail() {
    let ssa = build(64, |a| {
        let mut out = a.create_label();
        a.sub(rsp, 40)?;
        a.test(ecx, ecx)?;
        a.jz(out)?;
        a.jmp(rcx)?;
        a.set_label(&mut out)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert!(p.value.tails.is_empty());
    assert!(p.value.balanced);
}
