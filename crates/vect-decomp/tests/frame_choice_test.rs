//! Указатель, который выбирает между местами кадра и чужой памятью
//! (`cmov`, φ), и указатель, шагающий по локальному буферу: не «смещение
//! потеряно», а выбор ([`Choice`]) и `Indexed`. Шаг вниз и неизвестная
//! арифметика остаются потерей.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{STACK, seed_machine};
use vect_decomp::DiagnosticKind;
use vect_decomp::abi::Abi;
use vect_decomp::frame::{Choice, Frame, Rel, analyze_frame, check_frame};
use vect_vir_interp::states::states;

fn lost(p: &vect_decomp::Partial<Frame>) -> bool {
    p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced)
}

/// Все `Known` и выборы без чужой памяти согласны с исполнением.
fn agrees(ssa: &vect_ir::SsaFunc, f: &Frame) -> bool {
    states()[..8].iter().all(|st| {
        let mut m = seed_machine(st, 32, None);
        let (stop, values) = m.run_ssa_values(ssa, ssa.entry_addr, ssa.end, 5000);
        stop.is_ok() && check_frame(f, &values, STACK, 32).is_empty()
    })
}

/// `obj = cond ? &v : obj; obj->tt` (`luaV_tointeger`): `cmov` между
/// адресом локальной и параметром.
#[test]
fn a_cmov_between_a_local_and_a_parameter_is_a_choice_not_a_loss() {
    let ssa = build(32, |a| {
        a.sub(esp, 16)?;
        a.mov(esi, dword_ptr(esp + 20))?;
        a.lea(edx, dword_ptr(esp + 4))?;
        a.test(ecx, ecx)?;
        a.cmove(edx, esi)?;
        a.mov(al, byte_ptr(edx + 8))?;
        a.add(esp, 16)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(32), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let f = &p.value;
    // `&v` — SP − 12; чтение `[obj + 8]` — может быть, SP − 4.
    assert!(f.choices.iter().any(|c| c.offsets == [(-12, false)] && c.foreign), "{:?}", f.choices);
    assert!(f.slots.iter().any(|s| s.offset == -4 && s.reads == 1), "{:?}", f.slots);
    assert!(agrees(&ssa, f));
}

/// `p = cond ? &a : &b; *p = 1`: оба кандидата — места кадра, и оракул
/// проверяет, что адрес при исполнении — один из них.
#[test]
fn a_phi_between_two_locals_is_checked_against_execution() {
    let ssa = build(32, |a| {
        let mut join = a.create_label();
        a.sub(esp, 16)?;
        a.lea(edx, dword_ptr(esp))?;
        a.test(ecx, ecx)?;
        a.jz(join)?;
        a.lea(edx, dword_ptr(esp + 8))?;
        a.set_label(&mut join)?;
        a.mov(dword_ptr(edx), 1)?;
        a.add(esp, 16)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(32), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let mut f = p.value;
    let c: &Choice = f.choices.iter().find(|c| !c.foreign).expect("a choice of two locals");
    assert_eq!(c.offsets, [(-16, false), (-8, false)]);
    let written: Vec<i64> = f.slots.iter().filter(|s| s.writes > 0).map(|s| s.offset).collect();
    assert_eq!(written, [-16, -8]);
    assert!(agrees(&ssa, &f));
    // Неверный кандидат оракул ловит.
    for c in &mut f.choices {
        c.offsets = vec![(-12, false)];
    }
    assert!(!agrees(&ssa, &f));
}

/// Встроенный `strcpy` в локальный буфер: `lea edx, [esp]` и `inc edx` в
/// цикле — база известна, протяжённость нет.
#[test]
fn a_pointer_stepping_up_a_local_buffer_is_indexed() {
    let ssa = build(32, |a| {
        let mut top = a.create_label();
        a.sub(esp, 32)?;
        a.mov(ecx, 8)?;
        a.lea(edx, dword_ptr(esp))?;
        a.set_label(&mut top)?;
        a.mov(byte_ptr(edx), 0)?;
        a.inc(edx)?;
        a.dec(ecx)?;
        a.jnz(top)?;
        a.add(esp, 32)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(32), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert!(p.value.slots.iter().any(|s| s.offset == -32 && s.indexed), "{:?}", p.value.slots);
    assert!(agrees(&ssa, &p.value));
    // `Indexed(k)` оракул не сверяет — здесь сверено руками: при исполнении
    // указатель не ниже базы и в пределах буфера.
    let indexed: Vec<(usize, i64)> = (p.value.rel.iter().enumerate())
        .filter_map(|(i, r)| match r {
            Rel::Indexed(k) => Some((i, *k)),
            _ => None,
        })
        .collect();
    assert!(!indexed.is_empty());
    for st in &states()[..8] {
        let mut m = seed_machine(st, 32, None);
        let (_, values) = m.run_ssa_values(&ssa, ssa.entry_addr, ssa.end, 5000);
        for &(i, k) in &indexed {
            let Some(Some(x)) = values.get(i) else { continue };
            let past = (*x as u32).wrapping_sub(STACK.wrapping_add(k as u64) as u32);
            assert!(past < 32, "value {i}: {past} bytes past SP{k:+}");
        }
    }
}

/// Запись через выбор в слот аргумента: слот не доказуемо «сохранён» —
/// `opaque`, и доказательства «другой записи нет» его не берут.
#[test]
fn a_store_through_a_choice_makes_the_slot_opaque() {
    let ssa = build(32, |a| {
        a.lea(edx, dword_ptr(esp + 4))?;
        a.test(ecx, ecx)?;
        a.cmove(edx, esi)?;
        a.mov(dword_ptr(edx), ebx)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(32), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let arg = p.value.slots.iter().find(|s| s.offset == 4).expect("the argument slot");
    assert!(arg.maybe && arg.opaque() && !arg.indexed, "{arg:?}");
    assert_eq!((arg.reads, arg.writes), (1, 1));
}

/// Шаг вниз: база — не нижняя граница, смещение потеряно честно.
#[test]
fn a_pointer_stepping_down_keeps_the_offset_lost() {
    let ssa = build(32, |a| {
        let mut top = a.create_label();
        a.sub(esp, 32)?;
        a.lea(edx, dword_ptr(esp + 28))?;
        a.set_label(&mut top)?;
        a.mov(byte_ptr(edx), 0)?;
        a.dec(edx)?;
        a.dec(ecx)?;
        a.jnz(top)?;
        a.add(esp, 32)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(32), budget());
    assert!(lost(&p), "{:?}", p.diagnostics);
}

/// Маска над адресом кадра — не выбор: `and edx, -16` смешивает биты.
#[test]
fn a_masked_frame_address_is_no_choice() {
    let ssa = build(32, |a| {
        a.sub(esp, 32)?;
        a.lea(edx, dword_ptr(esp + 20))?;
        a.and(edx, -16)?;
        a.mov(dword_ptr(edx), 1)?;
        a.add(esp, 32)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(32), budget());
    assert!(p.value.choices.is_empty(), "{:?}", p.value.choices);
    assert!(lost(&p), "{:?}", p.diagnostics);
}
