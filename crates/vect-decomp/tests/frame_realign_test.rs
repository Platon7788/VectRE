//! Выровненный кадр (`and esp, -N`, MSVC x86 под `double`/SSE): локальные
//! под выравниванием — слоты, кадр сбалансирован, а оракул сверяет их с
//! исполнением по точной формуле выровненного SP. Модель отказывается,
//! когда доступ от SP входа может попасть в выровненную область.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{STACK, seed_machine};
use vect_decomp::DiagnosticKind;
use vect_decomp::abi::Abi;
use vect_decomp::frame::{Rel, analyze_frame, check_frame};
use vect_vir_interp::states::states;

/// `push ebp; mov ebp, esp; and esp, -16; sub esp, 16` — локальная под
/// выравниванием, параметр через `ebp`; `extra` вставляется после пролога.
fn realigned(extra: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> vect_ir::SsaFunc {
    build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.and(esp, -16)?;
        a.sub(esp, 16)?;
        extra(a)?;
        a.mov(dword_ptr(esp + 4), 7)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.add(eax, dword_ptr(ebp + 8))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    })
}

#[test]
fn locals_under_the_realigned_sp_are_slots_and_agree_with_execution() {
    let ssa = realigned(|_| Ok(()));
    let p = analyze_frame(&ssa, &Abi::for_bits(32), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let f = p.value;
    assert!(f.balanced);
    let r = f.realign.as_ref().expect("the realigned frame is modelled");
    assert_eq!((r.base, r.align), (-4, 16));
    assert_eq!(f.returns[0].1, Rel::Known(4));
    // The parameter through `ebp`, the saved `ebp`, and the local below the
    // aligned SP: `base - align - 16 + 4`.
    let offsets: Vec<i64> = f.slots.iter().map(|s| s.offset).collect();
    assert!(offsets.contains(&4), "{offsets:?}");
    assert!(offsets.contains(&-4), "{offsets:?}");
    assert!(offsets.contains(&(-4 - 16 - 16 + 4)), "{offsets:?}");
    // Every `Known` agrees with execution — the aligned ones by the aligned
    // SP, whatever the alignment of the entry SP.
    for st in &states()[..8] {
        let mut m = seed_machine(st, 32, None);
        let (stop, values) = m.run_ssa_values(&ssa, ssa.entry_addr, ssa.end, 5000);
        stop.expect("runs to completion");
        assert!(check_frame(&f, &values, STACK, 32).is_empty());
    }
}

#[test]
fn an_access_below_the_frame_pointer_keeps_the_offset_lost() {
    // `[ebp - 8]` lies between the aligned SP and `ebp`: by how much depends
    // on the entry SP, so the model refuses and the frame says so.
    let ssa = realigned(|a| a.mov(ecx, dword_ptr(ebp - 8)));
    let p = analyze_frame(&ssa, &Abi::for_bits(32), budget());
    assert!(p.value.realign.is_none());
    assert!(
        p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced),
        "{:?}",
        p.diagnostics
    );
}

/// Without the model the oracle would expect `STACK + k` for the aligned
/// values and disagree: the formula is what makes them checkable.
#[test]
fn the_naive_offset_of_an_aligned_value_disagrees_with_execution() {
    let ssa = realigned(|_| Ok(()));
    let mut f = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    let mut m = seed_machine(&states()[0], 32, None);
    let (_, values) = m.run_ssa_values(&ssa, ssa.entry_addr, ssa.end, 5000);
    f.realign = None;
    assert!(!check_frame(&f, &values, STACK, 32).is_empty());
}
