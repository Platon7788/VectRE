//! Sequential comparisons revisited by a case are not a disjoint switch.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::{Abi, Frame, Signature, build_high, build_structure, eval_high, eval_structure};
use vect_ir::Varnode;
use vect_vir_interp::states::states;

#[test]
fn a_case_reentering_the_comparison_chain_preserves_the_shared_tail() {
    let ssa = build(64, |a| {
        let mut second = a.create_label();
        let mut add_four = a.create_label();
        let mut end = a.create_label();
        a.xor(ebx, ebx)?;
        a.cmp(eax, 1)?;
        a.jne(second)?;
        a.inc(ebx)?;
        a.set_label(&mut second)?;
        a.cmp(eax, 2)?;
        a.je(add_four)?;
        a.test(eax, eax)?;
        a.jne(end)?;
        a.cmp(edx, 5)?;
        a.jne(end)?;
        a.set_label(&mut add_four)?;
        a.add(ebx, 4)?;
        a.set_label(&mut end)?;
        a.mov(eax, ebx)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let high = build_high(&ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let tree = build_structure(&high.value, None, None, budget());
    assert!(tree.done, "{:?}", tree.diagnostics);
    let eax_node = Varnode::reg(0, 4);
    // Regfile uses eight-byte register slots, EDX is slot two.
    let edx_node = Varnode::reg(16, 4);
    for selector in [0, 1, 2, 3, u32::MAX] {
        for rm in [0, 5, 7] {
            let mut h = seed_machine(&states()[0], 64, None);
            let mut t = seed_machine(&states()[0], 64, None);
            h.write(&eax_node, selector as u64).unwrap();
            t.write(&eax_node, selector as u64).unwrap();
            h.write(&edx_node, rm).unwrap();
            t.write(&edx_node, rm).unwrap();
            let hs = eval_high(&mut h, &high.value, ssa.entry_addr, ssa.end).unwrap();
            let ts =
                eval_structure(&mut t, &tree.value, &high.value, ssa.entry_addr, ssa.end).unwrap();
            assert_eq!(hs, ts, "selector={selector} rm={rm}");
            let expected = match selector {
                1 => 1,
                2 => 4,
                0 if rm == 5 => 4,
                _ => 0,
            };
            assert_eq!(
                h.read(&eax_node).unwrap(),
                expected,
                "independent specification: selector={selector} rm={rm}"
            );
            assert_eq!(
                h.read(&eax_node).unwrap(),
                t.read(&eax_node).unwrap(),
                "selector={selector} rm={rm}"
            );
        }
    }
}
