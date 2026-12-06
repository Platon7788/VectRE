//! Full-width import cell provenance through x64 SSA. The fixture assembles
//! only a few instructions and does not read or execute the named cell.
mod common;

use common::{ORIGIN, build};
use iced_x86::code_asm::*;
use vect_decomp::high::slot_loads;
use vect_ir::{OpCode, Operand, Origin, SsaFunc, ValueId};

const CELL: u64 = ORIGIN + 0x200;

fn target(ssa: &SsaFunc) -> ValueId {
    let calls: Vec<_> =
        ssa.blocks.iter().flat_map(|b| &b.ops).filter(|o| o.code == OpCode::CallInd).collect();
    let [call] = calls[..] else { panic!("one indirect call: {calls:?}") };
    let Some(Operand::Value(v)) = call.inputs.first() else {
        panic!("one value is the indirect target: {:?}", call.inputs)
    };
    assert_eq!(ssa.values[v.index()].size, 8, "PE32+ consumes a full qword target");
    *v
}

#[test]
fn a_full_x64_pointer_loaded_from_the_cell_is_recognized() {
    let ssa = build(64, |a| {
        a.mov(rax, qword_ptr(CELL))?;
        a.call(rax)?;
        a.ret()
    });
    assert_eq!(slot_loads(&ssa).get(&target(&ssa)), Some(&CELL));
}

#[test]
fn a_zero_extended_x64_dword_does_not_prove_a_full_pointer_from_the_cell() {
    let ssa = build(64, |a| {
        a.mov(eax, dword_ptr(CELL))?;
        a.call(rax)?;
        a.ret()
    });
    assert!(!slot_loads(&ssa).contains_key(&target(&ssa)));
}

#[test]
fn an_x64_pointer_with_an_overwritten_byte_is_not_the_loaded_pointer() {
    let ssa = build(64, |a| {
        a.mov(rax, qword_ptr(CELL))?;
        a.mov(ah, 0x45)?;
        a.call(rax)?;
        a.ret()
    });
    assert!(!slot_loads(&ssa).contains_key(&target(&ssa)));
}

#[test]
fn a_merge_of_complete_x64_loads_from_the_same_cell_keeps_the_identity() {
    let ssa = build(64, |a| {
        let mut other = a.create_label();
        let mut join = a.create_label();
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.mov(rax, qword_ptr(CELL))?;
        a.jmp(join)?;
        a.set_label(&mut other)?;
        a.mov(rax, qword_ptr(CELL))?;
        a.set_label(&mut join)?;
        a.call(rax)?;
        a.ret()
    });
    let target = target(&ssa);
    assert_eq!(ssa.values[target.index()].origin, Origin::Phi, "the fixture must retain the join");
    assert_eq!(slot_loads(&ssa).get(&target), Some(&CELL));
}

mod proof_limits {
    use super::*;
    use vect_ir::{CfgBuilder, Location, Phi, RegisterLayout, SsaBlock, SsaOp};

    // The target's own visit is included. This fixture bypasses SSA passes
    // because they would collapse all these identity Copies.
    const CAP: usize = 64;

    fn scratch_ssa(count: usize) -> SsaFunc {
        let reg = vect_decomp::abi::RCX;
        let mut cfg = CfgBuilder::new(ORIGIN);
        let mut ids = (0..count).map(|i| {
            let start = ORIGIN + 0x100 * i as u64;
            (cfg.add_block(start, start + 0x100), start)
        });
        let (entry, _) = ids.next().unwrap();
        let mut ssa = SsaFunc::new(
            RegisterLayout::new(vec![reg], Vec::new()),
            entry,
            ORIGIN,
            ORIGIN + 0x100 * count as u64,
        );
        for (id, start) in std::iter::once((entry, ORIGIN)).chain(ids) {
            ssa.add_block(SsaBlock {
                id,
                start,
                end: start + 0x100,
                phis: Vec::new(),
                ops: Vec::new(),
                succs: Vec::new(),
                preds: Vec::new(),
                live_out_candidates: Vec::new(),
            });
        }
        ssa
    }

    fn emit(
        ssa: &mut SsaFunc,
        block: usize,
        code: OpCode,
        output: Option<ValueId>,
        inputs: &[Operand],
    ) {
        let b = &mut ssa.blocks[block];
        let addr = b.start + b.ops.len() as u64;
        b.ops.push(SsaOp { code, output, inputs: inputs.iter().copied().collect(), addr });
    }

    fn load(ssa: &mut SsaFunc) -> ValueId {
        let ptr = ssa.new_value(Location::Scratch, 8, Origin::Op);
        emit(ssa, 0, OpCode::Load, Some(ptr), &[Operand::Const { value: CELL, size: 8 }]);
        ptr
    }

    fn edge(ssa: &mut SsaFunc, from: usize, to: usize) {
        let a = ssa.blocks[from].id;
        let b = ssa.blocks[to].id;
        ssa.blocks[from].succs.push(b);
        ssa.blocks[to].preds.push(a);
    }

    fn jump(ssa: &mut SsaFunc, from: usize, to: usize) {
        edge(ssa, from, to);
        let value = ssa.blocks[to].start;
        emit(ssa, from, OpCode::Branch, None, &[Operand::Const { value, size: 8 }]);
    }

    fn check(mut ssa: SsaFunc, block: usize, ptr: ValueId, seed: ValueId, accepted: bool) {
        emit(&mut ssa, block, OpCode::CallInd, None, &[Operand::Value(ptr)]);
        emit(&mut ssa, block, OpCode::Return, None, &[]);
        ssa.validate().expect("well-formed authored pointer SSA");
        assert_eq!(target(&ssa), ptr, "the tested pointer is the sole indirect call operand");
        let facts = slot_loads(&ssa);
        assert_eq!(facts.get(&seed), Some(&CELL), "the direct seed remains in scope");
        assert_eq!(facts.get(&ptr).copied(), accepted.then_some(CELL));
    }

    #[test]
    fn exact_visit_limit_accepts_full_width_copies_and_one_extra_refuses() {
        for (copies, accepted) in [(CAP - 1, true), (CAP, false)] {
            let mut ssa = scratch_ssa(1);
            let seed = load(&mut ssa);
            let mut ptr = seed;
            for _ in 0..copies {
                let out = ssa.new_value(Location::Scratch, 8, Origin::Op);
                emit(&mut ssa, 0, OpCode::Copy, Some(out), &[Operand::Value(ptr)]);
                ptr = out;
            }
            check(ssa, 0, ptr, seed, accepted);
        }
    }

    #[test]
    fn memo_hits_on_repeated_phi_inputs_still_use_the_visit_limit() {
        for (incoming, accepted) in [(CAP - 1, true), (CAP, false)] {
            let join = incoming + 1;
            let mut ssa = scratch_ssa(join + 1);
            let seed = load(&mut ssa);
            let selector = ssa.new_value(Location::Slot(vect_decomp::abi::RCX), 8, Origin::Entry);
            emit(&mut ssa, 0, OpCode::BranchInd, None, &[Operand::Value(selector)]);
            let mut args = Vec::new();
            for pred in 1..=incoming {
                edge(&mut ssa, 0, pred);
                jump(&mut ssa, pred, join);
                args.push((ssa.blocks[pred].id, seed));
            }
            let ptr = ssa.new_value(Location::Scratch, 8, Origin::Phi);
            ssa.blocks[join].phis.push(Phi { output: ptr, args });
            check(ssa, join, ptr, seed, accepted);
        }
    }

    #[test]
    fn a_cyclic_target_never_manufactures_a_proof_from_one_seed() {
        let mut ssa = scratch_ssa(3);
        let seed = load(&mut ssa);
        jump(&mut ssa, 0, 1);
        let phi = ssa.new_value(Location::Scratch, 8, Origin::Phi);
        let a = ssa.blocks[0].id;
        let b = ssa.blocks[1].id;
        ssa.blocks[1].phis.push(Phi { output: phi, args: vec![(a, seed), (b, phi)] });
        emit(&mut ssa, 1, OpCode::CallInd, None, &[Operand::Value(phi)]);
        let cond = ssa.new_value(Location::Slot(vect_decomp::abi::RCX), 8, Origin::Entry);
        edge(&mut ssa, 1, 1);
        edge(&mut ssa, 1, 2);
        let header = ssa.blocks[1].start;
        emit(
            &mut ssa,
            1,
            OpCode::CBranch,
            None,
            &[Operand::Const { value: header, size: 8 }, Operand::Value(cond)],
        );
        emit(&mut ssa, 2, OpCode::Return, None, &[]);
        ssa.validate().expect("well-formed authored loop");
        assert_eq!(target(&ssa), phi);
        let facts = slot_loads(&ssa);
        assert_eq!(facts.get(&seed), Some(&CELL));
        assert_eq!(facts.get(&phi), None);
    }
}
