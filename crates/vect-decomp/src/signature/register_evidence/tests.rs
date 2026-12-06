use super::*;
use vect_ir::{CfgBuilder, Location, OpCode, Operand, Phi, RegisterLayout, SsaBlock, SsaOp};

/// Hand-authored value graphs for the classifier only. No binary is opened
/// and no instruction executes. Different predecessor IDs may carry the
/// same SSA value, just as on edges that leave a register unchanged.
struct Fixture {
    abi: Abi,
    slot: Varnode,
    ssa: SsaFunc,
}

impl Fixture {
    fn new(blocks: usize) -> Self {
        let abi = Abi::for_bits(64);
        let slot = abi.ret_float.expect("Win64 R18 return/argument register");
        let mut cfg = CfgBuilder::new(0x1000);
        let mut blocks = (0..blocks).map(|i| {
            let start = 0x1000 + (i as u64) * 0x10;
            let end = start + 0x10;
            SsaBlock {
                id: cfg.add_block(start, end),
                start,
                end,
                phis: Vec::new(),
                ops: Vec::new(),
                succs: Vec::new(),
                preds: Vec::new(),
                live_out_candidates: Vec::new(),
            }
        });
        let first = blocks.next().expect("at least one block");
        let layout = RegisterLayout::new(vec![slot], Vec::new());
        let mut ssa = SsaFunc::new(layout, first.id, first.start, first.end);
        ssa.add_block(first);
        for block in blocks {
            ssa.end = block.end;
            ssa.add_block(block);
        }
        Self { abi, slot, ssa }
    }

    fn value(&mut self, origin: Origin) -> ValueId {
        self.ssa.new_value(Location::Slot(self.slot), self.slot.size, origin)
    }

    fn clobber(&mut self, block: usize) -> (ValueId, u64) {
        let at = self.ssa.blocks[block].start;
        self.ssa.blocks[block].ops.push(SsaOp {
            code: OpCode::Call,
            output: None,
            inputs: smallvec::smallvec![Operand::Const { value: 0x8000, size: 8 }],
            addr: at,
        });
        (self.value(Origin::Call { at }), at)
    }

    fn define_phi(
        &mut self,
        block: usize,
        output: ValueId,
        incoming: impl IntoIterator<Item = (usize, ValueId)>,
    ) {
        let target = self.ssa.blocks[block].id;
        let args = incoming
            .into_iter()
            .map(|(i, v)| {
                let pred = self.ssa.blocks[i].id;
                if !self.ssa.blocks[i].succs.contains(&target) {
                    self.ssa.blocks[i].succs.push(target);
                }
                if !self.ssa.blocks[block].preds.contains(&pred) {
                    self.ssa.blocks[block].preds.push(pred);
                }
                (pred, v)
            })
            .collect();
        self.ssa.blocks[block].phis.push(Phi { output, args });
    }

    fn phi(
        &mut self,
        block: usize,
        incoming: impl IntoIterator<Item = (usize, ValueId)>,
    ) -> ValueId {
        let output = self.value(Origin::Phi);
        self.define_phi(block, output, incoming);
        output
    }

    fn evidence(&self, root: ValueId, previous_call: Option<u64>) -> RegisterEvidence {
        SiteCtx::new(&self.ssa).register_evidence(
            &self.ssa,
            &self.abi,
            self.slot,
            [root],
            previous_call,
        )
    }
}

#[test]
fn repeated_phi_inputs_still_spend_the_edge_budget() {
    let mut f = Fixture::new(MAX_VISITS + 2);
    let entry = f.value(Origin::Entry);
    let first_beyond_the_budget = f.value(Origin::Op);
    let allowed = (0..MAX_VISITS - 1).map(|i| (i, entry));
    let exact = f.phi(MAX_VISITS, allowed.clone());
    let too_wide =
        f.phi(MAX_VISITS + 1, allowed.chain([(MAX_VISITS - 1, first_beyond_the_budget)]));

    let exact = f.evidence(exact, None);
    assert!(exact.entry && !exact.incomplete, "the root and 63 edges fit exactly");
    let too_wide = f.evidence(too_wide, None);
    assert!(too_wide.entry && too_wide.incomplete);
    assert!(!too_wide.placed, "the write after 63 duplicate edges was not visited");
}

#[test]
fn a_shared_phi_at_the_base_of_a_diamond_is_not_a_cycle() {
    let mut f = Fixture::new(6);
    let entry = f.value(Origin::Entry);
    let (leftover, _) = f.clobber(1);
    let shared = f.phi(2, [(0, entry), (1, leftover)]);
    let left = f.phi(3, [(2, shared)]);
    let right = f.phi(4, [(2, shared)]);
    let root = f.phi(5, [(3, left), (4, right)]);
    let got = f.evidence(root, None);
    assert!(got.entry && got.leftover && !got.placed && !got.incomplete);
}

#[test]
fn a_grounded_two_phi_loop_is_all_leftovers_in_either_edge_order() {
    for reverse in [false, true] {
        let mut f = Fixture::new(3);
        let (leftover, _) = f.clobber(0);
        let header = f.value(Origin::Phi);
        let back = f.phi(2, [(1, header)]);
        let mut inputs = [(0, leftover), (2, back)];
        if reverse {
            inputs.reverse();
        }
        f.define_phi(1, header, inputs);
        f.ssa.validate().expect("locally valid phi loop");
        let got = f.evidence(header, None);
        assert!(
            !got.incomplete && got.leftover && !got.entry && !got.placed,
            "a concrete call seed grounds both phis, independently of order: {reverse}"
        );
    }
}

#[test]
fn an_unguarded_two_phi_cycle_does_not_invent_register_evidence() {
    let mut f = Fixture::new(3);
    let header = f.value(Origin::Phi);
    let back = f.phi(2, [(1, header)]);
    f.define_phi(1, header, [(2, back)]);
    f.ssa.validate().expect("syntactically valid but ungrounded phi cycle");
    let got = f.evidence(header, None);
    assert!(got.incomplete && !got.leftover && !got.entry && !got.placed);
}

#[test]
fn an_external_call_seed_does_not_ground_a_separate_pure_phi_cycle() {
    for reverse in [false, true] {
        let mut f = Fixture::new(5);
        let (leftover, _) = f.clobber(0);
        let ungrounded = f.value(Origin::Phi);
        let pure_back = f.phi(2, [(1, ungrounded)]);
        f.define_phi(1, ungrounded, [(2, pure_back)]);

        let header = f.value(Origin::Phi);
        let back = f.phi(4, [(3, header)]);
        let mut inputs = [(0, leftover), (1, ungrounded), (4, back)];
        if reverse {
            inputs.reverse();
        }
        f.define_phi(3, header, inputs);
        f.ssa.validate().expect("two syntactically valid phi loops");
        let got = f.evidence(header, None);
        assert!(
            got.incomplete && got.leftover && !got.entry && !got.placed,
            "finding one call seed does not justify the unrelated cycle: {reverse}"
        );
    }
}

#[test]
fn a_grounded_phi_loop_keeps_entry_and_clobber_as_distinct_evidence() {
    let mut f = Fixture::new(4);
    let entry = f.value(Origin::Entry);
    let (leftover, _) = f.clobber(1);
    let header = f.value(Origin::Phi);
    let back = f.phi(3, [(2, header)]);
    f.define_phi(2, header, [(0, entry), (1, leftover), (3, back)]);
    f.ssa.validate().expect("entry and call seed a phi loop");
    let got = f.evidence(header, None);
    assert!(!got.incomplete && got.leftover && got.entry && !got.placed);
}

#[test]
fn r18_accepts_only_the_direct_immediately_preceding_result() {
    let mut f = Fixture::new(2);
    let (returned, at) = f.clobber(0);
    let nested = f.phi(1, [(0, returned)]);
    let direct = f.evidence(returned, Some(at));
    assert!(direct.placed && !direct.leftover && !direct.entry && !direct.incomplete);

    for (root, previous) in [(returned, Some(at + 1)), (nested, Some(at))] {
        let got = f.evidence(root, previous);
        assert!(got.leftover && !got.placed && !got.entry && !got.incomplete);
    }
}

#[test]
fn caller_entry_is_distinct_from_placement_and_from_a_clobber() {
    let mut f = Fixture::new(3);
    let entry = f.value(Origin::Entry);
    let (leftover, _) = f.clobber(1);
    let mixed = f.phi(2, [(0, entry), (1, leftover)]);

    let direct = f.evidence(entry, None);
    assert!(direct.entry && !direct.placed && !direct.leftover && !direct.incomplete);

    // The consumer must still know about its own parameter on the other
    // path; clobber evidence alone cannot erase the entry provenance.
    let got = f.evidence(mixed, None);
    assert!(got.entry && got.leftover && !got.placed && !got.incomplete);
}
