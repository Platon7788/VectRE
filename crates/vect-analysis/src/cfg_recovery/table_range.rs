//! Guarded table bounds without instruction-set knowledge in CFG recovery.
use crate::CodeSource;
use vect_ir::ImageHashMap;

use super::table_proof::{Candidate, ExactTable};

pub(super) struct CachedTargets {
    pub in_block: usize,
    pub image_base: Option<u64>,
    pub guard_generation: Option<usize>,
    pub hints: Vec<u64>,
    pub candidate: Option<Candidate>,
    /// Also visit the selected slots of candidate tables. They are not yet
    /// CFG edges: certification must validate the final native graph first.
    pub discovery: Vec<u64>,
    pub proof: Option<ExactTable>,
}

impl CachedTargets {
    pub(super) fn discovery(&self) -> &[u64] {
        if self.proof.is_some() { &self.discovery } else { &self.hints }
    }
}
pub(super) type TableCache = ImageHashMap<u64, CachedTargets>;
use std::collections::BTreeMap;
use vect_disasm::{Disassembler, Flow, Insn};

pub(super) fn guard(
    code: &dyn CodeSource,
    dis: &Disassembler,
    insns: &BTreeMap<u64, Insn>,
    jump: u64,
) -> Option<vect_disasm::GuardedTable> {
    // cmp, ja, up to MAX_BETWEEN scheduled instructions, a load, the jump.
    let tail: Vec<_> = insns
        .range(..=jump)
        .rev()
        .take(vect_disasm::TABLE_GUARD_MAX_BETWEEN + 4)
        .map(|(&a, i)| Some((a, code.bytes_at(a, usize::from(i.len))?)))
        .collect::<Option<Vec<_>>>()?;
    let packed: Vec<_> = tail.iter().rev().map(|(a, b)| (*a, b.as_ref())).collect();
    // The shortest window starting at a guard.
    (3..=packed.len()).find_map(|k| dis.guarded_jump_table(&packed[packed.len() - k..]))
}

pub(super) fn guarded_slots(
    code: &dyn CodeSource,
    dis: &Disassembler,
    insns: &BTreeMap<u64, Insn>,
    entry: u64,
    jump: u64,
    table: u64,
) -> Option<usize> {
    let range = guard(code, dis, insns, jump)?;
    if range.table != table || (range.fall..=jump).contains(&entry) {
        return None;
    }
    // A branch from outside the guard may enter with an unconstrained selector.
    if insns.values().any(|i| {
        matches!(i.flow, Flow::Jump | Flow::CondJump)
            && i.addr != range.guard
            && i.target.is_some_and(|t| (range.fall..=jump).contains(&t))
    }) {
        return None;
    }
    // Another recovered table can enter this path too. An unresolved
    // register jump gives no exclusion proof, so retain conservative targets.
    for i in insns.values().filter(|i| i.flow == Flow::IndirectJump && i.addr != jump) {
        let mem = i.mem_ref?;
        if crate::discovery::table_entries(code, (dis.bits() / 8) as usize, mem, |v| v)
            .take_while(|&target| code.is_executable(target))
            .any(|target| (range.fall..=jump).contains(&target))
        {
            return None;
        }
    }
    Some(range.slots)
}
