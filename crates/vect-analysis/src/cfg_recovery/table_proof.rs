//! Exhaustive CFG edges from an immutable, unsigned-guarded x86 table.
//! An owned prefix or a heuristic successor vector is not a certificate.

use super::{BTreeMap, Extent, Owner};
use crate::{CodeSource, discovery::read_pointer};
use vect_disasm::{Disassembler, Flow, Insn};
use vect_ir::{BlockId, Cfg, CfgBuilder, ImageHashMap};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Candidate {
    cmp: u64,
    guard: u64,
    fall: u64,
    jump: u64,
    // Both addresses are in image space; wrapping indexed operands do not
    // qualify. The selector map supplies byte-size slot indexes.
    table: u64,
    remap: u64,
    selectors: usize,
}

#[derive(Clone)]
pub(super) struct ExactTable {
    pub(super) targets: Vec<u64>,
    cmp: u64,
    guard: u64,
    fall: u64,
    jump: u64,
    end: u64,
    default: u64,
}

pub(super) fn recognize(
    code: &dyn CodeSource,
    dis: &Disassembler,
    insns: &BTreeMap<u64, Insn>,
    jump: u64,
) -> Option<Candidate> {
    if dis.bits() != 32 || insns.get(&jump)?.mem_ref.is_none() {
        return None;
    }
    let tail: Vec<_> = insns
        .range(..=jump)
        .rev()
        .take(vect_disasm::TABLE_GUARD_MAX_BETWEEN + 4)
        .map(|(&a, i)| Some((a, code.bytes_at(a, usize::from(i.len))?)))
        .collect::<Option<Vec<_>>>()?;
    let packed: Vec<_> = tail.iter().rev().map(|(a, b)| (*a, b.as_ref())).collect();
    (4..=packed.len()).find_map(|k| {
        let window = &packed[packed.len() - k..];
        let cmp = window.first()?.0;
        let p = dis.guarded_remapped_jump_table(window)?;
        Some(Candidate {
            cmp,
            guard: p.guard,
            fall: p.fall,
            jump,
            table: p.table,
            remap: p.selector_table,
            selectors: p.selectors,
        })
    })
}

impl Candidate {
    pub(super) fn read_exact(
        self,
        code: &dyn CodeSource,
        dis: &Disassembler,
        insns: &BTreeMap<u64, Insn>,
        owner: &Owner<'_>,
        extent: Extent<'_>,
    ) -> Option<ExactTable> {
        let end = insns.get(&self.jump)?.next_addr();
        if end > u64::from(u32::MAX) + 1 || !code.is_read_only(self.cmp, end.checked_sub(self.cmp)?)
        {
            return None;
        }
        let default = insns.get(&self.guard)?.target?;
        if extent.foreign(default, true) || !owner.owns_block(code, dis, default) {
            return None;
        }
        if !readonly_x86(code, self.remap, self.selectors as u64) {
            return None;
        }
        let mut selected = [false; 256];
        if let Some(bytes) =
            code.bytes_at(self.remap, self.selectors).filter(|b| b.len() == self.selectors)
        {
            for &slot in bytes.as_ref() {
                selected[usize::from(slot)] = true;
            }
        } else {
            // Paged code sources need not serve a page-spanning window.
            for i in 0..self.selectors as u64 {
                let [slot] = *code.bytes_at(self.remap.checked_add(i)?, 1)? else { return None };
                selected[usize::from(slot)] = true;
            }
        }
        let slots = selected.iter().rposition(|&selected| selected)? + 1;
        let span = slots as u64 * 4;
        if !readonly_x86(code, self.table, span) {
            return None;
        }
        let mut targets = Vec::new();
        for (i, chosen) in selected.into_iter().take(slots).enumerate() {
            if !chosen {
                continue;
            }
            let target = read_pointer(code, self.table.checked_add(i as u64 * 4)?, 4)?;
            if extent.foreign(target, false) || !owner.owns_block(code, dis, target) {
                return None;
            }
            targets.push(target);
        }
        targets.sort_unstable();
        targets.dedup();
        Some(ExactTable {
            targets,
            cmp: self.cmp,
            guard: self.guard,
            fall: self.fall,
            jump: self.jump,
            end,
            default,
        })
    }
}

fn readonly_x86(code: &dyn CodeSource, start: u64, size: u64) -> bool {
    size != 0
        && start.checked_add(size).is_some_and(|end| end <= u64::from(u32::MAX) + 1)
        && code.is_read_only(start, size)
}

/// Keep every heuristic edge unless the exact reader and the *final* graph
/// agree that there is no entry after CMP except JA's own fallthrough.
/// A separate indirect jump without an exact table cannot rule out a
/// transfer into the protected sequence. Certify the closed set together.
pub(super) fn certify<'a>(
    cfg: Cfg,
    insns: &BTreeMap<u64, Insn>,
    tables: impl Iterator<Item = &'a ExactTable>,
    entry: u64,
) -> Cfg {
    let proofs: Vec<_> = tables.collect();
    if proofs.is_empty()
        || insns.values().filter(|i| i.flow == Flow::IndirectJump).count() != proofs.len()
    {
        return cfg;
    }
    let starts: ImageHashMap<_, _> = cfg.blocks().map(|(id, b)| (b.start, id)).collect();
    let mut incoming = BTreeMap::<u64, Vec<BlockId>>::new();
    for (from, block) in cfg.blocks() {
        for &to in &block.succs {
            incoming.entry(cfg.block(to).start).or_default().push(from);
        }
    }
    // Include raw direct transfers even if a target lies inside another
    // decoded instruction and could not become a CFG leader.
    let mut transfers: Vec<_> = insns
        .values()
        .filter_map(|i| {
            matches!(i.flow, Flow::Jump | Flow::CondJump | Flow::Call).then_some(i.target).flatten()
        })
        .chain(proofs.iter().flat_map(|p| p.targets.iter().copied()))
        .collect();
    transfers.sort_unstable();
    let mut overrides = ImageHashMap::default();
    for p in proofs {
        let protected = p.cmp + 1..p.end;
        if protected.contains(&entry)
            || transfers
                .get(transfers.partition_point(|&t| t <= p.cmp))
                .is_some_and(|t| protected.contains(t))
        {
            return cfg;
        }
        let (Some(guard), Some(&body), Some(&default)) =
            (cfg.block_at(p.guard), starts.get(&p.fall), starts.get(&p.default))
        else {
            return cfg;
        };
        if cfg.block_at(p.cmp) != Some(guard)
            || cfg.block(guard).end != p.fall
            || cfg.block_at(p.jump) != Some(body)
            || cfg.block(guard).succs.len() != 2
            || !cfg.block(guard).succs.contains(&default)
            || !cfg.block(guard).succs.contains(&body)
            || incoming
                .range(protected)
                .any(|(&to, from)| to != p.fall || from.as_slice() != [guard])
        {
            return cfg;
        }
        let Some(targets) =
            p.targets.iter().map(|addr| starts.get(addr).copied()).collect::<Option<Vec<_>>>()
        else {
            return cfg;
        };
        // Verify this was the native indirect jump that ended this block.
        if !insns
            .get(&p.jump)
            .is_some_and(|i| i.flow == Flow::IndirectJump && i.next_addr() == cfg.block(body).end)
        {
            return cfg;
        }
        overrides.insert(body, (p, targets));
    }
    let expected = overrides.len();
    let mut builder = CfgBuilder::new(entry);
    for (_, b) in cfg.blocks() {
        builder.add_block(b.start, b.end);
    }
    // Iterate in block order, never in hash order.
    for (id, b) in cfg.blocks() {
        if let Some((p, targets)) = overrides.remove(&id) {
            for t in targets {
                builder.add_edge(id, t);
            }
            builder.mark_complete_indirect(p.jump, p.targets.clone());
        } else {
            for &t in &b.succs {
                builder.add_edge(id, t);
            }
        }
    }
    let rebuilt = builder.build();
    // The builder rejects ambiguous block ownership independently of
    // block_at's deterministic display choice. Never keep pruned edges
    // if any proposed certificate was dropped.
    if rebuilt.complete_indirects().len() != expected {
        return cfg;
    }
    reachable_only(rebuilt, entry)
}

/// Guessed-but-never-selected slots may have queued entire bodies. Once
/// their only incoming edge is disproved, do not let their unreachable
/// returns or stack accesses contribute to a whole-function analysis.
fn reachable_only(cfg: Cfg, entry: u64) -> Cfg {
    let Some(start) = cfg.entry() else { return cfg };
    let mut reachable = vec![false; cfg.len()];
    let mut todo = vec![start];
    while let Some(id) = todo.pop() {
        if !std::mem::replace(&mut reachable[id.index()], true) {
            todo.extend_from_slice(&cfg.block(id).succs);
        }
    }
    if reachable.iter().all(|&yes| yes) {
        return cfg;
    }
    let mut builder = CfgBuilder::new(entry);
    let mut ids = vec![None; cfg.len()];
    for (id, b) in cfg.blocks().filter(|(id, _)| reachable[id.index()]) {
        ids[id.index()] = Some(builder.add_block(b.start, b.end));
    }
    for (id, b) in cfg.blocks() {
        if let Some(from) = ids[id.index()] {
            for to in b.succs.iter().filter_map(|id| ids[id.index()]) {
                builder.add_edge(from, to);
            }
        }
    }
    for cert in cfg.complete_indirects() {
        if cfg.block_at(cert.at).is_some_and(|id| reachable[id.index()]) {
            builder.mark_complete_indirect(cert.at, cert.targets.clone());
        }
    }
    builder.build()
}
