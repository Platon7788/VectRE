//! What a function does with the incoming value of a return slot (`rax` /
//! `eax`, `edx`, `xmm0`) — the dependencies [`RetDeps`] behind
//! [`LocalSummary::outputs`] and [`super::Summary::ignores`] (review
//! 0631c4c0 #1/#2).
//!
//! # The claim
//!
//! A slot is an **output** when the value the function hands back in it
//! never depends on the value it received there: nobody reads the incoming
//! value — no operation of the function, no callee it reaches — and no exit
//! hands it back. That is a must-write proven per exit path, never assumed
//! from missing data: a memory round trip (`mov [rsp+8], rax; ..; mov rax,
//! [rsp+8]`, `push rax; ..; pop rax`) stores the incoming value, a read;
//! a φ of an own write and a call's result asks the callee; an exit through
//! a tail asks the target. A slot is **ignored** when nobody reads the
//! incoming value, though an exit may hand it back unchanged.
//!
//! # Carriers
//!
//! The incoming value is followed forward through the operations that
//! move it unchanged within the slot — `Copy`, φ, on x86 the slot rebuild
//! (`Piece(SubPiece(old, 4), new)` carries `new`) and the cut `SubPiece(x,
//! 0)` of the register's width, each into a version of the slot or a value
//! with no machine name —, and through a call it reaches: the callee may
//! hand it back (its result is a carrier too). Anything else taking a
//! carrier is a **read** — a store (the round trip), a move into another
//! register (calls take no SSA inputs, so a callee reading `rcx` after
//! `mov rcx, rax` is seen nowhere else: review 850a2460 #1), arithmetic, a
//! compare, a jump through it —, except the slot's bookkeeping (`SubPiece(x, 4)` of a
//! 32-bit register's eight-byte slot) and an operation absorbing it (`x &
//! 0`, `x | -1`, `x * 0`).
//!
//! # What the summary records
//!
//! [`RetDeps::read`]: a carrier of the incoming value itself (not behind a
//! call) is read. [`RetDeps::kept`]: one reaches a `Return` (or no version
//! of the slot is known there). [`RetDeps::sites`]: every call, tail and
//! indirect jump out a carrier reaches, with whether the call's result —
//! the incoming value if the callee keeps it — is read ([`RetSite::used`])
//! or reaches a `Return` ([`RetSite::exits`]; a tail's always does), and
//! what reaches it: the incoming value itself ([`RetSite::from_entry`]) or
//! the results of other sites ([`RetSite::via`]). The composition
//! ([`super::compose()`]) asks the callee of each site the incoming value
//! may reach — directly, or behind a callee not defining the slot: it
//! defines the slot (its `outputs`) — the value behind is gone; or it
//! ignores it and the result is neither read nor (for an output) handed
//! back. An unknown callee may read or keep anything: no proof.

use vect_ir::Space;

use super::summary::{RetDeps, RetSite, SITES_MAX};
use super::*;

/// A user of a value: an operation's input (block, operation, input) or a
/// φ (its output).
#[derive(Clone, Copy)]
enum Use {
    Op(usize, usize, usize),
    Phi(ValueId),
}

/// The function as the carriers walk it.
pub(super) struct RetWalk<'a> {
    ssa: &'a SsaFunc,
    abi: &'a Abi,
    calls: &'a ImageHashMap<u64, Vec<ValueId>>,
    entries: &'a ImageHashMap<Varnode, ValueId>,
    uses: Vec<SmallVec<[Use; 2]>>,
    /// The calls, tails and indirect jumps out: (block, operation).
    sites: Vec<(usize, usize)>,
    /// The `Return`s: (block, operation).
    returns: Vec<(usize, usize)>,
}

impl<'a> RetWalk<'a> {
    /// `exits`: the exit points of the summary (block, operation, leaves).
    pub(super) fn new(
        ssa: &'a SsaFunc,
        abi: &'a Abi,
        calls: &'a ImageHashMap<u64, Vec<ValueId>>,
        entries: &'a ImageHashMap<Varnode, ValueId>,
        exits: &[(usize, usize, bool)],
    ) -> RetWalk<'a> {
        let mut uses: Vec<SmallVec<[Use; 2]>> = vec![SmallVec::new(); ssa.values.len()];
        let mut sites = Vec::new();
        for (bi, b) in ssa.blocks.iter().enumerate() {
            for p in &b.phis {
                for &(_, a) in &p.args {
                    uses[a.index()].push(Use::Phi(p.output));
                }
            }
            for (oi, op) in b.ops.iter().enumerate() {
                for (n, input) in op.inputs.iter().enumerate() {
                    if let Operand::Value(v) = *input {
                        uses[v.index()].push(Use::Op(bi, oi, n));
                    }
                }
                if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                    sites.push((bi, oi));
                }
            }
        }
        sites.extend(exits.iter().filter(|e| e.2).map(|&(b, i, _)| (b, i)));
        let returns = exits.iter().filter(|e| !e.2).map(|&(b, i, _)| (b, i)).collect();
        RetWalk { ssa, abi, calls, entries, uses, sites, returns }
    }

    /// [`RetDeps`] of the return slot `r`.
    pub(super) fn deps(&self, r: Varnode, meter: &mut Meter) -> Result<RetDeps, Exhausted> {
        let ssa = self.ssa;
        let mut d =
            RetDeps { reg: r, read: false, kept: false, sites: Vec::new(), overflow: false };
        let start: Vec<ValueId> = self.entries.get(&r).copied().into_iter().collect();
        let entry = self.carry(&start, r, meter)?;
        d.read = entry.read;
        // A `Return` with no version of the slot known hands the entry value
        // back as surely as one with it.
        for &(b, i) in &self.returns {
            let versions = reaching(ssa, self.calls, self.entries, b, i, r);
            if versions.is_empty() || versions.iter().any(|v| entry.set.contains(v)) {
                d.kept = true;
            }
        }
        // Every site a carrier reaches — of the entry value, or of a reached
        // call's result (the callee may keep the slot) —, by a worklist over
        // the versions of the slot at each site; per site, which of the two
        // reach it. Past [`SITES_MAX`] sites reached, nothing is proven of
        // the slot: a function with more calls in all still proves an output
        // its incoming value reaches few of (review 850a2460 #4).
        let versions: Vec<SmallVec<[ValueId; 2]>> = self
            .sites
            .iter()
            .map(|&(b, i)| reaching(ssa, self.calls, self.entries, b, i, r))
            .collect();
        // The sites by a version of the slot there.
        let mut at_version: ImageHashMap<ValueId, Vec<usize>> = ImageHashMap::default();
        for (k, vs) in versions.iter().enumerate() {
            for &v in vs {
                at_version.entry(v).or_default().push(k);
            }
        }
        let reached_by = |set: &ImageHashSet<ValueId>, out: &mut Vec<usize>| {
            for v in set {
                out.extend(at_version.get(v).into_iter().flatten().copied());
            }
        };
        // No version known at a site: the entry value may be there.
        let mut work: Vec<usize> =
            (0..self.sites.len()).filter(|&k| versions[k].is_empty()).collect();
        reached_by(&entry.set, &mut work);
        let mut behind: Vec<Option<ImageHashSet<ValueId>>> = vec![None; self.sites.len()];
        let mut reached: Vec<usize> = Vec::new();
        while let Some(k) = work.pop() {
            meter.spend_ops(1)?;
            if behind[k].is_some() {
                continue;
            }
            reached.push(k);
            if reached.len() > SITES_MAX {
                d.overflow = true;
                d.sites.clear();
                return Ok(d);
            }
            let (b, i) = self.sites[k];
            let op = &ssa.blocks[b].ops[i];
            let call = matches!(op.code, OpCode::Call | OpCode::CallInd);
            let result: Vec<ValueId> = if call {
                self.calls
                    .get(&op.addr)
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|&v| ssa.values[v.index()].location == Location::Slot(r))
                    .collect()
            } else {
                Vec::new()
            };
            let carried = self.carry(&result, r, meter)?;
            let exits = !call
                || self.returns.iter().any(|&(rb, ri)| {
                    reaching(ssa, self.calls, self.entries, rb, ri, r)
                        .iter()
                        .any(|v| carried.set.contains(v))
                });
            d.sites.push(RetSite {
                at: op.addr,
                used: carried.read,
                exits,
                from_entry: false,
                via: Vec::new(),
            });
            reached_by(&carried.set, &mut work);
            behind[k] = Some(carried.set);
        }
        // Who reaches each reached site, now that every carrier is known:
        // the sites whose results are among its versions.
        let mut from: ImageHashMap<ValueId, Vec<u64>> = ImageHashMap::default();
        for (j, set) in behind.iter().enumerate() {
            let Some(set) = set else { continue };
            let (jb, ji) = self.sites[j];
            for &v in set {
                from.entry(v).or_default().push(ssa.blocks[jb].ops[ji].addr);
            }
        }
        for (n, &k) in reached.iter().enumerate() {
            let site = &mut d.sites[n];
            site.from_entry =
                versions[k].is_empty() || versions[k].iter().any(|v| entry.set.contains(v));
            for v in &versions[k] {
                site.via.extend(from.get(v).into_iter().flatten().copied());
            }
        }
        d.sites.sort_unstable_by_key(|s| s.at);
        d.sites.dedup_by(|a, b| {
            if a.at == b.at {
                b.used |= a.used;
                b.exits |= a.exits;
                b.from_entry |= a.from_entry;
                b.via.append(&mut a.via);
                true
            } else {
                false
            }
        });
        for s in &mut d.sites {
            s.via.sort_unstable();
            s.via.dedup();
        }
        Ok(d)
    }

    /// The values carrying `start` unchanged (the module's rule) and whether
    /// any of them is read.
    fn carry(
        &self,
        start: &[ValueId],
        r: Varnode,
        meter: &mut Meter,
    ) -> Result<Carried, Exhausted> {
        let ssa = self.ssa;
        let narrow = self.abi.bits == 32 && r.offset < 128;
        let mut out = Carried::default();
        let mut work: Vec<ValueId> = start.to_vec();
        while let Some(v) = work.pop() {
            if !out.set.insert(v) {
                continue;
            }
            for &u in &self.uses[v.index()] {
                meter.spend_ops(1)?;
                let (b, i, n) = match u {
                    Use::Phi(o) => {
                        work.push(o);
                        continue;
                    }
                    Use::Op(b, i, n) => (b, i, n),
                };
                let op = &ssa.blocks[b].ops[i];
                let cut0 = matches!(op.inputs.get(1), Some(Operand::Const { value: 0, .. }));
                let moves = match op.code {
                    OpCode::Copy => true,
                    OpCode::Piece => narrow && n == 1,
                    OpCode::SubPiece => {
                        narrow
                            && n == 0
                            && cut0
                            && op.output.is_some_and(|o| ssa.values[o.index()].size == self.abi.ptr)
                    }
                    _ => false,
                };
                // A move into another register is a read: the value leaves
                // the slot, and nothing follows it there — a callee may take
                // it (`mov rcx, rax; call g`, `g`: `mov rax, rcx; ret`).
                if moves && op.output.is_some_and(|o| self.stays(o, r)) {
                    work.extend(op.output);
                    continue;
                }
                let bookkeeping = slot_of(ssa, v)
                    .is_some_and(|slot| reads_above_the_register(self.abi, slot, op, n));
                if !bookkeeping && !absorbs(ssa, op) {
                    out.read = true;
                }
            }
        }
        Ok(out)
    }

    /// Whether a value moved into `o` stays where [`Self::carry`] follows
    /// it: a version of the slot `r`, or a value with no machine name (a
    /// lifter temporary, an SSA scratch) that only operations here take.
    fn stays(&self, o: ValueId, r: Varnode) -> bool {
        match self.ssa.values[o.index()].location {
            Location::Slot(s) => s == r || s.space == Space::Temp,
            Location::Scratch => true,
        }
    }
}

/// [`RetWalk::carry`]'s answer.
#[derive(Default)]
struct Carried {
    set: ImageHashSet<ValueId>,
    read: bool,
}

/// Whether the operation's value is a constant whatever its other operand:
/// `x & 0`, `x | -1`, `x * 0`.
fn absorbs(ssa: &SsaFunc, op: &SsaOp) -> bool {
    let Some(out) = op.output else { return false };
    let s = ssa.values[out.index()].size;
    let mask = if s >= 8 { u64::MAX } else { (1u64 << (u32::from(s) * 8)) - 1 };
    op.inputs.iter().any(|i| match (*i, op.code) {
        (Operand::Const { value, .. }, OpCode::IntOr) => value & mask == mask,
        (Operand::Const { value, .. }, OpCode::IntAnd | OpCode::IntMult) => value & mask == 0,
        _ => false,
    })
}
