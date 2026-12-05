//! Which neighbour exports never return, read while the folder's snapshot
//! lives (beside [`super::neighbour_stubs`]).
//!
//! Two kinds of evidence, nothing else:
//! - **a known name** ([`vect_analysis::is_noreturn_import`]): the short list
//!   of what the SDK and the CRT declare as never returning (`exit`,
//!   `ExitProcess`, `_CxxThrowException`, `std::_X…`) — an exact name, not a
//!   word in it: `appRequestExit` and `?Exit@FMemStack@@QAEXXZ` return. The
//!   body must not contradict it: a path from its entry to a return that
//!   makes no call at all refuses the name (an `exit` of a game module that
//!   only returns);
//! - **the body**: every path of an export the image's code or a stub
//!   reaches ends in a call of what never returns — a known name, directly
//!   or through the module's own import cell (read as the process held it),
//!   or another body proven so — by the least fixed point the image's own
//!   functions get ([`vect_analysis::solve_noreturn`]). What is unseen counts
//!   as a return: an indirect jump, a body cut by the bounds, a frame with an
//!   exception handler (`catch` returns).
//!
//! Bounded: at most [`MAX_NODES`] bodies, each within the executable section
//! holding it and [`MAX_POLLS`] polls of its descent.

use std::cell::Cell;

use rdex::facts::MemoryTrait;
use vect_analysis::{CallExits, ExitSummary, SummaryOf, direct_callee, slot_of};
use vect_disasm::{Disassembler, Flow, Insn};

use super::neighbour_stubs::Code;

/// Bodies read: the reached exports and the functions they call.
pub const MAX_NODES: usize = 4096;
/// Polls of one body's descent (one every few thousand instructions).
const MAX_POLLS: u32 = 64;

/// The calls that never return for a body's summary: of an export in
/// `known`, directly or through a cell holding its address.
struct Known<'a> {
    memory: &'a dyn MemoryTrait,
    width: usize,
    /// Ascending.
    known: &'a [u64],
}

impl Known<'_> {
    fn is(&self, at: u64) -> bool {
        self.known.binary_search(&at).is_ok()
    }
}

impl CallExits for Known<'_> {
    fn never_returns(&self, insn: &Insn) -> bool {
        match insn.flow {
            Flow::Call => direct_callee(insn).is_some_and(|t| self.is(t)),
            Flow::IndirectCall | Flow::IndirectJump => slot_of(insn).is_some_and(|cell| {
                let mut v = [0u8; 8];
                self.memory.read(cell, &mut v[..self.width]).is_ok()
                    && self.is(u64::from_le_bytes(v))
            }),
            _ => false,
        }
    }
}

/// What reads the bodies.
pub(super) struct Bodies<'a> {
    /// The modules' code as mapped.
    pub memory: &'a dyn MemoryTrait,
    /// The process's memory: import cells as the loader filled them.
    pub cells: &'a dyn MemoryTrait,
    /// The executable sections of every neighbour.
    pub code: &'a [(u64, u64)],
    pub bits: u32,
}

impl Bodies<'_> {
    /// The summary of the body at `entry` with the calls of `known` cut;
    /// `None` outside the executable sections or past the bound.
    fn summary(&self, dis: &Disassembler, entry: u64, known: &[u64]) -> Option<ExitSummary> {
        let &(_, end) = self.code.iter().find(|&&(lo, hi)| lo <= entry && entry < hi)?;
        let src = Code { memory: self.memory, code: self.code };
        let exits = Known { memory: self.cells, width: if self.bits == 64 { 8 } else { 4 }, known };
        let polls = Cell::new(0u32);
        let stop = || {
            polls.set(polls.get() + 1);
            polls.get() > MAX_POLLS
        };
        vect_analysis::summarize_in(
            &src,
            dis,
            entry,
            vect_analysis::Extent::up_to(Some(end)),
            &exits,
            &stop,
        )
    }

    fn in_code(&self, at: u64) -> bool {
        self.code.iter().any(|&(lo, hi)| lo <= at && at < hi)
    }

    /// The exports among `named` (ascending: those with a known name) and
    /// `reached` (ascending) that never return, ascending.
    pub(super) fn never_return(&self, named: &[u64], reached: &[u64]) -> Vec<u64> {
        let Ok(dis) = Disassembler::new(self.bits) else { return Vec::new() };
        // A known name stands unless its body returns without a call; one
        // refused may be what another one jumps to, so again until stable.
        let mut known: Vec<u64> = named.to_vec();
        loop {
            let kept: Vec<u64> = known
                .iter()
                .copied()
                .filter(|&e| self.summary(&dis, e, &known).is_none_or(|s| !s.returns(&|_| true)))
                .collect();
            if kept.len() == known.len() {
                break;
            }
            known = kept;
        }
        let mut nodes: Vec<u64> = Vec::new();
        let mut summaries: Vec<ExitSummary> = Vec::new();
        let mut queue: Vec<u64> =
            reached.iter().rev().copied().filter(|a| known.binary_search(a).is_err()).collect();
        let mut seen: std::collections::HashSet<u64> = queue.iter().copied().collect();
        while let Some(entry) = queue.pop() {
            if nodes.len() == MAX_NODES {
                break;
            }
            // Cut by the bound or outside the code: no summary — a return.
            let summary = self.summary(&dis, entry, &known).unwrap_or_default();
            for &t in summary.callees() {
                if self.in_code(t) && known.binary_search(&t).is_err() && seen.insert(t) {
                    queue.push(t);
                }
            }
            nodes.push(entry);
            summaries.push(summary);
        }
        let empty = ExitSummary::default();
        let mut items: Vec<SummaryOf<'_>> = nodes
            .iter()
            .zip(&summaries)
            .map(|(&entry, summary)| SummaryOf {
                entry,
                summary,
                handler: false,
                known_noreturn: false,
            })
            .collect();
        items.extend(known.iter().map(|&entry| SummaryOf {
            entry,
            summary: &empty,
            handler: false,
            known_noreturn: true,
        }));
        let mut out: Vec<u64> = vect_analysis::solve_noreturn(&items)
            .into_iter()
            .filter(|a| reached.binary_search(a).is_ok() || known.binary_search(a).is_ok())
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}
