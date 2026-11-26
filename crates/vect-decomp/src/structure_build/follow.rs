//! Where an edge really goes: past empty blocks that only jump on
//! (`is_skippable`), each block's end of its chain ([`follow()`]), and the
//! live successors through them ([`live_succs`]). [`Ends`] memoises the
//! ends for a whole pass: a chain of `n` such blocks each jumping to the
//! next (`jmp L_n`, `L_i: jmp L_(i-1)`) was walked from every block — `n²`
//! (50 000 blocks: a minute in [`super::Overlay::new`]).
use super::*;

pub(super) fn is_skippable(high: &HighFunc, id: BlockId) -> bool {
    let Some(b) = high.block(id) else {
        return false;
    };
    if has_non_terminal(b) {
        return false;
    }
    match terminator(b) {
        Some(Stmt::Branch { cond: None, taken, leave: None, .. }) if *taken != id => true,
        Some(Stmt::Branch { cond: Some(c), taken, fall, leave: None, .. }) => {
            match const_value(high, *c) {
                Some(0) => fall.is_some_and(|f| f != id),
                Some(_) => *taken != id,
                None => false,
            }
        }
        _ => false,
    }
}

pub(super) fn uncond_target(high: &HighFunc, id: BlockId) -> Option<BlockId> {
    let b = high.block(id)?;
    match terminator(b) {
        Some(Stmt::Branch { cond: None, taken, leave: None, .. }) => Some(*taken),
        Some(Stmt::Branch { cond: Some(c), taken, fall, leave: None, .. }) => {
            match const_value(high, *c) {
                Some(0) => *fall,
                Some(_) => Some(*taken),
                None => None,
            }
        }
        _ => None,
    }
}

pub(super) fn follow(high: &HighFunc, mut id: BlockId) -> BlockId {
    let mut seen = FxHashSet::default();
    while is_skippable(high, id) && seen.insert(id) {
        match uncond_target(high, id) {
            Some(t) if t != id => id = t,
            _ => break,
        }
    }
    id
}

pub(super) fn live_succs(high: &HighFunc, id: BlockId) -> Vec<BlockId> {
    live_succs_by(high, id, |t| follow(high, t))
}

/// [`live_succs`] with the end of each target's chain from `end`.
pub(super) fn live_succs_by(
    high: &HighFunc,
    id: BlockId,
    mut end: impl FnMut(BlockId) -> BlockId,
) -> Vec<BlockId> {
    let Some(b) = high.block(id) else {
        return Vec::new();
    };
    let raw = match terminator(b) {
        Some(Stmt::Branch { cond: Some(c), taken, fall, leave: None, .. }) => {
            if let Some(v) = const_value(high, *c) {
                if v != 0 { vec![*taken] } else { fall.iter().copied().collect() }
            } else {
                let mut s = vec![*taken];
                if let Some(f) = *fall
                    && f != *taken
                {
                    s.push(f);
                }
                s
            }
        }
        Some(Stmt::Branch { cond: None, taken, leave: None, .. }) => vec![*taken],
        Some(Stmt::Branch { leave: Some(_), .. }) => Vec::new(),
        _ => b.succs.clone(),
    };
    let mut out = Vec::new();
    for t in raw {
        let t = end(t);
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// [`follow()`] of every block asked, each chain walked once: a block that
/// is no cycle's has its successor's end; a block on a cycle of such blocks
/// is its own end (the first block [`follow()`] meets again from it).
#[derive(Default)]
pub(super) struct Ends {
    done: FxHashMap<BlockId, BlockId>,
}

impl Ends {
    pub(super) fn end(&mut self, high: &HighFunc, from: BlockId) -> BlockId {
        let mut path: Vec<BlockId> = Vec::new();
        let mut on_path: FxHashMap<BlockId, usize> = FxHashMap::default();
        let mut id = from;
        let end = loop {
            if let Some(&e) = self.done.get(&id) {
                break e;
            }
            if let Some(&i) = on_path.get(&id) {
                // A cycle from `path[i]`: each of its blocks is its own end.
                for &c in &path[i..] {
                    self.done.insert(c, c);
                }
                path.truncate(i);
                break id;
            }
            let next = if is_skippable(high, id) { uncond_target(high, id) } else { None };
            match next {
                Some(t) if t != id => {
                    on_path.insert(id, path.len());
                    path.push(id);
                    id = t;
                }
                _ => {
                    self.done.insert(id, id);
                    break id;
                }
            }
        };
        for b in path {
            self.done.insert(b, end);
        }
        debug_assert_eq!(self.done.get(&from).copied().unwrap_or(end), follow(high, from));
        end
    }
}
