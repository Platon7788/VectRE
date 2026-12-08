//! The dataflow driver of the state proof: blocks in reverse postorder,
//! joins, and what each block's end does with the record.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{FlowControl, Instruction, InstructionInfoFactory};
use rdex::facts::{RecordAt, X86CxxFrame};
use vect_image::Image;
use vect_ir::{BlockId, Cfg};

use super::machine::{Machine, Phase, State};
use super::{
    Ctx, EhRefusal, EhStates, Env, Found, Proof, RecordDisjoint, RecordPlace, ThrowPoints,
    bookkeeping, step,
};

/// Instructions one proof decodes at most.
const MAX_INSTRUCTIONS: usize = 1 << 16;

/// Prove the EH states of the function with CFG `cfg` and frame facts
/// `frame` ([`EhStates`]), or name why not.
pub(in crate::exception_query) fn prove(
    image: &Image,
    cfg: &Cfg,
    frame: &X86CxxFrame,
    env: &Env<'_>,
) -> Proof<EhStates> {
    let handler_va = image.base() + u64::from(frame.handler_rva);
    let entry = cfg.entry().ok_or(EhRefusal::NeverRegistered)?;
    let place = match &frame.prolog.record {
        RecordAt::Known(p) if *p == RecordPlace::starting_at(p.base, p.next_disp) => *p,
        RecordAt::Known(_) => return Err(EhRefusal::LayoutMismatch { pc: cfg.block(entry).start }),
        RecordAt::Unknown { reason, .. } => {
            return Err(EhRefusal::RecordPlaceUnknown { reason: *reason });
        }
        _ => return Err(EhRefusal::LayoutMismatch { pc: cfg.block(entry).start }),
    };
    let ctx = Ctx { image, frame, env, place, form: frame.prolog.form, handler_va };
    let code = decode_blocks(image, cfg)?;
    let order = reverse_postorder(cfg, entry);
    let mut found = Found::default();
    let mut info = InstructionInfoFactory::new();
    let mut ins: Vec<Option<Machine>> = vec![None; cfg.len()];
    ins[entry.index()] = Some(Machine::entry());
    // Pending blocks by their reverse-postorder rank: a join is processed
    // after every forward predecessor reached it.
    let mut work: BTreeSet<usize> = BTreeSet::from([order[entry.index()]]);
    let by_rank: BTreeMap<usize, BlockId> =
        cfg.blocks().map(|(id, _)| (order[id.index()], id)).collect();
    while let Some(rank) = work.pop_first() {
        let id = by_rank[&rank];
        let Some(mut m) = ins[id.index()].clone() else { continue };
        let codes = &code[id.index()];
        for i in codes {
            step::step(&ctx, &mut found, &mut info, &mut m, i)?;
        }
        block_end(&ctx, cfg, id, codes, &m)?;
        for &s in &cfg.block(id).succs {
            let start = cfg.block(s).start;
            if codes.last().is_some_and(|i| i.ip() == start && step::repeated(i)) {
                // The CFG's self-edge of a `rep` string operation: the step
                // already covered every repetition.
                continue;
            }
            let next = match &ins[s.index()] {
                None => m.clone(),
                Some(old) => old.join(&m, start)?,
            };
            if ins[s.index()].as_ref() != Some(&next) {
                ins[s.index()] = Some(next);
                work.insert(order[s.index()]);
            }
        }
    }
    let record = found.record.ok_or(EhRefusal::NeverRegistered)?;
    let form = found.form.ok_or(EhRefusal::NeverRegistered)?;
    // The fixpoint's states: one more pass records them per instruction.
    let mut states = EhStates {
        place: ctx.place,
        record,
        form,
        throw_points: ThrowPoints::EveryInstruction,
        state_at: BTreeMap::new(),
        calls: BTreeMap::new(),
        registrations: BTreeSet::new(),
        unregistrations: BTreeSet::new(),
        noreturn_exits: BTreeSet::new(),
        stack_low: None,
        bookkeeping: Ok(Vec::new()),
        disjoint: BTreeMap::new(),
        escapes: BTreeSet::new(),
        merged: BTreeSet::new(),
    };
    // The lowest `ESP` known while registered.
    let mut low: Option<i32> = None;
    let mut again = Found { record: Some(record), form: Some(form), ..Found::default() };
    for (id, _) in cfg.blocks() {
        let Some(mut m) = ins[id.index()].clone() else { continue };
        for i in &code[id.index()] {
            if let Phase::Registered(state) = m.phase {
                if let Some(sp) = m.esp() {
                    low = Some(low.map_or(sp, |l| l.min(sp)));
                }
                let State::Known(state) = state else {
                    // No throw point runs here (`State`): the step refuses a call.
                    states.merged.insert(i.ip());
                    step::step(&ctx, &mut again, &mut info, &mut m, i)?;
                    continue;
                };
                states.state_at.insert(i.ip(), state);
                if is_call(i) {
                    states.calls.insert(i.ip(), state);
                    if (env.noreturn)(i.ip()) {
                        states.noreturn_exits.insert(i.ip());
                    }
                }
            }
            step::step(&ctx, &mut again, &mut info, &mut m, i)?;
        }
    }
    // An aligning probe's frame is the function's too, `ESP` unknown after it.
    if let Some(floor) = again.trace.probe_floor {
        low = Some(low.map_or(floor, |l| l.min(floor)));
    }
    states.stack_low = low;
    states.bookkeeping = bookkeeping::of(
        &again.trace,
        form,
        record,
        bookkeeping::state_offset(&ctx.place),
        &again.registrations,
        &again.unregistrations,
    );
    states.disjoint = std::mem::take(&mut again.trace.disjoint);
    if !again.trace.escapes.is_empty() {
        // A record address the dataflow lost: "no stack address" no longer
        // means "not the record".
        states.disjoint.retain(|_, d| *d == RecordDisjoint::Exact);
    }
    states.escapes = std::mem::take(&mut again.trace.escapes);
    states.registrations = again.registrations;
    states.unregistrations = again.unregistrations;
    Ok(states)
}

fn is_call(i: &Instruction) -> bool {
    matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall)
}

/// What the end of block `id` does with the record. A target its last
/// instruction can reach that is not one of its CFG successors is an exit
/// (the CFG leaves out edges into other functions and out of its extent).
fn block_end(
    ctx: &Ctx<'_>,
    cfg: &Cfg,
    id: BlockId,
    codes: &[Instruction],
    m: &Machine,
) -> Proof<()> {
    let Some(last) = codes.last() else { return Ok(()) };
    let pc = last.ip();
    let block = cfg.block(id);
    let succ: BTreeSet<u64> = block.succs.iter().map(|&s| cfg.block(s).start).collect();
    let registered = matches!(m.phase, Phase::Registered(_));
    // `m` is after the last instruction: a `ret N` has moved `ESP` by 4 + N.
    let leave = |m: &Machine, moved: i32| match m.phase {
        Phase::Registered(_) => Err(EhRefusal::MissingRestore { pc }),
        Phase::Unregistered if m.esp() != Some(moved) => Err(EhRefusal::StackMismatch { pc }),
        _ => Ok(()),
    };
    let targets: Vec<u64> = match last.flow_control() {
        FlowControl::Return => return leave(m, last.stack_pointer_increment()),
        FlowControl::UnconditionalBranch => vec![last.near_branch_target()],
        FlowControl::ConditionalBranch => vec![last.near_branch_target(), last.next_ip()],
        FlowControl::Call | FlowControl::IndirectCall if (ctx.env.noreturn)(pc) => vec![],
        FlowControl::Call | FlowControl::IndirectCall | FlowControl::Next => vec![last.next_ip()],
        FlowControl::IndirectBranch => {
            if registered && !cfg.indirect_targets_complete(pc) {
                return Err(EhRefusal::UnknownExit { pc });
            }
            vec![]
        }
        _ if registered => return Err(EhRefusal::UnknownExit { pc }),
        _ => vec![],
    };
    if targets.iter().any(|t| !succ.contains(t)) {
        // A jump or fall-through out of the proven code: a tail exit.
        return leave(m, 0);
    }
    Ok(())
}

/// The reverse-postorder rank of every block (unreached blocks last).
fn reverse_postorder(cfg: &Cfg, entry: BlockId) -> Vec<usize> {
    let n = cfg.len();
    let mut seen = vec![false; n];
    let mut post: Vec<BlockId> = Vec::with_capacity(n);
    let mut stack: Vec<(BlockId, usize)> = vec![(entry, 0)];
    seen[entry.index()] = true;
    while let Some(&mut (id, ref mut next)) = stack.last_mut() {
        let succs = &cfg.block(id).succs;
        if let Some(&s) = succs.get(*next) {
            *next += 1;
            if !seen[s.index()] {
                seen[s.index()] = true;
                stack.push((s, 0));
            }
        } else {
            post.push(id);
            stack.pop();
        }
    }
    let mut rank = vec![usize::MAX; n];
    for (r, id) in post.iter().rev().enumerate() {
        rank[id.index()] = r;
    }
    for (extra, r) in (post.len()..).zip(rank.iter_mut().filter(|r| **r == usize::MAX)) {
        *r = extra;
    }
    rank
}

/// The instructions of every block, decoded once.
fn decode_blocks(image: &Image, cfg: &Cfg) -> Proof<Vec<Vec<Instruction>>> {
    let mut total = 0usize;
    let mut out = Vec::with_capacity(cfg.len());
    for (_, block) in cfg.blocks() {
        let mut codes = Vec::new();
        let mut at = block.start;
        while at < block.end {
            let raw = image.bytes_at(at, 15).or_else(|| {
                let left = usize::try_from(block.end - at).ok()?;
                image.bytes_at(at, left.min(15))
            });
            let Some(raw) = raw else { return Err(EhRefusal::Undecodable { pc: at }) };
            let i =
                iced_x86::Decoder::with_ip(32, &raw, at, iced_x86::DecoderOptions::NONE).decode();
            if !super::super::inline_cleanup::in_code(image, &i) || i.next_ip() > block.end {
                return Err(EhRefusal::Undecodable { pc: at });
            }
            total += 1;
            if total > MAX_INSTRUCTIONS {
                return Err(EhRefusal::TooLarge);
            }
            at = i.next_ip();
            codes.push(i);
        }
        out.push(codes);
    }
    Ok(out)
}
