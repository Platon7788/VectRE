//! Pointer parameters the function writes through before every return.
//!
//! `lua_tointegerx(L, idx, &isnum)` ends in `if (pisnum) *pisnum = isnum;`:
//! a caller handing it the address of its own local learns that the local is
//! written by the call. MSVC x86 reserves such a local with `push ecx`, and
//! without this fact the reservation's `ecx` looked read after the call (the
//! callee might have left the slot alone) — a false `thiscall`.
//!
//! [`OutParam`] `{ index, size }` holds when, for a non-null pointer `p` in
//! parameter `index`:
//!
//! - every return is reached only after the bytes `[0, size)` at `*p` are
//!   written on each path — by stores at `p + k`, or by a call this function
//!   passes `p + k` to where the callee's own fact says it writes them (x86:
//!   `luaL_checklstring` hands `len` to `lua_tolstring`); the edge a null
//!   test of `p` takes when `p` is null is no path for a non-null `p`;
//! - no load reads those bytes before they are written (a field read first
//!   is left out of the prefix, not the whole fact);
//! - wherever `p` leaves what this function sees, the bytes are already
//!   written on every path there. `p` is seen as the address of loads and
//!   stores at `p + k` (`0 ≤ k <` [`SPAN`]), compared with zero, moved
//!   through copies, register assembly and φ, and stored into the object
//!   itself (`B->b = B->init.b`). Any other use — stored elsewhere, handed
//!   to a call on the stack or in an argument register, offset otherwise —
//!   is a leak: whoever gets the pointer may read the object at once, so
//!   the prefix is cut to the bytes written on every path to the leak
//!   (`luaL_buffinit` fills the four fields of the buffer, then hands it to
//!   `lua_pushlightuserdata`). A hand-off to a callee writing through it
//!   leaks after the callee's writes (the callee may leak in turn). A call
//!   hides its register arguments from SSA: a pointer in `ecx`/`edx` (x64:
//!   `rcx`..`r9`) at a call leaks there unless the callee's signature takes
//!   no parameter in that register. Returned in a result register, `p`
//!   leaves after every write (`strcpy` gives `dst` back): no cut.
use super::*;
use rustc_hash::FxHashMap;
use vect_ir::ImageHashSet;

mod reservation;
pub use reservation::ReservationAccess;

/// See the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OutParam {
    pub index: usize,
    /// Bytes from `*p` written on every return.
    pub size: u16,
}

#[derive(Default)]
pub(super) struct ParameterWrites {
    pub(super) out: Vec<OutParam>,
    pub(super) reservations: Vec<ReservationAccess>,
}

/// Where a pointer parameter comes from.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Root {
    /// The entry value of an argument register.
    Reg(Varnode),
    /// A load of an argument slot the function never writes.
    Stack(i64),
}

/// Bytes from `*p` the analysis tracks: one bit each in a `u64`.
const SPAN: u64 = 64;

/// A call this function passes `p + k` to, writing `[k, k + size)` (the
/// callee's [`OutParam`]): the op position of the call, `k`, `size`.
type CallWrite = (usize, usize, u8, u16);

/// A point where the pointer leaves what this function sees: block, op, and
/// whether the op's own writes at `*p` count (a hand-off to a writing
/// callee) or not.
type Leak = (usize, usize, bool);

/// What the signature already knows of the function beyond its SSA: call
/// results and entry values (for the registers a call reads), and callee
/// signatures by call address.
pub(super) struct Seen<'a, 's> {
    pub(super) calls: &'a ImageHashMap<u64, Vec<ValueId>>,
    pub(super) entries: &'a ImageHashMap<Varnode, ValueId>,
    pub(super) callee: &'a dyn Fn(u64) -> Option<&'s Signature>,
    pub(super) exit_statuses: &'a [Option<u32>],
}

pub(super) fn out_params(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    convention: Convention,
    seen: &Seen<'_, '_>,
    meter: &mut Meter,
) -> Result<ParameterWrites, Exhausted> {
    if !frame.balanced || frame.rel.is_empty() {
        return Ok(ParameterWrites::default());
    }
    let defs = super::definitions(ssa, meter)?;
    let kept = kept_slots(ssa, frame, abi, &defs, meter)?;
    let mut exact: FxHashMap<Root, Vec<bool>> = FxHashMap::default();
    for v in 0..ssa.values.len() {
        meter.spend_ops(1)?;
        if let Some(root) = root_of(ssa, frame, abi, &defs, &|k| kept.contains(&k), v) {
            exact.entry(root).or_insert_with(|| vec![false; ssa.values.len()])[v] = true;
        }
    }
    let uses = uses_of(ssa, meter)?;
    let mut result = ParameterWrites::default();
    let mut roots: Vec<_> = exact.into_iter().collect();
    roots.sort_by_key(|(r, _)| match *r {
        Root::Reg(s) => (0, s.offset as i64),
        Root::Stack(k) => (1, k),
    });
    for (root, exact) in roots {
        let index = match root {
            Root::Reg(slot) => {
                abi.reg_args(convention).iter().position(|r| r.offset == slot.offset)
            }
            Root::Stack(k) => abi.stack_arg_index(convention, k),
        };
        let Some(index) = index else { continue };
        let offsets = offsets_of(ssa, abi, &defs, &exact, meter)?;
        let (passes, writes) = passed_to_calls(ssa, frame, abi, &offsets, seen.callee, meter)?;
        let home = match root {
            Root::Stack(k) => Some(k),
            Root::Reg(_) => None,
        };
        let flow = Flow { uses: &uses, exact: &exact, offsets: &offsets, passes: &passes, home };
        let leaks = leaks(ssa, frame, abi, &flow, seen, meter)?;
        let exit_statuses =
            if abi.bits == 32 && !leaks.private_escape { seen.exit_statuses } else { &[] };
        let proof =
            written_on_return(ssa, &defs, &flow, &writes, &leaks.sites, exit_statuses, meter)?;
        if let Some(size) = proof.size {
            result.out.push(OutParam { index, size });
        }
        if let Some(incomplete_statuses) = proof.reservation {
            result.reservations.push(ReservationAccess { index, incomplete_statuses });
        }
    }
    result.out.sort_by_key(|o| o.index);
    result.reservations.sort_by_key(|o| o.index);
    Ok(result)
}

/// Argument slots the function writes only with their own entry value:
/// x86 `luaL_buffinit` swaps its arguments for a tail jump into
/// `lua_pushlightuserdata` (`mov [esp+8], ecx` with `ecx` loaded from
/// `[esp+8]`). Every store overlapping such a slot writes exactly the slot
/// with a value that is the slot's own load — assuming each load of the slot
/// gives the entry value, every store keeps it, so by induction every load
/// does.
fn kept_slots(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    meter: &mut Meter,
) -> Result<ImageHashSet<i64>, Exhausted> {
    let ptr = i64::from(abi.ptr);
    let mut out = ImageHashSet::default();
    for slot in &frame.slots {
        let k = slot.offset;
        if !matches!(slot.kind, SlotKind::Arg { .. }) || slot.writes == 0 || slot.opaque() {
            continue;
        }
        let mut ok = true;
        for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
            meter.spend_ops(1)?;
            let (OpCode::Store, [Operand::Value(addr), value]) = (op.code, op.inputs.as_slice())
            else {
                continue;
            };
            let Some(&Rel::Known(x)) = frame.rel.get(addr.index()) else { continue };
            let w = i64::from(match value {
                Operand::Value(v) => ssa.values[v.index()].size,
                Operand::Const { size, .. } => *size,
            });
            if x + w <= k || k + ptr <= x {
                continue;
            }
            let own = |v: usize| root_of(ssa, frame, abi, defs, &|y| y == k, v);
            ok = x == k
                && w == ptr
                && matches!(value, Operand::Value(v) if own(v.index()) == Some(Root::Stack(k)));
            if !ok {
                break;
            }
        }
        if ok {
            out.insert(k);
        }
    }
    Ok(out)
}

/// The pointer parameter `v` is, seen through copies and the low part of a
/// register assembly; `kept` — argument slots written only with their own
/// entry value ([`kept_slots`]).
fn root_of(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    kept: &dyn Fn(i64) -> bool,
    mut v: usize,
) -> Option<Root> {
    let size = ssa.values.get(v)?.size;
    if size != abi.ptr {
        return None;
    }
    for _ in 0..16 {
        let d = ssa.values.get(v)?;
        if d.origin == Origin::Entry {
            return match d.location {
                Location::Slot(s) if s.space == vect_ir::Space::Register => Some(Root::Reg(s)),
                _ => None,
            };
        }
        let (bi, oi) = (*defs.get(v)?)?;
        let op = &ssa.blocks[bi].ops[oi];
        match (op.code, op.inputs.as_slice()) {
            (OpCode::Copy, [Operand::Value(a)]) => v = a.index(),
            (OpCode::SubPiece, [Operand::Value(x), Operand::Const { value: 0, .. }]) => {
                let xd = ssa.values.get(x.index())?;
                if xd.origin == Origin::Entry {
                    return match xd.location {
                        Location::Slot(s) if s.space == vect_ir::Space::Register => {
                            Some(Root::Reg(s))
                        }
                        _ => None,
                    };
                }
                let (xb, xo) = (*defs.get(x.index())?)?;
                let piece = &ssa.blocks[xb].ops[xo];
                match (piece.code, piece.inputs.as_slice()) {
                    (OpCode::Piece, [_, Operand::Value(lo)])
                        if ssa.values.get(lo.index())?.size == size =>
                    {
                        v = lo.index()
                    }
                    _ => return None,
                }
            }
            (OpCode::Load, [Operand::Value(addr)]) => {
                let Rel::Known(k) = *frame.rel.get(addr.index())? else { return None };
                let slot = slot_at(frame, k)?;
                return (slot.offset == k
                    && matches!(slot.kind, SlotKind::Arg { .. })
                    && (slot.writes == 0 || kept(k))
                    && !slot.opaque())
                .then_some(Root::Stack(k));
            }
            _ => return None,
        }
    }
    None
}

/// The offset from the pointer parameter each value holds exactly: `Some(0)`
/// for the parameter and its copies, `Some(k)` for `p + k` below [`SPAN`],
/// seen through copies and the low part of a register assembly.
fn offsets_of(
    ssa: &SsaFunc,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    exact: &[bool],
    meter: &mut Meter,
) -> Result<Vec<Option<u8>>, Exhausted> {
    let mut off: Vec<Option<u8>> = exact.iter().map(|&e| e.then_some(0)).collect();
    let mut changed = true;
    while changed {
        changed = false;
        for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
            meter.spend_ops(1)?;
            let Some(o) = op.output else { continue };
            if off[o.index()].is_some() || ssa.values[o.index()].size != abi.ptr {
                continue;
            }
            let k = match (op.code, op.inputs.as_slice()) {
                (OpCode::Copy, [Operand::Value(a)]) => off[a.index()],
                (OpCode::IntAdd, [Operand::Value(a), Operand::Const { value, .. }])
                | (OpCode::IntAdd, [Operand::Const { value, .. }, Operand::Value(a)]) => off
                    [a.index()]
                .and_then(|x| u64::from(x).checked_add(*value))
                .filter(|&k| k < SPAN)
                .map(|k| k as u8),
                // `lea eax, [ecx+8]` read back as the low part of `rax`.
                (OpCode::SubPiece, [Operand::Value(x), Operand::Const { value: 0, .. }]) => {
                    defs.get(x.index()).copied().flatten().and_then(|(xb, xo)| {
                        match ssa.blocks[xb].ops[xo].inputs.as_slice() {
                            [_, Operand::Value(lo)]
                                if ssa.blocks[xb].ops[xo].code == OpCode::Piece
                                    && ssa.values[lo.index()].size == abi.ptr =>
                            {
                                off[lo.index()]
                            }
                            _ => None,
                        }
                    })
                }
                _ => None,
            };
            if k.is_some() {
                off[o.index()] = k;
                changed = true;
            }
        }
    }
    Ok(off)
}

/// x86: stores of `p + k` into an argument slot of the next call of their
/// block, where the callee's own [`OutParam`] says it writes through that
/// argument, and no store overwrites the slot before the call. Returns
/// those stores with their call's op (a leak after the call's writes in
/// [`leaks`]) and the writes they make at the calls
/// ([`written_on_return`]).
#[allow(clippy::type_complexity)]
fn passed_to_calls<'s>(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    offsets: &[Option<u8>],
    callee: &dyn Fn(u64) -> Option<&'s Signature>,
    meter: &mut Meter,
) -> Result<(FxHashMap<(usize, usize), usize>, Vec<CallWrite>), Exhausted> {
    let mut passes = FxHashMap::default();
    let mut writes = Vec::new();
    if abi.bits != 32 {
        return Ok((passes, writes));
    }
    let ptr = i64::from(abi.ptr);
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            let (OpCode::Store, [Operand::Value(addr), Operand::Value(v)]) =
                (op.code, op.inputs.as_slice())
            else {
                continue;
            };
            let Some(k) = offsets.get(v.index()).copied().flatten() else { continue };
            let Some(&Rel::Known(slot)) = frame.rel.get(addr.index()) else { continue };
            let Some((ci, rel)) = arg_of_next_call(ssa, frame, abi, bi, oi, slot) else { continue };
            let call = &b.ops[ci];
            let Some(sig) = callee(call.addr) else { continue };
            let at = rel + ptr;
            let Some(param) = sig
                .params
                .iter()
                .find(|p| matches!(p.loc, ParamLoc::Stack { offset } if offset == at))
            else {
                continue;
            };
            let Some(o) = sig.out_params.iter().find(|o| o.index == param.index) else {
                continue;
            };
            passes.insert((bi, oi), ci);
            writes.push((bi, ci, k, o.size));
        }
    }
    Ok((passes, writes))
}

/// The next call of block `bi` after the store `ops[oi]` into the frame
/// slot `slot`, when the slot is that call's stack argument (`rel` bytes
/// above its SP) and no op between overwrites or reads it: the call's op
/// and `rel`. The pushed value reaches nobody before the call.
fn arg_of_next_call(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    bi: usize,
    oi: usize,
    slot: i64,
) -> Option<(usize, i64)> {
    let ptr = i64::from(abi.ptr);
    let b = &ssa.blocks[bi];
    let ci = b.ops[oi + 1..]
        .iter()
        .position(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|i| oi + 1 + i)?;
    let near = |o: &SsaOp| match o.inputs.first() {
        Some(Operand::Value(a)) => match frame.rel.get(a.index()) {
            Some(Rel::Known(x)) => (*x - slot).abs() < ptr,
            // A frame address whose offset is not known may be the slot; an
            // address unrelated to SP (`Top`: the parameter, a global) is not.
            Some(Rel::Indexed(_) | Rel::Lost) => true,
            _ => false,
        },
        _ => false,
    };
    if b.ops[oi + 1..ci].iter().any(|o| matches!(o.code, OpCode::Store | OpCode::Load) && near(o)) {
        return None;
    }
    let sp = frame.calls.iter().find(|c| c.at == b.ops[ci].addr).and_then(|c| c.sp)?;
    let rel = slot - sp;
    (rel >= 0 && rel % ptr == 0).then_some((ci, rel))
}

/// A read of a value: `(block, op, input)`, `(block, usize::MAX, phi)` for a
/// φ argument.
type Use = (usize, usize, usize);

/// Who reads each value: `(block, op, input)` for ops, `(block, usize::MAX,
/// phi)` for φ arguments.
fn uses_of(ssa: &SsaFunc, meter: &mut Meter) -> Result<Vec<Vec<Use>>, Exhausted> {
    let mut uses = vec![Vec::new(); ssa.values.len()];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (pi, phi) in b.phis.iter().enumerate() {
            meter.spend_ops(1)?;
            for &(_, a) in &phi.args {
                if let Some(u) = uses.get_mut(a.index()) {
                    u.push((bi, usize::MAX, pi));
                }
            }
        }
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            for (i, input) in op.inputs.iter().enumerate() {
                if let Operand::Value(a) = input
                    && let Some(u) = uses.get_mut(a.index())
                {
                    u.push((bi, oi, i));
                }
            }
        }
    }
    Ok(uses)
}

/// What [`leaks`] follows of one pointer parameter.
struct Flow<'a> {
    uses: &'a [Vec<Use>],
    /// The parameter and its copies.
    exact: &'a [bool],
    /// `p + k` ([`offsets_of`]).
    offsets: &'a [Option<u8>],
    /// Stores handing `p + k` to a writing callee → the call's op.
    passes: &'a FxHashMap<(usize, usize), usize>,
    /// The argument slot of a stack parameter: the pointer written back
    /// there stays its own ([`kept_slots`]).
    home: Option<i64>,
}

struct Leaks {
    sites: Vec<Leak>,
    /// Also includes paths legacy OutParam permits only *after* a write.
    private_escape: bool,
}

/// Where the pointer leaves what this function sees (module
/// documentation). Every value carrying it (the exact copies,
/// register assemblies holding it in their low bytes, φ of those) is
/// followed through its uses; a use not understood is a leak at its op.
fn leaks(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    flow: &Flow<'_>,
    seen: &Seen<'_, '_>,
    meter: &mut Meter,
) -> Result<Leaks, Exhausted> {
    let Flow { uses, exact, offsets, passes, home } = *flow;
    let tracked = |v: usize| offsets.get(v).copied().flatten().is_some();
    let mut carrier = exact.to_vec();
    let mut work: Vec<usize> = (0..exact.len()).filter(|&v| exact[v]).collect();
    let mut out: Vec<Leak> = Vec::new();
    let mut stored_pointer = false;
    let mut wrote_pointee = false;
    while let Some(v) = work.pop() {
        meter.spend_ops(1)?;
        let mut carry = |o: ValueId, work: &mut Vec<usize>| {
            if let Some(c) = carrier.get_mut(o.index())
                && !*c
            {
                *c = true;
                work.push(o.index());
            }
        };
        for &(bi, oi, i) in &uses[v] {
            let block = &ssa.blocks[bi];
            if oi == usize::MAX {
                carry(block.phis[i].output, &mut work);
                continue;
            }
            let op = &block.ops[oi];
            let stored_into_itself =
                || matches!(op.inputs.first(), Some(Operand::Value(a)) if tracked(a.index()));
            let stored_home = || {
                matches!(op.inputs.first(), Some(Operand::Value(a))
                    if home.is_some_and(|k| frame.rel.get(a.index()) == Some(&Rel::Known(k))))
            };
            match op.code {
                OpCode::Store if i == 0 && tracked(v) => wrote_pointee = true,
                OpCode::Load if i == 0 && tracked(v) => {}
                // `B->b = B->init.b`: the pointer kept in its own object
                // leaves with the object only.
                OpCode::Store if i == 1 && tracked(v) && stored_into_itself() => {
                    stored_pointer = true;
                }
                // Written back into its own argument slot.
                OpCode::Store if i == 1 && exact[v] && stored_home() => {
                    stored_pointer = true;
                }
                // `p + k` handed to a call that writes through it.
                OpCode::Store if i == 1 && passes.contains_key(&(bi, oi)) => {
                    out.push((bi, passes[&(bi, oi)], true));
                }
                OpCode::Copy => carry(op.output.expect("copy has an output"), &mut work),
                // `p + k`: tracked by its offset.
                OpCode::IntAdd if op.output.is_some_and(|o| tracked(o.index())) => {
                    carry(op.output.expect("checked"), &mut work)
                }
                // The pointer in the low bytes of a register assembly.
                OpCode::Piece if i == 1 => {
                    if let Some(o) = op.output {
                        carry(o, &mut work);
                    }
                }
                OpCode::SubPiece if i == 0 => match op.inputs.get(1) {
                    // The bytes above the pointer — the register's other part.
                    Some(Operand::Const { value, .. }) if *value >= u64::from(abi.ptr) => {}
                    Some(Operand::Const { value: 0, .. }) => {
                        if let Some(o) = op.output {
                            carry(o, &mut work);
                        }
                    }
                    _ => out.push((bi, oi, false)),
                },
                // `test p, p` (each side its own slice of the register holding `p`): its
                // result is compared with zero only.
                OpCode::IntAnd
                    if op.inputs.iter().all(|x| {
                        matches!(x, Operand::Value(a) if exact.get(a.index()).copied().unwrap_or(false))
                    }) && op.output.is_some_and(|o| {
                        uses[o.index()].iter().all(|&(b, o2, _)| {
                            o2 != usize::MAX && zero_test(&ssa.blocks[b].ops[o2]).is_some()
                        })
                    }) => {}
                OpCode::IntEqual | OpCode::IntNotEqual if zero_test(op).is_some() => {}
                // Pushed for the next call: the callee gets it at the call.
                OpCode::Store if i == 1 => {
                    let at = match op.inputs.first() {
                        Some(Operand::Value(a)) => match frame.rel.get(a.index()) {
                            Some(&Rel::Known(slot)) => {
                                arg_of_next_call(ssa, frame, abi, bi, oi, slot).map(|(ci, _)| ci)
                            }
                            _ => None,
                        },
                        _ => None,
                    };
                    out.push((bi, at.unwrap_or(oi), false));
                }
                _ => out.push((bi, oi, false)),
            }
        }
    }
    register_args(ssa, abi, seen, &carrier, &mut out, false, meter)?;
    let retained = |v: Varnode| {
        v.offset == abi.ret_int.offset
            || abi.ret_hi.is_some_and(|r| r.offset == v.offset)
            || abi.nonvolatile.iter().any(|r| r.offset == v.offset)
    };
    let returns_pointer = ssa.blocks.iter().any(|block| {
        block.ops.last().is_some_and(|o| o.code == OpCode::Return)
            && block.live_out_candidates.iter().any(|&(slot, v)| {
                retained(slot) && carrier.get(v.index()).copied().unwrap_or(false)
            })
    });
    let mut private_escape = !out.is_empty() || stored_pointer || returns_pointer;
    if abi.bits == 32 && wrote_pointee && !private_escape {
        // Do not assume a tentative signature excludes implicit ECX/EDX/EAX.
        let mut implicit = Vec::new();
        register_args(ssa, abi, seen, &carrier, &mut implicit, true, meter)?;
        private_escape = !implicit.is_empty();
    }
    Ok(Leaks { sites: out, private_escape })
}

/// Calls the pointer reaches in an argument register: SSA gives a call no
/// inputs but its target, so the register read is seen here — per block, a
/// forward walk keeping the last version of each argument register (the
/// versions reaching the block start for a register not yet written), so a
/// block of many calls costs one pass. A known callee taking no parameter
/// in the register does not read it; a version the walk misses (a call
/// keeping the register makes none) leaves the earlier one, which only
/// leaks more.
fn register_args(
    ssa: &SsaFunc,
    abi: &Abi,
    seen: &Seen<'_, '_>,
    carrier: &[bool],
    out: &mut Vec<Leak>,
    strict: bool,
    meter: &mut Meter,
) -> Result<(), Exhausted> {
    let mut regs: Vec<Varnode> = abi.int_args.iter().chain(abi.fastcall_args).copied().collect();
    if strict {
        regs.push(abi.ret_int);
    }
    let carries = |v: ValueId| carrier.get(v.index()).copied().unwrap_or(false);
    for (bi, b) in ssa.blocks.iter().enumerate() {
        // Per register: does its current version carry the pointer?
        let mut cur: Vec<Option<bool>> = vec![None; regs.len()];
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                let sig = (seen.callee)(op.addr);
                for (r, reg) in regs.iter().enumerate() {
                    let read = strict
                        || sig.is_none_or(|s| {
                            s.params.iter().any(
                                |p| matches!(p.loc, ParamLoc::Reg(x) if x.offset == reg.offset),
                            )
                        });
                    if !read {
                        continue;
                    }
                    let held = *cur[r].get_or_insert_with(|| {
                        reaching(ssa, seen.calls, seen.entries, bi, 0, *reg)
                            .into_iter()
                            .any(carries)
                    });
                    if held {
                        out.push((bi, oi, false));
                        break;
                    }
                }
                for &v in seen.calls.get(&op.addr).into_iter().flatten() {
                    if let Some(r) = reg_index(ssa, &regs, v) {
                        cur[r] = Some(carries(v));
                    }
                }
            }
            if let Some(o) = op.output
                && let Some(r) = reg_index(ssa, &regs, o)
            {
                cur[r] = Some(carries(o));
            }
        }
    }
    Ok(())
}

/// Which argument register a value lives in, by offset (any width).
fn reg_index(ssa: &SsaFunc, regs: &[Varnode], v: ValueId) -> Option<usize> {
    match ssa.values.get(v.index())?.location {
        Location::Slot(s) if s.space == vect_ir::Space::Register => {
            regs.iter().position(|r| r.offset == s.offset)
        }
        _ => None,
    }
}

/// `x == 0` / `x != 0`: the compared value and whether the op is true when
/// it is zero.
fn zero_test(op: &SsaOp) -> Option<(ValueId, bool)> {
    let zero_when_true = match op.code {
        OpCode::IntEqual => true,
        OpCode::IntNotEqual => false,
        _ => return None,
    };
    match op.inputs.as_slice() {
        [Operand::Value(x), Operand::Const { value: 0, .. }]
        | [Operand::Const { value: 0, .. }, Operand::Value(x)] => Some((*x, zero_when_true)),
        _ => None,
    }
}

/// Whether the branch condition `cond` holds exactly when the pointer is
/// null: `Some(true)` — true when null, `Some(false)` — false when null.
fn null_when(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    exact: &[bool],
    cond: ValueId,
) -> Option<bool> {
    let mut v = cond;
    let mut flip = false;
    for _ in 0..8 {
        let (bi, oi) = (*defs.get(v.index())?)?;
        let op = &ssa.blocks[bi].ops[oi];
        if op.code == OpCode::BoolNot {
            let Some(Operand::Value(a)) = op.inputs.first() else { return None };
            v = *a;
            flip = !flip;
            continue;
        }
        let (x, zero_when_true) = zero_test(op)?;
        let pointer = exact.get(x.index()).copied().unwrap_or(false) || {
            let (xb, xo) = (*defs.get(x.index())?)?;
            let and = &ssa.blocks[xb].ops[xo];
            and.code == OpCode::IntAnd
                && and.inputs.iter().all(|i| {
                    matches!(i, Operand::Value(a) if exact.get(a.index()).copied().unwrap_or(false))
                })
        };
        return pointer.then_some(zero_when_true != flip);
    }
    None
}

/// Bytes at `*p` written on every path to every return and to every leak,
/// read by no load before: the length of the written prefix, `None` if
/// there is none.
#[derive(Default)]
struct PointeeProof {
    size: Option<u16>,
    // Independent from unconditional OutParam: Some(None) means a safe
    // loan with no completion claim, not a fully overwritten DWORD.
    reservation: Option<Option<Vec<u32>>>,
}

fn written_on_return(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    flow: &Flow<'_>,
    writes: &[CallWrite],
    leaks: &[Leak],
    statuses: &[Option<u32>],
    meter: &mut Meter,
) -> Result<PointeeProof, Exhausted> {
    const TOP: u64 = u64::MAX;
    let n = ssa.blocks.len();
    let index: FxHashMap<vect_ir::BlockId, usize> =
        ssa.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    // The offset `k` of an access address `p + k`.
    let at = |o: Option<&Operand>| match o {
        Some(Operand::Value(v)) => flow.offsets.get(v.index()).copied().flatten(),
        _ => None,
    };
    let width = |op: &SsaOp| -> u16 {
        if op.code == OpCode::Store {
            match op.inputs.get(1) {
                Some(Operand::Value(v)) => ssa.values.get(v.index()).map_or(0, |d| d.size),
                Some(Operand::Const { size, .. }) => *size,
                None => 0,
            }
        } else {
            op.output.and_then(|o| ssa.values.get(o.index())).map_or(0, |d| d.size)
        }
    };
    let mask = |w: u16| if w >= 64 { u64::MAX } else { (1u64 << w) - 1 };
    let bits = |k: u8, w: u16| if u64::from(k) >= SPAN { 0 } else { mask(w) << k };
    // What one op writes at `*p` (a store, a call writing through `p + k`).
    let wrote = |bi: usize, oi: usize, op: &SsaOp| -> u64 {
        let mut m = 0;
        if op.code == OpCode::Store
            && let Some(k) = at(op.inputs.first())
        {
            m |= bits(k, width(op));
        }
        for &(wb, wo, k, size) in writes {
            if (wb, wo) == (bi, oi) {
                m |= bits(k, size);
            }
        }
        m
    };
    // Successors of each block that a non-null pointer may take.
    let mut feasible: Vec<Vec<usize>> = Vec::with_capacity(n);
    for b in &ssa.blocks {
        let mut succs: Vec<usize> = b.succs.iter().filter_map(|s| index.get(s).copied()).collect();
        if let Some(last) = b.ops.last()
            && last.code == OpCode::CBranch
            && let [Operand::Const { value: target, .. }, Operand::Value(cond)] =
                last.inputs.as_slice()
            && let Some(true_when_null) = null_when(ssa, defs, flow.exact, *cond)
            && succs.len() == 2
            && succs[0] != succs[1]
        {
            succs.retain(|&s| (ssa.blocks[s].start == *target) != true_when_null);
        }
        feasible.push(succs);
    }
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (b, ss) in feasible.iter().enumerate() {
        for &s in ss {
            preds[s].push(b);
        }
    }
    let Some(entry) = index.get(&ssa.entry).copied() else {
        return Ok(PointeeProof::default());
    };
    let transfer = |bi: usize, mut m: u64| {
        for (oi, op) in ssa.blocks[bi].ops.iter().enumerate() {
            m |= wrote(bi, oi, op);
        }
        m
    };
    let mut inp = vec![TOP; n];
    let mut out = vec![TOP; n];
    inp[entry] = 0;
    let mut changed = true;
    while changed {
        changed = false;
        for bi in 0..n {
            meter.spend_ops(1)?;
            let m = if bi == entry { 0 } else { preds[bi].iter().fold(TOP, |m, &p| m & out[p]) };
            let o = transfer(bi, m);
            if m != inp[bi] || o != out[bi] {
                inp[bi] = m;
                out[bi] = o;
                changed = true;
            }
        }
    }
    // Reads before the write, on the fixed point (reachable blocks only).
    let mut reached = vec![false; n];
    let mut stack = vec![entry];
    reached[entry] = true;
    while let Some(b) = stack.pop() {
        for &s in &feasible[b] {
            if !reached[s] {
                reached[s] = true;
                stack.push(s);
            }
        }
    }
    // Leaks by op; one counted before the op's writes wins.
    let mut leak_at: FxHashMap<(usize, usize), bool> = FxHashMap::default();
    for &(bi, oi, after) in leaks {
        *leak_at.entry((bi, oi)).or_insert(after) &= after;
    }
    let mut written = TOP;
    let mut read_first = 0u64;
    let mut returns = 0usize;
    let mut reservation = reservation::Scan::new(statuses);
    for bi in (0..n).filter(|&b| reached[b]) {
        meter.spend_ops(1)?;
        let mut m = inp[bi];
        for (oi, op) in ssa.blocks[bi].ops.iter().enumerate() {
            if op.code == OpCode::Load
                && let Some(k) = at(op.inputs.first())
            {
                read_first |= bits(k, width(op)) & !m;
            }
            let before = m;
            let writes = wrote(bi, oi, op);
            reservation.wrote(writes);
            m |= writes;
            if let Some(&after) = leak_at.get(&(bi, oi)) {
                written &= if after { m } else { before };
            }
        }
        let b = &ssa.blocks[bi];
        match b.ops.last().map(|o| o.code) {
            Some(OpCode::Return) => {
                returns += 1;
                written &= m;
                reservation.returned(bi, m);
            }
            // Leaving the function another way (a tail jump) — no proof.
            Some(OpCode::Branch | OpCode::BranchInd) if b.succs.is_empty() => {
                return Ok(PointeeProof::default());
            }
            // Unknown/out-of-extent alternatives must not authorize the private loan.
            Some(OpCode::BranchInd) => reservation.unproved_exit(),
            Some(OpCode::CBranch) if b.succs.len() != 2 => reservation.unproved_exit(),
            _ if b.succs.is_empty() => reservation.unproved_exit(),
            _ => (),
        }
    }
    if returns == 0 {
        return Ok(PointeeProof::default());
    }
    let size = (written & !read_first).trailing_ones();
    Ok(PointeeProof {
        size: (size > 0).then_some(size as u16),
        reservation: reservation.finish(read_first),
    })
}
