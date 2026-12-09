//! Memory accesses: the record's words while registered, stack words before.
//!
//! An address resolves to an exact frame offset, a frame offset plus an
//! unknown index, some stack address, the TEB, a chain value, the record
//! pointer, or memory that is not the stack. String operations
//! (`stos`/`movs`/`lods`/`scas`/`cmps`) on the stack cover `count × element`
//! bytes from their pointer (DF = 0): a `rep` form needs a constant `ECX`.

use iced_x86::{FlowControl, Instruction, Mnemonic, OpAccess, Register, UsedMemory};

use super::super::machine::{ECX, ESP, Machine, Phase, State, Val, gpr};
use super::super::{RECORD_SIZE, RecordDisjoint, Slot, in_record, slot};
use super::{Ctx, Found, Proof, R};

/// Where a memory operand points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Addr {
    /// Frame offset from `ESP` at entry.
    Exact(i32),
    /// A frame offset (the constant part) plus an unknown index.
    Indexed(i32),
    /// Some stack address.
    AnyStack,
    Teb,
    Chain,
    Record,
    /// Not the stack (an object pointer, a global).
    Foreign,
}

/// The address `base + index * scale + disp` given the register values.
pub(super) fn resolve(m: &Machine, base: Register, index: Register, scale: u32, disp: i32) -> Addr {
    let val = |r: Register| gpr(r).map(|n| m.get(n));
    let (b, x) = (val(base), val(index));
    let any = |f: &dyn Fn(Val) -> bool| b.is_some_and(f) || x.is_some_and(f);
    if any(&|v| v == Val::Teb) {
        return Addr::Teb;
    }
    if any(&Val::chain) {
        return Addr::Chain;
    }
    if any(&|v| v == Val::RecordPtr) {
        return Addr::Record;
    }
    let offset = |o: i32| o.wrapping_add(disp);
    match (b, x) {
        (Some(Val::Frame(o)), None) => Addr::Exact(offset(o)),
        (Some(Val::Frame(o)), Some(Val::Const(c))) => {
            Addr::Exact(offset(o).wrapping_add((c as i32).wrapping_mul(scale as i32)))
        }
        (Some(Val::Frame(o) | Val::FrameIndexed(o)), x) if !x.is_some_and(Val::stack) => {
            Addr::Indexed(offset(o))
        }
        (b, Some(Val::Frame(o) | Val::FrameIndexed(o)))
            if scale == 1 && !b.is_some_and(Val::stack) =>
        {
            Addr::Indexed(offset(o))
        }
        _ if any(&Val::stack) => Addr::AnyStack,
        _ => Addr::Foreign,
    }
}

/// What the accesses of one instruction found.
#[derive(Debug, Default)]
pub(super) struct Accessed {
    /// `i` is the one allowed load of `next`.
    pub next_load: bool,
    /// Elements a string operation processed (its pointer registers move by
    /// that many elements); `None` when it is not one, or not on the stack.
    pub elements: Option<u64>,
}

pub(super) fn string_op(i: &Instruction) -> bool {
    use Mnemonic as M;
    matches!(
        i.mnemonic(),
        M::Stosb
            | M::Stosw
            | M::Stosd
            | M::Movsb
            | M::Movsw
            | M::Movsd
            | M::Lodsb
            | M::Lodsw
            | M::Lodsd
            | M::Scasb
            | M::Scasw
            | M::Scasd
            | M::Cmpsb
            | M::Cmpsw
            | M::Cmpsd
            | M::Insb
            | M::Insw
            | M::Insd
            | M::Outsb
            | M::Outsw
            | M::Outsd
    ) && i.op_count() > 0
        && (0..i.op_count()).any(|k| i.op_kind(k) != iced_x86::OpKind::Register)
}

/// The element size of a string operation (iced reports a `rep` form's
/// memory size as unknown).
pub(super) fn element(i: &Instruction) -> i64 {
    use Mnemonic as M;
    match i.mnemonic() {
        M::Stosb | M::Movsb | M::Lodsb | M::Scasb | M::Cmpsb | M::Insb | M::Outsb => 1,
        M::Stosw | M::Movsw | M::Lodsw | M::Scasw | M::Cmpsw | M::Insw | M::Outsw => 2,
        _ => 4,
    }
}

pub(super) fn rep(i: &Instruction) -> bool {
    i.has_rep_prefix() || i.has_repe_prefix() || i.has_repne_prefix()
}

/// A stack access while registered: the record's words, the stack beyond.
pub(super) fn accesses(
    ctx: &Ctx<'_>,
    found: &mut Found,
    m: &mut Machine,
    i: &Instruction,
    used: &[UsedMemory],
) -> Proof<Accessed> {
    let pc = i.ip();
    let mut out = Accessed::default();
    let string = string_op(i);
    // E4b: whether no access of `i` can touch the record (`None` once one
    // may). A call or a string operation is never claimed: the printer may
    // attribute a callee's effect or a repetition to the instruction.
    let call = matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall);
    let mut fact = (!string && !call && !used.iter().any(|u| u.segment() == Register::FS))
        .then_some(RecordDisjoint::Exact);
    for u in used.iter().filter(|u| u.segment() != Register::FS) {
        let scale = u.scale().max(1);
        let addr = resolve(m, u.base(), u.index(), scale, u.displacement() as u32 as i32);
        let write = !matches!(u.access(), OpAccess::Read | OpAccess::CondRead);
        let mut size = i64::try_from(u.memory_size().size()).unwrap_or(i64::MAX).max(1);
        // An access of unknown width (iced size 0) is not claimed.
        let known = (u.memory_size().size() > 0).then_some(size);
        let here = known.and_then(|size| disjoint(addr, size, found.record));
        fact = fact.zip(here).map(|(a, b)| a.max(b));
        if string && addr != Addr::Foreign && m.phase != Phase::Unregistered {
            let element = element(i);
            let count = if rep(i) {
                match m.get(ECX) {
                    Val::Const(n) => u64::from(n),
                    _ => return Err(R::UnboundedStringOp { pc }),
                }
            } else {
                1
            };
            out.elements = Some(count);
            size = element.saturating_mul(i64::try_from(count).unwrap_or(i64::MAX));
        }
        let implicit = implicit(i, u);
        match addr {
            Addr::Teb => return Err(R::HeadAccess { pc }),
            Addr::Chain if m.phase != Phase::Unregistered => {
                return Err(R::ChainValueUse { pc });
            }
            Addr::Record if m.phase != Phase::Unregistered => return Err(R::SlotEscape { pc }),
            _ => {}
        }
        match m.phase {
            Phase::Pre => match addr {
                Addr::Exact(at) if write => {
                    found.trace.pre_writes.insert((pc, at, size));
                    // A later push or mov re-adds the word it writes (transfer).
                    let end = i64::from(at).saturating_add(size);
                    m.words
                        .retain(|&k, _| i64::from(k) + 4 <= i64::from(at) || end <= i64::from(k));
                }
                Addr::Indexed(_) | Addr::AnyStack if write => {
                    found.trace.blind_pre_writes.insert(pc);
                    m.words.clear();
                }
                _ => {}
            },
            Phase::Registered(state) => {
                let Some(rec) = found.record else { continue };
                match addr {
                    Addr::Exact(at) => {
                        if let Some(new) = record_word(ctx, m, rec, at, size, write, state, i)? {
                            m.phase = Phase::Registered(State::Known(new));
                            let mov = i.mnemonic() == Mnemonic::Mov;
                            found.trace.state_stores.insert(pc, (at, size, mov));
                        }
                        if !write && touches(rec, at, size) {
                            out.next_load = true;
                            found.trace.next_loads.insert(pc);
                        }
                    }
                    // Under C++ object bounds an index stays in the object
                    // its constant part names: never one of the record, the
                    // saved registers or the return address.
                    Addr::Indexed(c) if (rec..4).contains(&c) => {
                        return Err(R::UnresolvedStackAccess { pc });
                    }
                    Addr::AnyStack if write && !implicit => {
                        return Err(R::UnresolvedStackAccess { pc });
                    }
                    Addr::AnyStack if u.base() == Register::ESP && !implicit => {
                        return Err(R::UnresolvedStackAccess { pc });
                    }
                    _ => {}
                }
            }
            Phase::Unregistered => {}
        }
    }
    if let Some(fact) = fact.filter(|_| !used.is_empty()) {
        found.trace.disjoint.insert(pc, fact);
    }
    Ok(out)
}

/// E4b: whether an access of `size` bytes at `addr` cannot touch the record
/// at `rec` (from `ESP` at entry), and on what ground ([`RecordDisjoint`]):
/// an exact frame offset whose bytes miss it, or an address whose registers
/// hold no stack address ([`Addr::Foreign`]). An index on a stack address,
/// some stack address, the record's own address: `None`.
pub(super) fn disjoint(addr: Addr, size: i64, rec: Option<i32>) -> Option<RecordDisjoint> {
    match addr {
        Addr::Exact(at) => {
            let lo = i64::from(rec?);
            let hi = lo + i64::from(RECORD_SIZE);
            let at = i64::from(at);
            (at.saturating_add(size) <= lo || at >= hi).then_some(RecordDisjoint::Exact)
        }
        Addr::Foreign => Some(RecordDisjoint::NonStack),
        _ => None,
    }
}

fn touches(rec: i32, at: i32, size: i64) -> bool {
    i64::from(at) < i64::from(rec) + i64::from(RECORD_SIZE) && i64::from(at) + size > i64::from(rec)
}

/// `push`/`pop`/`call` stack traffic, not an operand of the instruction.
fn implicit(i: &Instruction, u: &UsedMemory) -> bool {
    let explicit = (0..i.op_count()).any(|k| i.op_kind(k) == iced_x86::OpKind::Memory)
        && u.base() == i.memory_base()
        && u.index() == i.memory_index()
        && u.displacement() as u32 == i.memory_displacement32();
    !explicit && u.base() == Register::ESP && gpr(u.base()) == Some(ESP)
}

/// An exact access at `at` of `size` bytes against the record at `rec`:
/// the new state when it is a proven state write, an error when it touches
/// the record otherwise, `None` when it misses the record or is the `next`
/// load (checked by the caller).
#[allow(clippy::too_many_arguments)]
fn record_word(
    ctx: &Ctx<'_>,
    m: &Machine,
    rec: i32,
    at: i32,
    size: i64,
    write: bool,
    state: State,
    i: &Instruction,
) -> Proof<Option<i32>> {
    let pc = i.ip();
    if !touches(rec, at, size) {
        return Ok(None);
    }
    let rel = at - rec;
    let state_at = in_record(&ctx.place, ctx.place.state_disp);
    let state = match state {
        State::Known(s) => s,
        // Merged: only a whole `mov` of the word ends it; any other touch of
        // the state word reads or keeps a state no path has alone.
        State::Merged { a, b } => {
            let touched = rel.saturating_add(i32::try_from(size).unwrap_or(i32::MAX)) > state_at
                && rel < state_at + 4;
            let whole_mov = write && rel == state_at && size == 4 && i.mnemonic() == Mnemonic::Mov;
            if touched && !whole_mov {
                return Err(R::StateConflict { pc, a, b });
            }
            0
        }
    };
    let word = slot(&ctx.place, rel.max(0)).unwrap_or(Slot::Next);
    let size = i32::try_from(size).unwrap_or(i32::MAX);
    let whole = |s: Slot| {
        rel >= 0
            && slot(&ctx.place, rel) == Some(s)
            && slot(&ctx.place, rel.saturating_add(size - 1)) == Some(s)
    };
    let string = string_op(i);
    if !write {
        let load = !string
            && i.mnemonic() == Mnemonic::Mov
            && i.op0_kind() == iced_x86::OpKind::Register
            && i.op0_register().size() == 4
            && rel == 0
            && size == 4;
        return if load { Ok(None) } else { Err(R::SlotRead { pc, slot: word }) };
    }
    if string || !whole(Slot::State) {
        return Err(R::SlotWrite { pc, slot: word });
    }
    super::transfer::state_write(ctx, m, i, state, rel - state_at, size).map(Some)
}

#[cfg(test)]
mod tests {
    use super::{Addr, RecordDisjoint, disjoint};

    /// The record at -16 from `ESP` at entry: its bytes are -16..-4.
    const REC: Option<i32> = Some(-16);

    #[test]
    fn only_a_missed_exact_offset_or_a_non_stack_pointer_is_disjoint() {
        assert_eq!(disjoint(Addr::Exact(-20), 4, REC), Some(RecordDisjoint::Exact));
        assert_eq!(disjoint(Addr::Exact(-4), 4, REC), Some(RecordDisjoint::Exact));
        assert_eq!(disjoint(Addr::Exact(-17), 2, REC), None, "straddles the record's start");
        assert_eq!(disjoint(Addr::Exact(-8), 1, REC), None, "the state word");
        assert_eq!(disjoint(Addr::Exact(-20), 4, None), None, "no record known");
        assert_eq!(disjoint(Addr::Foreign, 4, REC), Some(RecordDisjoint::NonStack));
        // A stack address with an unknown index or offset can reach it.
        assert_eq!(disjoint(Addr::Indexed(-40), 4, REC), None);
        assert_eq!(disjoint(Addr::AnyStack, 4, REC), None);
        assert_eq!(disjoint(Addr::Record, 4, REC), None);
        assert_eq!(disjoint(Addr::Chain, 4, REC), None);
        assert_eq!(disjoint(Addr::Teb, 4, REC), None);
    }
}
