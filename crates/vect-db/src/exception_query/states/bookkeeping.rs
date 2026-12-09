//! EH-FLOW E4b: which instructions of a proven function are the frame's
//! bookkeeping, for the C view to hide.
//!
//! The state proof's steps note, per instruction, what they saw ([`Trace`]):
//! the head read before registration, the writes of the stack before it,
//! the stores of the old head, the restores, the loads of `next` and the
//! state stores. Noting never refuses and never changes the machine; only
//! the final pass of the proof (one visit per block, at the fixpoint) is
//! read. [`of`] then names the bookkeeping, or the gap that keeps all of it
//! visible:
//!
//! - the registration is the inline form, published once (a frame helper's
//!   call does more than bookkeeping: it stays, and so does everything);
//! - before the publish, the record's three words are written by exactly
//!   three instructions, one whole word each, and nothing writes the stack
//!   at an unknown place; the old head goes only into those words;
//! - every restore is the inline `mov fs:[0], r32` (no leave helper);
//! - every state store is a `mov` of one byte or of the whole word.
//!
//! The words' values are the proof's: the publish checked `next` = old
//! head, `handler` = the frame's, `state` = -1, so the three writers wrote
//! exactly those.

use std::collections::{BTreeMap, BTreeSet};

use vect_decomp::c_print::{CBookkeeping, CBookkeepingAccess as Access};

use super::{RECORD_SIZE, RegistrationForm, in_record};

/// What the steps saw, by instruction.
#[derive(Debug, Default)]
pub(in crate::exception_query) struct Trace {
    /// `mov r32, fs:[0]` before registration.
    pub head_loads: BTreeSet<u64>,
    /// `push fs:[0]` before registration.
    pub head_pushes: BTreeSet<u64>,
    /// Writes of exact stack addresses before registration: (pc, offset
    /// from `ESP` at entry, bytes).
    pub pre_writes: BTreeSet<(u64, i32, i64)>,
    /// Writes of the stack at an unknown place before registration.
    pub blind_pre_writes: BTreeSet<u64>,
    /// Stores of the old head before registration.
    pub chain_stores: BTreeSet<u64>,
    /// `mov fs:[0], r32` restores.
    pub restores: BTreeSet<u64>,
    /// Loads of the record's `next`.
    pub next_loads: BTreeSet<u64>,
    /// State stores: offset from `ESP` at entry, bytes, whether a `mov`.
    pub state_stores: BTreeMap<u64, (i32, i64, bool)>,
    /// Instructions none of whose memory accesses can touch the record
    /// ([`RecordDisjoint`]).
    pub disjoint: BTreeMap<u64, RecordDisjoint>,
    /// Instructions where a value that may point into the record leaves the
    /// tracked registers (`step::escapes`): with one, no access is
    /// [`RecordDisjoint::NonStack`].
    pub escapes: BTreeSet<u64>,
    /// The lowest address an aligning alloca probe reached while
    /// registered, from `ESP` at entry (`step::call::probe_effect`): the
    /// frame's extent where `ESP` itself is not known after it.
    pub probe_floor: Option<i32>,
}

/// Why no memory access of an instruction can touch the registration record
/// (EH-FLOW E4b, the per-pc "record-disjoint" fact). An instruction without
/// one is not claimed: an index on a stack address, a stack address of
/// unknown offset, a call, a string operation, an `FS` operand.
///
/// The order is by strength: an instruction with both kinds of access has
/// the weaker ground.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum RecordDisjoint {
    /// Every access is at an exact frame offset (the proof's dataflow
    /// resolved it, on every path) whose bytes miss the record.
    Exact,
    /// Some access goes through registers that hold no stack address on any
    /// path (the proof's `Foreign`): a pointer from an argument, a load, a
    /// call's result, a constant. That it misses the record is the C++
    /// object-bounds assumption the state proof already rests on (see the
    /// `states` module): such an access stays in the object its pointer names, and
    /// no object of the program is the record. A stack address carried
    /// through memory is not followed by the dataflow, so this ground is
    /// that assumption, not the dataflow.
    NonStack,
}

/// Why a proven function's bookkeeping stays visible in C.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BookkeepingGap {
    /// A frame helper publishes the record.
    Helper,
    /// `push fs:[0]`: one instruction is the head read and a word's write.
    HeadPush { pc: u64 },
    /// Not exactly one registration.
    Registrations,
    /// A stack write at an unknown place before registration.
    BlindWrite { pc: u64 },
    /// The record's words are not written by exactly three whole-word
    /// writes before registration.
    Setup,
    /// The old head is stored somewhere other than the record.
    ChainStore { pc: u64 },
    /// A restore is not the inline `mov fs:[0], r32`.
    Restore { pc: u64 },
    /// A state store is not a `mov` of one byte or the whole word.
    StateStore { pc: u64 },
    /// One instruction is two accesses.
    SharedPc { pc: u64 },
}

impl BookkeepingGap {
    /// The gap's name, without its address.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Helper => "Helper",
            Self::HeadPush { .. } => "HeadPush",
            Self::Registrations => "Registrations",
            Self::BlindWrite { .. } => "BlindWrite",
            Self::Setup => "Setup",
            Self::ChainStore { .. } => "ChainStore",
            Self::Restore { .. } => "Restore",
            Self::StateStore { .. } => "StateStore",
            Self::SharedPc { .. } => "SharedPc",
        }
    }
}

/// The bookkeeping of a function whose record at `record` (from `ESP` at
/// entry) was proven, with its state word at `state` from the record's
/// start; or the gap.
pub(super) fn of(
    trace: &Trace,
    form: RegistrationForm,
    record: i32,
    state: i32,
    registrations: &BTreeSet<u64>,
    unregistrations: &BTreeSet<u64>,
) -> Result<Vec<CBookkeeping>, BookkeepingGap> {
    type G = BookkeepingGap;
    if !matches!(form, RegistrationForm::Inline) {
        return Err(G::Helper);
    }
    if let Some(&pc) = trace.head_pushes.first() {
        return Err(G::HeadPush { pc });
    }
    let [publish] = registrations.iter().copied().collect::<Vec<_>>()[..] else {
        return Err(G::Registrations);
    };
    if let Some(&pc) = trace.blind_pre_writes.first() {
        return Err(G::BlindWrite { pc });
    }
    let end = i64::from(record) + i64::from(RECORD_SIZE);
    let writers: Vec<(u64, i32, i64)> = trace
        .pre_writes
        .iter()
        .copied()
        .filter(|&(_, at, size)| i64::from(at) < end && i64::from(at) + size > i64::from(record))
        .collect();
    let words: BTreeSet<i32> = writers.iter().map(|&(_, at, _)| at - record).collect();
    let pcs: BTreeSet<u64> = writers.iter().map(|&(pc, ..)| pc).collect();
    if writers.len() != 3
        || pcs.len() != 3
        || writers.iter().any(|&(_, _, size)| size != 4)
        || words != BTreeSet::from([0, 4, 8])
    {
        return Err(G::Setup);
    }
    if let Some(&pc) = trace.chain_stores.iter().find(|pc| !pcs.contains(pc)) {
        return Err(G::ChainStore { pc });
    }
    if let Some(&pc) = unregistrations.iter().find(|pc| !trace.restores.contains(pc)) {
        return Err(G::Restore { pc });
    }
    let state_at = record + state;
    let mut keys = Vec::new();
    for (&pc, &(at, size, mov)) in &trace.state_stores {
        let access = match size {
            4 if mov && at == state_at => Access::FrameStore(i64::from(at)),
            1 if mov && (state_at..state_at + 4).contains(&at) => {
                Access::FrameStoreByte(i64::from(at))
            }
            _ => return Err(G::StateStore { pc }),
        };
        keys.push(CBookkeeping { pc, access });
    }
    let tag = |pc, access| CBookkeeping { pc, access };
    keys.extend(trace.head_loads.iter().map(|&pc| tag(pc, Access::HeadLoad)));
    keys.extend(writers.iter().map(|&(pc, at, _)| tag(pc, Access::FrameStore(i64::from(at)))));
    keys.push(tag(publish, Access::HeadStore));
    keys.extend(trace.next_loads.iter().map(|&pc| tag(pc, Access::FrameLoad(i64::from(record)))));
    keys.extend(unregistrations.iter().map(|&pc| tag(pc, Access::HeadStore)));
    keys.sort_unstable_by_key(|k| k.pc);
    if let Some(pair) = keys.windows(2).find(|w| w[0].pc == w[1].pc) {
        return Err(G::SharedPc { pc: pair[0].pc });
    }
    Ok(keys)
}

/// The state word's offset from the record's start.
pub(super) fn state_offset(place: &super::RecordPlace) -> i32 {
    in_record(place, place.state_disp)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REC: i32 = -16;
    const STATE: i32 = 8;

    /// `mov eax, fs:[0]; push -1; push h; push eax; mov fs:[0], esp`, a state
    /// store, `mov ecx, [ebp-0Ch]; mov fs:[0], ecx`.
    fn inline() -> (Trace, BTreeSet<u64>, BTreeSet<u64>) {
        let mut t = Trace::default();
        t.head_loads.insert(0x10);
        t.pre_writes.extend([(0x11, REC + 8, 4), (0x12, REC + 4, 4), (0x13, REC, 4)]);
        t.pre_writes.insert((0x0f, -4, 4)); // `push ebp`: not the record
        t.chain_stores.insert(0x13);
        t.state_stores.insert(0x20, (REC + STATE, 4, true));
        t.state_stores.insert(0x21, (REC + STATE, 1, true));
        t.next_loads.insert(0x30);
        t.restores.insert(0x31);
        (t, BTreeSet::from([0x14]), BTreeSet::from([0x31]))
    }

    fn run(
        t: &Trace,
        reg: &BTreeSet<u64>,
        unreg: &BTreeSet<u64>,
    ) -> Result<Vec<u64>, BookkeepingGap> {
        of(t, RegistrationForm::Inline, REC, STATE, reg, unreg)
            .map(|keys| keys.into_iter().map(|k| k.pc).collect())
    }

    #[test]
    fn the_inline_frame_is_named_whole() {
        let (t, reg, unreg) = inline();
        assert_eq!(
            run(&t, &reg, &unreg),
            Ok(vec![0x10, 0x11, 0x12, 0x13, 0x14, 0x20, 0x21, 0x30, 0x31])
        );
        let helper = RegistrationForm::Helper { helper: 0x40 };
        assert_eq!(of(&t, helper, REC, STATE, &reg, &unreg), Err(BookkeepingGap::Helper));
    }

    #[test]
    fn each_doubt_is_a_gap() {
        type G = BookkeepingGap;
        let (base, reg, unreg) = inline();
        let gap = |edit: &dyn Fn(&mut Trace)| {
            let mut t = inline().0;
            edit(&mut t);
            run(&t, &reg, &unreg).err()
        };
        assert!(run(&base, &reg, &unreg).is_ok());
        assert_eq!(
            gap(&|t| {
                t.head_pushes.insert(0x10);
            }),
            Some(G::HeadPush { pc: 0x10 })
        );
        assert_eq!(
            gap(&|t| {
                t.blind_pre_writes.insert(0x0e);
            }),
            Some(G::BlindWrite { pc: 0x0e })
        );
        assert_eq!(
            gap(&|t| {
                t.pre_writes.insert((0x15, REC + 2, 1));
            }),
            Some(G::Setup)
        );
        assert_eq!(
            gap(&|t| {
                t.pre_writes.remove(&(0x11, REC + 8, 4));
            }),
            Some(G::Setup)
        );
        assert_eq!(
            gap(&|t| {
                t.chain_stores.insert(0x16);
            }),
            Some(G::ChainStore { pc: 0x16 })
        );
        assert_eq!(
            gap(&|t| {
                t.restores.clear();
            }),
            Some(G::Restore { pc: 0x31 })
        );
        let or = (REC + STATE, 4, false);
        assert_eq!(
            gap(&|t| {
                t.state_stores.insert(0x22, or);
            }),
            Some(G::StateStore { pc: 0x22 })
        );
        let word = (REC + STATE, 2, true);
        assert_eq!(
            gap(&|t| {
                t.state_stores.insert(0x22, word);
            }),
            Some(G::StateStore { pc: 0x22 })
        );
        assert_eq!(
            gap(&|t| {
                t.next_loads.insert(0x31);
            }),
            Some(G::SharedPc { pc: 0x31 })
        );
        let two = BTreeSet::from([0x14, 0x15]);
        assert_eq!(run(&base, &two, &unreg), Err(G::Registrations));
    }
}
