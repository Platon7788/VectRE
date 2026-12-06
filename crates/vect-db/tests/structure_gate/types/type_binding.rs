//! Q0 1.5 identity helpers. PE/PDB identity, exact DBI owner, and
//! section-to-native PC mapping are prerequisites, not performed here.
//! Critically, these inputs contain no *predicted class*.
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Abi {
    X86Stack,
    Win64Slots,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Convention {
    C,
    Stdcall,
    Win64,
    Other,
}

pub fn supported_abi(
    bits: u16,
    convention: Convention,
    fixed: bool,
    no_hidden_or_adjusted: bool,
) -> Option<Abi> {
    if !fixed || !no_hidden_or_adjusted {
        return None;
    }
    match (bits, convention) {
        (32, Convention::C | Convention::Stdcall) => Some(Abi::X86Stack),
        (64, Convention::C | Convention::Win64) => Some(Abi::Win64Slots),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ArgKey {
    /// Entry ESP offset and whole ABI transport (not semantic type width).
    X86 { esp: i64, bytes: u8 },
    /// RCX/XMM0 etc. share the same logical argument slot.
    Win64(usize),
}

fn scalar_width(bytes: u8) -> Option<u8> {
    matches!(bytes, 1 | 2 | 4 | 8).then_some(bytes)
}

fn x86_transport(bytes: u8) -> Option<u8> {
    Some(scalar_width(bytes)?.max(4))
}

/// One result per reference prototype argument. None as input means
/// unavailable/unsupported ABI layout (e.g. by-value aggregate), not a
/// guessed scalar. x86 loses subsequent offsets; Win64 keeps positions.
pub fn reference_args(abi: Abi, scalar_bytes: &[Option<u8>]) -> Vec<Option<ArgKey>> {
    let mut esp = Some(4_i64);
    scalar_bytes
        .iter()
        .enumerate()
        .map(|(index, bytes)| match abi {
            Abi::Win64Slots => bytes.and_then(scalar_width).map(|_| ArgKey::Win64(index)),
            Abi::X86Stack => {
                let key = esp.zip(bytes.and_then(x86_transport));
                esp = key.and_then(|(o, w)| o.checked_add(i64::from(w)));
                key.map(|(esp, bytes)| ArgKey::X86 { esp, bytes })
            }
        })
        .collect()
}

#[derive(Clone, Copy, Debug)]
pub enum MachineArg {
    EntryStack {
        displacement: i64,
        value_bytes: u8,
    },
    /// Classify against actual ABI VarNodes (Abi.int_args or xmm(k)).
    Win64Gp(u8),
    Win64Xmm(u8),
    /// Requires independently proved incoming-value spill identity.
    /// A bare ParamLoc::Stack at +8..+32 is NOT sufficient.
    ProvenWin64Home {
        displacement: i64,
        arg: u8,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct PredictedArg {
    /// Stable measured parameter identification, also used by proven aliases.
    pub id: usize,
    pub location: MachineArg,
    /// This represents one whole transported argument, not a lane/word or
    /// doubtful overlapping spill. Does not assert inferred semantic width.
    pub whole: bool,
}

impl PredictedArg {
    fn key(self, abi: Abi) -> Option<ArgKey> {
        if !self.whole {
            return None;
        }
        match (abi, self.location) {
            (Abi::X86Stack, MachineArg::EntryStack { displacement, value_bytes })
                if displacement >= 4 && displacement % 4 == 0 =>
            {
                let bytes = x86_transport(value_bytes)?;
                displacement.checked_add(i64::from(bytes))?;
                Some(ArgKey::X86 { esp: displacement, bytes })
            }
            (Abi::Win64Slots, MachineArg::Win64Gp(k) | MachineArg::Win64Xmm(k)) if k < 4 => {
                Some(ArgKey::Win64(usize::from(k)))
            }
            (Abi::Win64Slots, MachineArg::EntryStack { displacement, .. })
                if displacement >= 40 && displacement % 8 == 0 =>
            {
                usize::try_from(displacement / 8 - 1).ok().map(ArgKey::Win64)
            }
            (Abi::Win64Slots, MachineArg::ProvenWin64Home { displacement, arg })
                if arg < 4 && displacement == 8 + 8 * i64::from(arg) =>
            {
                Some(ArgKey::Win64(usize::from(arg)))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArgBinding {
    Matched(usize),
    Unplaced,
    Missing,
    Ambiguous,
}

/// Distinct measured IDs at one key, shared IDs at different keys, and
/// partial overlap between x86 spans never resolve by type or iteration order.
pub fn bind_args(
    abi: Abi,
    expected: &[Option<ArgKey>],
    inferred: &[PredictedArg],
) -> Vec<ArgBinding> {
    let mut keys = BTreeMap::<ArgKey, BTreeSet<usize>>::new();
    let mut ids = BTreeMap::<usize, BTreeSet<ArgKey>>::new();
    let mut refs = BTreeMap::<ArgKey, usize>::new();
    for &arg in expected.iter().flatten() {
        *refs.entry(arg).or_default() += 1;
    }
    for &arg in inferred {
        if let Some(key) = arg.key(abi) {
            keys.entry(key).or_default().insert(arg.id);
            ids.entry(arg.id).or_default().insert(key);
        }
    }
    expected
        .iter()
        .map(|&proof| {
            let Some(key) = proof else { return ArgBinding::Unplaced };
            if refs[&key] != 1
                || refs.keys().chain(keys.keys()).any(|&other| key != other && overlap(key, other))
            {
                return ArgBinding::Ambiguous;
            }
            let Some(found) = keys.get(&key) else { return ArgBinding::Missing };
            let id = *found.first().expect("nonempty measured key");
            if found.len() == 1 && ids[&id].len() == 1 {
                ArgBinding::Matched(id)
            } else {
                ArgBinding::Ambiguous
            }
        })
        .collect()
}

fn overlap(a: ArgKey, b: ArgKey) -> bool {
    if let (ArgKey::X86 { esp: a, bytes: n }, ArgKey::X86 { esp: b, bytes: m }) = (a, b) {
        let (Some(a1), Some(b1)) = (a.checked_add(i64::from(n)), b.checked_add(i64::from(m)))
        else {
            return true;
        };
        a < b1 && b < a1
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pred(id: usize, location: MachineArg) -> PredictedArg {
        PredictedArg { id, location, whole: true }
    }
    #[test]
    fn win64_joins_by_position_not_by_bank_and_rejects_raw_homes() {
        let oracle = reference_args(Abi::Win64Slots, &[Some(8), Some(4), None, Some(8), Some(8)]);
        let observed = [
            pred(10, MachineArg::Win64Xmm(0)),
            pred(11, MachineArg::EntryStack { displacement: 16, value_bytes: 8 }),
            pred(12, MachineArg::Win64Gp(3)),
            pred(12, MachineArg::ProvenWin64Home { displacement: 32, arg: 3 }),
            pred(13, MachineArg::EntryStack { displacement: 40, value_bytes: 8 }),
        ];
        assert_eq!(
            bind_args(Abi::Win64Slots, &oracle, &observed),
            [
                ArgBinding::Matched(10),
                ArgBinding::Missing,
                ArgBinding::Unplaced,
                ArgBinding::Matched(12),
                ArgBinding::Matched(13),
            ]
        );
        let conflict = [pred(10, MachineArg::Win64Xmm(0)), pred(20, MachineArg::Win64Gp(0))];
        assert_eq!(bind_args(Abi::Win64Slots, &oracle[..1], &conflict), [ArgBinding::Ambiguous]);
        let shared = [pred(10, MachineArg::Win64Xmm(0)), pred(10, MachineArg::Win64Gp(1))];
        assert_eq!(bind_args(Abi::Win64Slots, &oracle[..2], &shared), [ArgBinding::Ambiguous; 2]);
    }
    #[test]
    fn x86_transport_rejects_a_split_argument_and_unproved_later_offsets() {
        let args = reference_args(Abi::X86Stack, &[Some(1), Some(8), Some(4), None, Some(4)]);
        let at = |id, displacement, value_bytes| {
            pred(id, MachineArg::EntryStack { displacement, value_bytes })
        };
        assert_eq!(
            bind_args(
                Abi::X86Stack,
                &args,
                &[at(1, 4, 4), at(2, 8, 4), at(3, 12, 4), at(4, 16, 4),]
            ),
            [
                ArgBinding::Matched(1),
                ArgBinding::Ambiguous,
                ArgBinding::Matched(4),
                ArgBinding::Unplaced,
                ArgBinding::Unplaced,
            ]
        );
        assert_eq!(supported_abi(32, Convention::Other, true, true), None);
        assert_eq!(supported_abi(64, Convention::C, false, true), None);
        assert_eq!(supported_abi(32, Convention::C, true, false), None);
    }
}
