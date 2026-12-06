//! FLAG-1: compare the oracle policy with iced metadata without executing a guest.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, RflagsBits};
use remu64::Flags;

#[path = "../oracle/undefined_flags.rs"]
mod flag_policy;

use super::{count_cases::count_cases, covered, hints, intrinsics};
use flag_policy::undefined_flags;

const DOMAIN: &[(Flags, u32, &str)] = &[
    (Flags::CF, RflagsBits::CF, "CF"),
    (Flags::PF, RflagsBits::PF, "PF"),
    (Flags::AF, RflagsBits::AF, "AF"),
    (Flags::ZF, RflagsBits::ZF, "ZF"),
    (Flags::SF, RflagsBits::SF, "SF"),
    (Flags::DF, RflagsBits::DF, "DF"),
    (Flags::OF, RflagsBits::OF, "OF"),
];

// Every exception is keyed on the exact decoded encoding, count form and masks.
// Multiple register/memory witnesses may share a key only if their masks agree.
const DISAGREEMENTS: &str = include_str!("flag-disagreements.tsv");
const CEILING: usize = 31;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Count {
    Unrelated,
    ImplicitOne,
    Immediate(u8),
    Cl,
}

impl std::fmt::Display for Count {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unrelated => out.write_str("-"),
            Self::ImplicitOne => out.write_str("implicit-one"),
            Self::Immediate(n) => write!(out, "imm:{n}"),
            Self::Cl => out.write_str("cl"),
        }
    }
}

fn count_form(insn: &Instruction, encoded_immediate_size: usize) -> Count {
    use iced_x86::Mnemonic as M;
    let slot = match insn.mnemonic() {
        M::Rol | M::Ror | M::Rcl | M::Rcr | M::Shl | M::Shr | M::Sar => 1,
        M::Shld | M::Shrd => 2,
        _ => return Count::Unrelated,
    };
    match insn.op_kind(slot) {
        OpKind::Register => {
            assert_eq!(insn.op_register(slot), iced_x86::Register::CL, "{:?}", insn.code());
            Count::Cl
        }
        OpKind::Immediate8 => {
            // Both the D0/D1 implied-one and C0/C1 imm8 encodings decode to an
            // Immediate8 operand. Constant offsets distinguish actual bytes.
            if encoded_immediate_size == 0 {
                assert_eq!(insn.immediate8(), 1, "implied count must be one");
                Count::ImplicitOne
            } else {
                assert_eq!(encoded_immediate_size, 1, "count must be a byte");
                Count::Immediate(insn.immediate8())
            }
        }
        kind => panic!("unexpected count operand {kind:?} for {:?}", insn.code()),
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    bits: u32,
    code: Code,
    count: Count,
}

fn oracle_bits(mask: Flags) -> u32 {
    let represented = DOMAIN.iter().fold(Flags::empty(), |all, &(flag, _, _)| all | flag);
    assert!(
        (mask - represented).is_empty(),
        "oracle flags outside the comparison domain: {mask:?}"
    );
    DOMAIN.iter().fold(0, |all, &(flag, iced, _)| all | if mask.contains(flag) { iced } else { 0 })
}

fn flag_names(mask: u32) -> String {
    let mut names = Vec::new();
    let mut used = 0;
    for &(_, bit, name) in DOMAIN {
        used |= bit;
        if mask & bit != 0 {
            names.push(name.to_string());
        }
    }
    if mask & !used != 0 {
        names.push(format!("outside:{:#x}", mask & !used));
    }
    if names.is_empty() { "-".to_string() } else { names.join("+") }
}

#[test]
fn bit_test_family_marks_vendor_specific_zf_unknown_but_compares_cf() {
    let family = [Mnemonic::Bt, Mnemonic::Btc, Mnemonic::Btr, Mnemonic::Bts];
    let expected =
        RflagsBits::PF | RflagsBits::AF | RflagsBits::ZF | RflagsBits::SF | RflagsBits::OF;
    for bits in [32, 64] {
        let mut seen = [false; 4];
        for (name, bytes) in covered(bits) {
            let insn = Decoder::with_ip(bits, &bytes, 0x1000, DecoderOptions::NONE).decode();
            if let Some(i) = family.iter().position(|&mnemonic| mnemonic == insn.mnemonic()) {
                seen[i] = true;
                let observed = oracle_bits(undefined_flags(&insn));
                assert_eq!(
                    observed,
                    expected,
                    "FLAG-1 {bits} {name}: {} != {}",
                    flag_names(observed),
                    flag_names(expected)
                );
            }
        }
        assert!(
            seen.into_iter().all(|present| present),
            "FLAG-1 lost a {bits}-bit BT family member"
        );
    }
}

fn census() -> (usize, BTreeMap<Key, (u32, u32)>) {
    let mut observed = BTreeMap::new();
    let mut count = 0;
    for bits in [32, 64] {
        let cases = covered(bits)
            .into_iter()
            .chain(intrinsics(bits))
            .chain(hints(bits))
            .chain(count_cases(bits));
        for (name, bytes) in cases {
            let mut decoder = Decoder::with_ip(bits, &bytes, 0x1000, DecoderOptions::NONE);
            let insn = decoder.decode();
            assert_ne!(insn.code(), Code::INVALID, "FLAG-1 {bits} {name}: {bytes:02x?}");
            // Conditional transfer fixtures append a label target NOP. The
            // coverage test lifts only the first instruction, so do we.
            let key = Key {
                bits,
                code: insn.code(),
                count: count_form(&insn, decoder.get_constant_offsets(&insn).immediate_size()),
            };
            let masks = (oracle_bits(undefined_flags(&insn)), insn.rflags_undefined());
            if let Some(first) = observed.insert(key, masks) {
                assert_eq!(
                    first, masks,
                    "FLAG-1 ambiguous observation {key:?}, {name}: {bytes:02x?}"
                );
            }
            count += 1;
        }
    }
    (count, observed)
}

#[test]
fn undefined_flags_match_iced_or_have_an_exact_reviewed_reason() {
    let (observations, observed) = census();
    let forms: BTreeSet<_> = observed.keys().map(|key| (key.bits, key.code)).collect();
    let mut counts = [0; 2];
    for (bits, _) in forms {
        counts[usize::from(bits == 64)] += 1;
    }
    let actual: BTreeSet<_> = observed
        .iter()
        .filter(|&(_, &(oracle, iced))| oracle != iced)
        .map(|(key, &(oracle, iced))| {
            format!(
                "{}\t{:?}\t{}\t{}\t{}",
                key.bits,
                key.code,
                key.count,
                flag_names(oracle),
                flag_names(iced)
            )
        })
        .collect();
    let mut expected = BTreeSet::new();
    for line in DISAGREEMENTS.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let (key, reason) = line.rsplit_once('\t').expect("FLAG-1 ledger row needs a reason");
        assert_eq!(key.split('\t').count(), 5, "malformed FLAG-1 key: {line}");
        assert!(
            matches!(reason, "SDM-RCL-FULL-RING" | "SDM-RCL-MASKED-COUNT" | "SDM-APM-BT-ZF"),
            "unknown FLAG-1 architecture reason: {line}"
        );
        assert!(expected.insert(key.to_string()), "duplicate FLAG-1 ledger row: {line}");
    }
    let new = actual.difference(&expected).cloned().collect::<Vec<_>>().join("\n");
    let stale = expected.difference(&actual).cloned().collect::<Vec<_>>().join("\n");
    println!(
        "FLAG-1: {observations} decoded case(s), {} distinct variants, {} PE32 and {} PE64 Code(s), {} disagreements (ceiling {CEILING})",
        observed.len(),
        counts[0],
        counts[1],
        actual.len()
    );
    assert!(counts[0] >= 337 && counts[1] >= 384, "FLAG-1 coverage shrank: {counts:?}");
    assert!(
        observations >= 1742 && observed.len() >= 1105,
        "FLAG-1 lost a fixture or count variant"
    );
    assert!(
        actual == expected && actual.len() <= CEILING,
        "FLAG-1 disagreement ledger diverges (observed {}, ceiling {CEILING}); columns: bits, Code, count, oracle, iced\nunexplained:\n{new}\nstale:\n{stale}",
        actual.len()
    );
}
