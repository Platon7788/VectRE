//! Q0 parameter binding: match machine placement before comparing class.
use std::collections::BTreeMap;

use vect_decomp::abi::Abi as NativeAbi;
use vect_decomp::c_print::{DeclPlace, DeclType, TypeObservation};
use vect_decomp::signature::ParamLoc;
use vect_symbols::{TpiGraph, TpiProto};

use super::type_binding::{self as bind, ArgBinding, MachineArg, PredictedArg};
use super::type_score::{Class, Evidence};
use super::type_truth::{self, ordinary_prototype};

pub(super) struct ParameterEvidence {
    pub(super) inferred: Evidence,
    pub(super) inferred_id: Option<String>,
}

/// One result per exact TPI argument. Unsupported ABI and missing output
/// stay Unknown rows: neither affects the denominator or changes truth.
pub(super) fn project(
    proto: &TpiProto,
    graph: &TpiGraph,
    bits: u32,
    report: Option<&[TypeObservation]>,
) -> Vec<ParameterEvidence> {
    let fill = |reason| (0..proto.args.len()).map(|_| unknown(reason)).collect();
    if !ordinary_prototype(proto, graph, bits) {
        return fill("unsupported_or_unproved_reference_abi");
    }
    let Some(report) = report else {
        return fill("stripped_output_unavailable");
    };
    let convention = match (bits, proto.call) {
        (64, 0) => bind::Convention::Win64,
        (32, 0) => bind::Convention::C,
        (32, 7) => bind::Convention::Stdcall,
        _ => bind::Convention::Other,
    };
    let Some(abi) =
        u16::try_from(bits).ok().and_then(|bits| bind::supported_abi(bits, convention, true, true))
    else {
        return fill("unsupported_machine");
    };
    let sizes: Vec<_> = proto
        .args
        .iter()
        .map(|&type_index| {
            let desc = type_truth::class(graph, type_index).ok()?;
            // The printer's ABI carrier for by-value aggregate, when indirect,
            // is not evidence that the C parameter itself has pointer type.
            if desc.class == Class::Aggregate { None } else { u8::try_from(desc.bytes).ok() }
        })
        .collect();
    let keys = bind::reference_args(abi, &sizes);
    let native = NativeAbi::for_bits(bits);
    let mut found = BTreeMap::<usize, Option<&TypeObservation>>::new();
    let mut predicted = Vec::new();
    for row in report {
        let DeclPlace::Parameter { index, loc, storage_bytes } = row.place else { continue };
        let Some(location) = machine_placement(&native, loc, storage_bytes) else { continue };
        // A duplicated declaration ID is ambiguous even at one slot.
        found.entry(index).and_modify(|slot| *slot = None).or_insert(Some(row));
        predicted.push(PredictedArg { id: index, location, whole: true });
    }
    bind::bind_args(abi, &keys, &predicted)
        .into_iter()
        .zip(keys)
        .map(|(binding, key)| match binding {
            ArgBinding::Matched(id) => match found.get(&id).copied().flatten() {
                Some(row) => ParameterEvidence {
                    inferred: observed_class(row.ty),
                    inferred_id: Some(format!("{key:?}/{:?}", row.place)),
                },
                None => unknown("ambiguous_measured_declaration"),
            },
            ArgBinding::Unplaced => unknown("unproved_reference_placement"),
            ArgBinding::Missing => unknown("no_measured_abi_placement"),
            ArgBinding::Ambiguous => unknown("ambiguous_abi_placement"),
        })
        .collect()
}

fn machine_placement(native: &NativeAbi, loc: ParamLoc, storage_bytes: u16) -> Option<MachineArg> {
    match loc {
        ParamLoc::Stack { offset } => Some(MachineArg::EntryStack {
            displacement: offset,
            value_bytes: u8::try_from(storage_bytes).ok()?,
        }),
        ParamLoc::Reg(v) if native.bits == 64 && v.size != 0 => {
            let at =
                |bank: &[vect_ir::Varnode]| -> Option<u8> {
                    u8::try_from(bank.iter().position(|r| {
                        v.space == r.space && v.offset == r.offset && v.size <= r.size
                    })?)
                    .ok()
                };
            match (at(native.int_args), at(native.float_args)) {
                (Some(i), None) => Some(MachineArg::Win64Gp(i)),
                (None, Some(i)) => Some(MachineArg::Win64Xmm(i)),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn observed_class(ty: DeclType) -> Evidence {
    match ty {
        DeclType::Unknown => Evidence::Unknown("printed_type_not_proved".into()),
        DeclType::Pointer => Evidence::Known(Class::Ptr),
        DeclType::Int { signed, bytes } => Evidence::Known(Class::Int { signed, bits: bytes * 8 }),
        DeclType::Float { bytes } => Evidence::Known(Class::Float(bytes * 8)),
    }
}

fn unknown(reason: &str) -> ParameterEvidence {
    ParameterEvidence { inferred: Evidence::Unknown(reason.into()), inferred_id: None }
}
