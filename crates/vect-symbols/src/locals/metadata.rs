//! Procedure-scoped facts, independent of names, ABI layout and input paths.
use std::collections::{BTreeMap, BTreeSet};

use pdb2::{Error, FallibleIterator, IdData, PDB, Source, Symbol, SymbolData};

use super::{PdbFrameEvidence, PdbFrameProcedure, PdbProcedureLocals, PdbProcedurePrototype};

pub(super) const S_FRAMEPROC: u16 = 0x1012;
const LF_FUNC_ID: u16 = 0x1601;
const LF_MFUNC_ID: u16 = 0x1602;

pub(super) fn local_index(n: u32) -> bool {
    (0x1000..0x8000_0000).contains(&n)
}

pub(super) fn resolve_ipi<'s, S: Source<'s> + 's>(
    pdb: &mut PDB<'s, S>,
    procedures: &mut [PdbProcedureLocals],
) -> pdb2::Result<()> {
    let ids: BTreeSet<_> = procedures
        .iter()
        .filter_map(|proc| match proc.prototype {
            PdbProcedurePrototype::Ipi { id, .. } if local_index(id) => Some(id),
            _ => None,
        })
        .collect();
    if ids.is_empty() {
        return Ok(());
    }

    let info = match pdb.id_information() {
        Ok(info) => info,
        Err(Error::StreamNotFound(_)) => return Ok(()),
        Err(error) => return Err(error),
    };
    let mut resolved = BTreeMap::new();
    let mut items = info.iter();
    while let Some(item) = items.next()? {
        let id = item.index().0;
        if !ids.contains(&id) {
            continue;
        }
        if item.len() < 2 {
            return Err(Error::TypeTooShort);
        }
        let tpi = match item.raw_kind() {
            LF_FUNC_ID => {
                let IdData::Function(f) = item.parse()? else { continue };
                f.function_type.0
            }
            LF_MFUNC_ID => {
                let IdData::MemberFunction(f) = item.parse()? else { continue };
                f.function_type.0
            }
            _ => continue,
        };
        if local_index(tpi) {
            resolved.insert(id, tpi);
        }
    }

    for procedure in procedures {
        if let PdbProcedurePrototype::Ipi { id, tpi } = &mut procedure.prototype {
            *tpi = resolved.get(id).copied();
        }
    }
    Ok(())
}

pub(super) fn read_frame(symbol: &Symbol<'_>) -> Option<PdbFrameProcedure> {
    // Includes kind (2), four DWORDs, the exception section offset (6),
    // flags (4), and either no padding or two alignment bytes.
    // The pinned parser does not check the trailing bytes itself.
    let padding = symbol.raw_bytes().get(28..)?;
    if !matches!(padding, [] | [0, 0] | [0xf2, 0xf1]) {
        return None;
    }
    let SymbolData::FrameProcedure(frame) = symbol.parse().ok()? else { return None };
    Some(PdbFrameProcedure {
        record: symbol.index().0,
        frame_bytes: frame.frame_byte_count,
        callee_saved_register_bytes: frame.callee_save_registers_byte_count,
        padding_bytes: frame.padding_byte_count,
        padding_offset: frame.offset_padding,
        encoded_local_base: frame.flags.encoded_local_base_pointer,
        encoded_parameter_base: frame.flags.encoded_param_base_pointer,
    })
}

pub(super) fn observe_frame(frame: &mut PdbFrameEvidence, observed: Option<PdbFrameProcedure>) {
    *frame = match (&*frame, observed) {
        (PdbFrameEvidence::Missing, Some(meta)) => PdbFrameEvidence::Recorded(meta),
        _ => PdbFrameEvidence::Refused,
    };
}
