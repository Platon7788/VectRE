//! Decode definition ranges without confusing gaps with live instructions.
use pdb2::{AddressGap, AddressRange, Symbol, SymbolData};

use super::{PdbCodeRange, PdbLocalLifetime, PdbLocalLocation, PdbLocalStorage};

const S_DEFRANGE: u16 = 0x113f;
const S_DEFRANGE_SUBFIELD: u16 = 0x1140;
const S_DEFRANGE_REGISTER: u16 = 0x1141;
const S_DEFRANGE_FRAMEPOINTER_REL: u16 = 0x1142;
const S_DEFRANGE_SUBFIELD_REGISTER: u16 = 0x1143;
const S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE: u16 = 0x1144;
const S_DEFRANGE_REGISTER_REL: u16 = 0x1145;

pub(super) fn is_range(kind: u16) -> bool {
    // Obsolete, HLSL, DPC and indirect variants are explicit unhandled records,
    // not the end of a modern local's consecutive location run.
    matches!(
        kind,
        0x1134 | 0x1135 | S_DEFRANGE..=S_DEFRANGE_REGISTER_REL | 0x1150 | 0x1157 | 0x1177
    )
}

fn known_shape(kind: u16, size: usize) -> bool {
    let header = match kind {
        S_DEFRANGE | S_DEFRANGE_REGISTER | S_DEFRANGE_FRAMEPOINTER_REL => 14,
        S_DEFRANGE_SUBFIELD | S_DEFRANGE_SUBFIELD_REGISTER | S_DEFRANGE_REGISTER_REL => 18,
        S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE => return size == 6,
        _ => return false,
    };
    // Size includes the kind, not the length field. pdb2 derives the gap
    // count from this size, so validate the fixed header before invoking it.
    size.checked_sub(header).is_some_and(|tail| tail.is_multiple_of(4))
}

pub(super) fn read(symbol: &Symbol<'_>) -> Option<PdbLocalLocation> {
    if !known_shape(symbol.raw_kind(), symbol.raw_bytes().len()) {
        return None;
    }
    use PdbLocalStorage::{FramePointerRelative, Program, Register, RegisterRelative};
    let (storage, range, gaps, piece_offset, may_have_no_name) = match symbol.parse().ok()? {
        SymbolData::DefRange(r) => (Program(r.program), r.range, r.gaps, None, false),
        SymbolData::DefRangeSubField(r) => {
            (Program(r.program), r.range, r.gaps, Some(r.parent_offset), false)
        }
        SymbolData::DefRangeRegister(r) => {
            (Register(r.register.0), r.range, r.gaps, None, r.flags.maybe)
        }
        SymbolData::DefRangeFramePointerRelative(r) => {
            (FramePointerRelative(r.offset), r.range, r.gaps, None, false)
        }
        SymbolData::DefRangeSubFieldRegister(r) => {
            (Register(r.register.0), r.range, r.gaps, Some(r.offset), r.flags.maybe)
        }
        SymbolData::DefRangeRegisterRelative(r) => (
            RegisterRelative { register: r.base_register.0, displacement: r.offset_base_pointer },
            r.range,
            r.gaps,
            (r.spilled_udt_member != 0 || r.offset_parent != 0)
                .then_some(u32::from(r.offset_parent)),
            false,
        ),
        SymbolData::DefRangeFramePointerRelativeFullScope(r) => {
            return Some(PdbLocalLocation {
                storage: FramePointerRelative(r.offset),
                lifetime: PdbLocalLifetime::FullScope,
                piece_offset: None,
                may_have_no_name: false,
            });
        }
        _ => return None,
    };
    Some(PdbLocalLocation {
        storage,
        lifetime: PdbLocalLifetime::Ranges(without_gaps(range, &gaps)?),
        piece_offset,
        may_have_no_name,
    })
}

fn without_gaps(range: AddressRange, gaps: &[AddressGap]) -> Option<Vec<PdbCodeRange>> {
    let section = range.offset.section;
    if section == 0 {
        return None;
    }
    let base = range.offset.offset;
    let size = u32::from(range.cb_range);
    let end = base.checked_add(size)?;
    let mut intervals = Vec::new();
    let mut pos = 0;
    for gap in gaps {
        let start = u32::from(gap.gap_start_offset);
        let stop = start + u32::from(gap.cb_range);
        if start < pos || stop > size {
            return None;
        }
        if start != stop {
            if start > pos {
                intervals.push(PdbCodeRange { section, start: base + pos, end: base + start });
            }
            pos = stop;
        }
    }
    if base + pos < end {
        intervals.push(PdbCodeRange { section, start: base + pos, end });
    }
    Some(intervals)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pdb2::PdbInternalSectionOffset;

    #[test]
    fn header_sizes_bound_known_range_decoders() {
        for kind in S_DEFRANGE..=S_DEFRANGE_REGISTER_REL {
            let accepted: Vec<_> = (0..24).filter(|&size| known_shape(kind, size)).collect();
            let expected: &[usize] = match kind {
                S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE => &[6],
                S_DEFRANGE_SUBFIELD | S_DEFRANGE_SUBFIELD_REGISTER | S_DEFRANGE_REGISTER_REL => {
                    &[18, 22]
                }
                _ => &[14, 18, 22],
            };
            assert_eq!(accepted, expected);
        }
        assert!(!known_shape(0x1177, 18));
    }

    #[test]
    fn invalid_or_empty_interval_is_not_represented_as_live() {
        let make = |offset, cb_range| AddressRange {
            offset: PdbInternalSectionOffset { section: 1, offset },
            cb_range,
        };
        let gap = |gap_start_offset, cb_range| AddressGap { gap_start_offset, cb_range };
        assert_eq!(without_gaps(make(u32::MAX, 1), &[]), None);
        assert_eq!(without_gaps(make(0, 3), &[gap(2, 2)]), None);
        assert_eq!(without_gaps(make(0, 3), &[gap(1, 2), gap(1, 1)]), None);
        assert_eq!(without_gaps(make(0, 3), &[gap(0, 3)]), Some(vec![]));
        assert_eq!(without_gaps(make(6, 0), &[]), Some(vec![]));
    }
}
