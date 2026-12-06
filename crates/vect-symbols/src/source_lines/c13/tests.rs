use super::*;

fn subsection(kind: u32, payload: &[u8]) -> Vec<u8> {
    [
        kind.to_le_bytes().as_slice(),
        u32::try_from(payload.len()).unwrap().to_le_bytes().as_slice(),
        payload,
    ]
    .concat()
}

fn contribution(section: u16, start: u32, len: u32, flags: u16) -> Vec<u8> {
    [
        start.to_le_bytes().as_slice(),
        section.to_le_bytes().as_slice(),
        flags.to_le_bytes().as_slice(),
        len.to_le_bytes().as_slice(),
    ]
    .concat()
}

fn block(file: u32, rows: &[(u32, u32)], columns: bool) -> Vec<u8> {
    let count = u32::try_from(rows.len()).unwrap();
    let size = 12 + count * if columns { 12 } else { 8 };
    let mut out = [file.to_le_bytes(), count.to_le_bytes(), size.to_le_bytes()].concat();
    for &(offset, flags) in rows {
        out.extend(offset.to_le_bytes());
        out.extend(flags.to_le_bytes());
    }
    if columns {
        out.extend(std::iter::repeat_n(0, rows.len() * 4));
    }
    out
}

fn span(section: u16, start: u32, end: u32, file: u32) -> Span {
    Span { section, start, end, file: pdb2::FileIndex(file) }
}

#[test]
fn overlapping_subsections_and_duplicate_starts_survive() {
    let mut c13 = subsection(0xf4, &[0; 8]); // Framed but not owned by this decoder.
    for (start, size, file) in [(12, 8, 24), (10, 4, 8), (10, 7, 16)] {
        let data = [contribution(1, start, size, 0), block(file, &[(0, 3)], false)].concat();
        c13.extend(subsection(0xf2, &data));
    }
    let data = [contribution(2, 10, 2, 0), block(32, &[(0, 4)], false)].concat();
    c13.extend(subsection(0xf2, &data));
    assert_eq!(
        lines(&c13).unwrap(),
        [span(1, 10, 14, 8), span(1, 10, 17, 16), span(1, 12, 20, 24), span(2, 10, 12, 32)]
    );
}

#[test]
fn interleaved_blocks_switch_origin_at_each_distinct_offset() {
    let data = [
        contribution(1, 100, 12, 1),
        block(8, &[(1, 3), (6, 8)], true),
        block(16, &[(4, 5), (6, 9)], true),
    ]
    .concat();
    assert_eq!(
        lines(&subsection(0xf2, &data)).unwrap(),
        [span(1, 101, 104, 8), span(1, 104, 106, 16), span(1, 106, 112, 8), span(1, 106, 112, 16)]
    );
}

#[test]
fn debugger_markers_are_not_an_owner_and_do_not_cut_real_lines() {
    let data = [
        contribution(1, 20, 8, 0),
        block(8, &[(1, 0x80fe_efee), (4, 0x00f0_0f00)], false),
        block(24, &[(3, 10)], false),
    ]
    .concat();
    assert_eq!(lines(&subsection(0xf2, &data)).unwrap(), [span(1, 23, 28, 24)]);
}

#[test]
fn rejects_truncated_and_unexplained_payload() {
    let data = [contribution(1, 8, 8, 0), block(16, &[(0, 1)], false)].concat();
    let c13 = subsection(0xf2, &data);
    assert!(matches!(lines(&c13[..7]), Err(pdb2::Error::UnexpectedEof)));
    assert!(matches!(lines(&c13[..c13.len() - 1]), Err(pdb2::Error::UnexpectedEof)));

    let mut padded = data;
    padded[20..24].copy_from_slice(&24u32.to_le_bytes());
    padded.extend([0; 4]);
    assert!(matches!(lines(&subsection(0xf2, &padded)), Err(pdb2::Error::InvalidStreamLength(_))));
}

#[test]
fn refuses_bad_block_count_and_missing_columns() {
    let mut small = block(16, &[(0, 4)], false);
    small[8..12].copy_from_slice(&11u32.to_le_bytes());
    let data = [contribution(1, 0, 8, 0), small].concat();
    assert!(matches!(lines(&subsection(0xf2, &data)), Err(pdb2::Error::InvalidStreamLength(_))));

    let mut huge = block(16, &[(0, 4)], false);
    huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    let data = [contribution(1, 0, 8, 0), huge].concat();
    assert!(matches!(lines(&subsection(0xf2, &data)), Err(pdb2::Error::InvalidStreamLength(_))));

    let data = [contribution(1, 0, 8, 1), block(16, &[(0, 4)], false)].concat();
    assert!(matches!(lines(&subsection(0xf2, &data)), Err(pdb2::Error::InvalidStreamLength(_))));
}

#[test]
fn refuses_unknown_flags_overflow_and_out_of_contribution_addresses() {
    let data = [contribution(1, 0, 8, 2), block(16, &[(0, 4)], false)].concat();
    assert!(matches!(lines(&subsection(0xf2, &data)), Err(pdb2::Error::UnimplementedFeature(_))));

    for (base, count, off) in [(u32::MAX - 2, 4, 0), (0, 8, 9)] {
        let data = [contribution(1, base, count, 0), block(16, &[(off, 4)], false)].concat();
        assert!(matches!(
            lines(&subsection(0xf2, &data)),
            Err(pdb2::Error::InvalidStreamLength(_))
        ));
    }
}
