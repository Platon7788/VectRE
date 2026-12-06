//! Checked source-ownership spans from raw CodeView C13 LINES contributions.
//!
//! The module consumer supplies the C13 slice and resolves file indices. No
//! file paths are decoded or opened here. Contributions can overlap after
//! ICF: unlike the scoped pdb2 line iterator, retain every contribution.

use pdb2::{Error, FileIndex};

const LINES: u32 = 0xf2;
const IGNORE: u32 = 0x8000_0000;
const HAVE_COLUMNS: u16 = 1;
const BLOCK_HEADER: usize = 12;
const LINE: usize = 8;
const COLUMN: usize = 4;
const LINE_NUMBER: u32 = 0x00ff_ffff;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Span {
    pub(super) section: u16,
    pub(super) start: u32,
    pub(super) end: u32,
    pub(super) file: FileIndex,
}

pub(super) fn lines(mut c13: &[u8]) -> Result<Vec<Span>, Error> {
    let mut out = Vec::new();
    while !c13.is_empty() {
        let kind = read_u32(&mut c13)?;
        let size = read_u32(&mut c13)? as usize;
        let payload = take(&mut c13, size)?;
        match kind {
            LINES => contribution(payload, &mut out)?,
            // Non-line subsections have their own payload grammar; only
            // their framing is relevant here. IGNORE is a stock C13 kind.
            0xf1 | 0xf3..=0xfd | IGNORE => {}
            other => return Err(Error::UnimplementedDebugSubsection(other)),
        }
    }
    out.sort_unstable_by_key(|s| (s.section, s.start, s.end, s.file));
    Ok(out)
}

fn contribution(mut data: &[u8], out: &mut Vec<Span>) -> Result<(), Error> {
    let base = read_u32(&mut data)?;
    let section = read_u16(&mut data)?;
    let flags = read_u16(&mut data)?;
    let code_size = read_u32(&mut data)?;
    if section == 0 {
        return Err(Error::InvalidStreamLength("C13 LINES section"));
    }
    if flags & !HAVE_COLUMNS != 0 {
        return Err(Error::UnimplementedFeature("C13 LINES flags"));
    }
    let end = base.checked_add(code_size).ok_or(Error::InvalidStreamLength("C13 LINES extent"))?;
    let stride = if flags & HAVE_COLUMNS != 0 { LINE + COLUMN } else { LINE };
    let mut rows = Vec::new();
    while !data.is_empty() {
        let file = FileIndex(read_u32(&mut data)?);
        let count = read_u32(&mut data)? as usize;
        let block_size = read_u32(&mut data)? as usize;
        let row_bytes =
            count.checked_mul(stride).ok_or(Error::InvalidStreamLength("C13 LINES count"))?;
        if block_size.checked_sub(BLOCK_HEADER) != Some(row_bytes) {
            return Err(Error::InvalidStreamLength("C13 LINES block"));
        }
        let block = take(&mut data, row_bytes)?;
        // The column table is separate, not interleaved with line records.
        // Its full size was accounted for above, but it does not own bytes.
        let mut line_data = &block[..count * LINE];
        while !line_data.is_empty() {
            let offset = read_u32(&mut line_data)?;
            let number = read_u32(&mut line_data)? & LINE_NUMBER;
            if offset > code_size {
                return Err(Error::InvalidStreamLength("C13 LINES offset"));
            }
            // Stock CodeView debugger hints: never source-owner evidence;
            // like pdb2, do not terminate a numbered line on these hints.
            if matches!(number, 0xfe_efee | 0xf0_0f00) {
                continue;
            }
            // An unnumbered row bounds preceding evidence without
            // claiming ownership itself. code_size may denote a boundary
            // with no bytes; checked contribution end bounds this sum.
            rows.push((base + offset, (number != 0).then_some(file)));
        }
    }

    // File blocks can interleave by instruction address. The next distinct
    // offset bounds every record at this address, even when two files have
    // simultaneous rows. Do not silently pick between those owners.
    rows.sort_unstable();
    let mut remaining = rows.as_slice();
    while let Some(&(start, _)) = remaining.first() {
        let n = remaining.partition_point(|(offset, _)| *offset == start);
        let (group, tail) = remaining.split_at(n);
        let end = tail.first().map_or(end, |&(offset, _)| offset);
        if start < end {
            out.extend(
                group
                    .iter()
                    .filter_map(|&(_, file)| Some(Span { section, start, end, file: file? })),
            );
        }
        remaining = tail;
    }
    Ok(())
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8], Error> {
    let (front, rest) = input.split_at_checked(size).ok_or(Error::UnexpectedEof)?;
    *input = rest;
    Ok(front)
}

fn read<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (bytes, rest) = input.split_first_chunk().ok_or(Error::UnexpectedEof)?;
    *input = rest;
    Ok(*bytes)
}

fn read_u16(input: &mut &[u8]) -> Result<u16, Error> {
    read(input).map(u16::from_le_bytes)
}

fn read_u32(input: &mut &[u8]) -> Result<u32, Error> {
    read(input).map(u32::from_le_bytes)
}

#[cfg(test)]
mod tests;
