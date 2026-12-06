//! Checked subset of the modern DBI header; excludes transformed coordinates.
use pdb2::Error;

const HEADER: usize = 64;
const OPTIONAL_SIZE: usize = 48;
const OMITTED: u16 = u16::MAX;

pub(super) fn require_native(bytes: &[u8]) -> pdb2::Result<()> {
    // DBI stream 3: NewDBIHdr, followed by its named substreams; the
    // optional debug-index table comes last. Its offset is the sum of
    // ModInfo, SecContrib, SectionMap, FileInfo, TypeServer and EC sizes.
    if u32_at(bytes, 0)? != u32::MAX {
        return Err(Error::UnimplementedFeature("pre-modern DBI provenance"));
    }
    let at = [24, 28, 32, 36, 40, 52].into_iter().try_fold(HEADER, |offset, field| {
        offset.checked_add(u32_at(bytes, field)? as usize).ok_or(Error::UnexpectedEof)
    })?;
    let len = u32_at(bytes, OPTIONAL_SIZE)? as usize;
    let end = at.checked_add(len).ok_or(Error::UnexpectedEof)?;
    let streams = bytes.get(at..end).ok_or(Error::UnexpectedEof)?;
    if !streams.len().is_multiple_of(2) {
        return Err(Error::InvalidStreamLength("DBI optional debug streams"));
    }
    let stream = |i: usize| {
        streams.get(i * 2..i * 2 + 2).map(|p| u16::from_le_bytes([p[0], p[1]])).unwrap_or(OMITTED)
    };
    // OmapToSrc, OmapFromSrc, and SectionHdrOrig, respectively. Test all
    // three so malformed OMAP metadata cannot silently look native.
    if [3, 4, 10].into_iter().any(|i| stream(i) != OMITTED) {
        return Err(Error::UnimplementedFeature("OMAP source provenance"));
    }
    if stream(5) == OMITTED {
        return Err(Error::AddressMapNotFound);
    }
    Ok(())
}

fn u32_at(bytes: &[u8], offset: usize) -> pdb2::Result<u32> {
    let word = bytes.get(offset..offset + 4).ok_or(Error::UnexpectedEof)?;
    Ok(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}

#[cfg(test)]
mod tests;
