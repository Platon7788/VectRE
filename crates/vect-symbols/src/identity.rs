//! Linkage identity, independent of symbol and TPI consumers.
//!
//! Only the reading lives here. Whether a PDB belongs to an image is one
//! rule, rdex's `PdbInfo::matches_pdb_identity` (the GUID exact, the
//! information age never older than the image's, the DBI linker age exact
//! when recorded); `vect_db::validate_pdb` applies it to these fields.
use super::{Cursor, PDB, SymbolsError};

/// PDB information identity plus original linker age from DBI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdbIdentity {
    /// GUID in RSDS (little-endian) byte order.
    pub guid: [u8; 16],
    /// Information-stream age; PDB editing tools may advance it.
    pub info_age: u32,
    /// Age the linker recorded in DBI; `None` — DBI records none.
    pub linker_age: Option<u32>,
}

/// Read both identity streams; a malformed DBI is a refusal, not missing age.
pub fn pdb_identity(bytes: &[u8]) -> Result<PdbIdentity, SymbolsError> {
    let mut pdb = PDB::open(Cursor::new(bytes))?;
    let info = pdb.pdb_information()?;
    let guid = info.guid.to_bytes_le();
    let info_age = info.age;
    let linker_age = pdb.debug_information()?.age();
    Ok(PdbIdentity { guid, info_age, linker_age })
}
