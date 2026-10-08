//! Linkage identity, independent of symbol and TPI consumers.
use super::{Cursor, PDB, SymbolsError};

/// PDB information identity plus original linker age from DBI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdbIdentity {
    pub guid: [u8; 16],
    pub info_age: u32,
    pub linker_age: Option<u32>,
}

impl PdbIdentity {
    /// DBI age is exact; information age may be increased by PDB editing tools.
    #[must_use]
    pub fn matches(&self, guid: &[u8; 16], age: u32) -> bool {
        &self.guid == guid
            && self.info_age >= age
            && self.linker_age.is_none_or(|original| original == age)
    }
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

#[cfg(test)]
mod tests {
    use super::PdbIdentity;

    #[test]
    fn guid_and_original_age_are_exact_but_edited_information_age_can_increase() {
        let guid = [0x5a; 16];
        let mut identity = PdbIdentity { guid, info_age: 1, linker_age: Some(1) };
        assert!(identity.matches(&guid, 1));
        assert!(!identity.matches(&[0x5b; 16], 1));
        assert!(!identity.matches(&guid, 2));
        identity.info_age = 3;
        assert!(identity.matches(&guid, 1));
        assert!(!identity.matches(&guid, 2));
        identity.info_age = 0;
        assert!(!identity.matches(&guid, 1));
        identity.info_age = 3;
        identity.linker_age = None;
        assert!(identity.matches(&guid, 2));
        assert!(!identity.matches(&guid, 4));
    }
}
