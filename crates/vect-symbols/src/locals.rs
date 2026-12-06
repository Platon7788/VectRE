//! Function-local CodeView records, independent of decompilation.
use std::io::Cursor;

use pdb2::{FallibleIterator, PDB};

use crate::SymbolsError;

mod metadata;
mod ranges;
mod scan;

/// A code position in the PDB's original section address space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PdbCodeOffset {
    /// One-based CodeView section identifier.
    pub section: u16,
    /// Byte offset in that section.
    pub offset: u32,
}

/// A half-open code interval in the PDB's original section address space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PdbCodeRange {
    /// One-based CodeView section identifier.
    pub section: u16,
    /// Inclusive byte offset.
    pub start: u32,
    /// Exclusive byte offset.
    pub end: u32,
}

/// Native procedure and its local observations, in module-symbol order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdbProcedureLocals {
    /// Zero-based DBI module ordinal.
    pub module: usize,
    /// Offset of the procedure record in its module's symbol stream.
    pub record: u32,
    /// Name as recorded by CodeView.
    pub name: String,
    /// Original code entry, before any OMAP translation.
    pub entry: PdbCodeOffset,
    /// Code size at that entry, in bytes.
    pub code_size: u32,
    /// Producer's body-start marker, relative to entry; not a lifetime.
    pub debug_start_offset: u32,
    /// Producer's body-end marker, relative to entry; not a lifetime.
    pub debug_end_offset: u32,
    /// Direct procedure's recorded declaration reference, not an RVA lookup.
    pub prototype: PdbProcedurePrototype,
    /// FRAMEPROC belonging to this procedure's own scope, if available.
    pub frame: PdbFrameEvidence,
    /// Local observations; aliases and names in different scopes stay distinct.
    pub locals: Vec<PdbLocal>,
}

/// The CodeView type reference on one native procedure record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PdbProcedurePrototype {
    /// Raw TPI index of an ordinary procedure record.
    Tpi(u32),
    /// An ID-form procedure points at IPI, never directly at TPI.
    Ipi { id: u32, tpi: Option<u32> },
}

impl PdbProcedurePrototype {
    /// Usable index in this PDB's TPI. The consumer must still verify that
    /// the referred leaf is a supported procedure/member-function type.
    pub fn tpi_index(self) -> Option<u32> {
        let index = match self {
            Self::Tpi(index) => index,
            Self::Ipi { tpi, .. } => tpi?,
        };
        metadata::local_index(index).then_some(index)
    }
}

/// One well-formed FRAMEPROC record from the native procedure's root scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PdbFrameProcedure {
    /// Byte offset of the FRAMEPROC record in its module's symbol stream.
    pub record: u32,
    /// Total frame bytes as CodeView reports them, not an SP delta.
    pub frame_bytes: u32,
    /// Bytes used to save registers, not a register identity.
    pub callee_saved_register_bytes: u32,
    /// Padding size and its producer-recorded relative offset.
    pub padding_bytes: u32,
    pub padding_offset: u32,
    /// Raw encoded base selectors. Meaning depends on architecture and
    /// producer; a value here is not a physical-register identity or a
    /// proof of any SP/FP relation at a particular instruction.
    pub encoded_local_base: u8,
    pub encoded_parameter_base: u8,
}

/// Availability of this procedure's own FRAMEPROC record.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PdbFrameEvidence {
    /// No FRAMEPROC record in the validated root scope.
    #[default]
    Missing,
    /// A malformed record or multiple records made the frame evidence unusable.
    Refused,
    /// Exactly one valid record at the root of the native procedure.
    Recorded(PdbFrameProcedure),
}

/// CodeView's record family for a local observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PdbLocalOrigin {
    /// Legacy `S_BPREL32`.
    BasePointerRelative,
    /// Legacy `S_REGREL32`.
    RegisterRelative,
    /// `S_LOCAL`, potentially followed by explicit definition ranges.
    Local,
}

/// Role explicitly recorded by the producer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PdbLocalRole {
    /// An `S_LOCAL` with its parameter flag set.
    Parameter,
    /// An `S_LOCAL` without its parameter flag.
    Local,
    /// No role was recorded by the legacy format.
    Unspecified,
}

/// One local or parameter record, not a split fragment of inferred IR.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdbLocal {
    /// Offset of the local record in the module's symbol stream.
    pub record: u32,
    /// Offset of the enclosing procedure or lexical block record.
    pub scope: u32,
    /// Name as recorded by CodeView.
    pub name: String,
    /// Raw TPI index, including simple types that are absent from the TPI stream.
    pub type_index: u32,
    /// Record family (explicit ranges and legacy homes can coexist).
    pub origin: PdbLocalOrigin,
    /// Parameter/local distinction, when recorded.
    pub role: PdbLocalRole,
    /// Actual producer flag, not an inference from missing ranges.
    pub optimized_out: Option<bool>,
    /// Actual producer flag, absent from legacy observations.
    pub compiler_generated: Option<bool>,
    /// Associated range records whose format or bounds could not be decoded.
    pub unavailable_ranges: usize,
    /// Storage evidence, never assumed to cover more PCs than specified.
    pub locations: Vec<PdbLocalLocation>,
}

/// The CodeView storage description. Register numbers are raw CodeView IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PdbLocalStorage {
    /// Value in the named register.
    Register(u16),
    /// Address at a signed offset from a named register.
    RegisterRelative { register: u16, displacement: i32 },
    /// Legacy base-pointer-relative address.
    BasePointerRelative(i32),
    /// Address relative to the frame base selected by CodeView.
    FramePointerRelative(i32),
    /// Opaque CodeView location program; not executed by this reader.
    Program(u32),
}

/// Code lifetime of a single storage description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PdbLocalLifetime {
    /// Legacy record without explicit liveness information.
    Unspecified,
    /// Producer explicitly says full scope; no guessed numeric address interval.
    FullScope,
    /// Explicit nonempty intervals after subtracting the record's gaps.
    Ranges(Vec<PdbCodeRange>),
}

/// Location and lifetime information from one symbol record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdbLocalLocation {
    /// Storage or opaque location program.
    pub storage: PdbLocalStorage,
    /// The observed lifetime, not a source-level name match.
    pub lifetime: PdbLocalLifetime,
    /// Byte offset in the parent variable when this is a subfield.
    pub piece_offset: Option<u32>,
    /// The CodeView register range has the may-have-no-name flag.
    pub may_have_no_name: bool,
}

/// Read native function-local symbols from a PDB, in module and record order.
///
/// Positions remain in the PDB's original section address space. A consumer
/// must match the PDB to its image and prove the address mapping before using
/// these positions as RVAs. Inlined bodies are not attributed to their
/// caller's local list. This does not resolve or open any recorded paths.
pub fn pdb_procedure_locals(bytes: &[u8]) -> Result<Vec<PdbProcedureLocals>, SymbolsError> {
    let mut pdb = PDB::open(Cursor::new(bytes))?;
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    let mut result = Vec::new();
    let mut ordinal = 0;
    while let Some(module) = modules.next()? {
        if let Some(info) = pdb.module_info(&module)? {
            scan::module(info.symbols()?, ordinal, &mut result)?;
        }
        ordinal += 1;
    }
    metadata::resolve_ipi(&mut pdb, &mut result)?;
    Ok(result)
}
