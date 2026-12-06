//! Direct line provenance for reference-only corpus checks.
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;

use pdb2::{
    Error, FallibleIterator, FileChecksum, FileInfo, LineProgram, PDB, StreamIndex, StringTable,
    SymbolData,
};

use crate::{PdbCodeOffset, SymbolsError};

mod c13;
mod dbi;
mod inline;

/// The recorded sections and selected source modules of a PDB.
#[derive(Debug)]
pub struct PdbSourceMap {
    /// Original COFF machine number.
    pub machine: u16,
    /// Section coordinates in CodeView section order (first = section 1).
    pub sections: Vec<PdbSourceSection>,
    /// Selected modules in original DBI order.
    pub units: Vec<PdbSourceUnit>,
}

/// Recorded section coordinate, separately checked against the real PE by the caller.
#[derive(Debug)]
pub struct PdbSourceSection {
    /// RVA at start of section, without OMAP.
    pub rva: u32,
    /// Number of bytes covered by the section in the image.
    pub virtual_size: u32,
    /// Number of bytes held in the file, from the recorded section header.
    pub file_size: u32,
    /// The recorded section is executable.
    pub executable: bool,
}

/// Unmodified CodeView names and source evidence for one DBI module.
#[derive(Debug)]
pub struct PdbSourceUnit {
    /// Zero-based DBI module ordinal.
    pub ordinal: usize,
    /// Recorded module name, never opened as a path.
    pub module: String,
    /// Recorded object name, never opened as a path.
    pub object: String,
    /// The module's file checksum records.
    pub files: Vec<PdbSourceFile>,
    /// All native Procedure records, including aliases at the same address.
    pub procedures: Vec<PdbSourceProcedure>,
    /// Exact IPI C names of structurally checked inline sites in this DBI
    /// module. A name match is not a file or address attribution.
    pub inline_sites: Vec<String>,
    /// IPI C names nominated by S_INLINEES; evidence of a candidate only.
    pub inline_list: Vec<String>,
}

/// Source file evidence from C13, not a path chosen by the local user.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PdbSourceFile {
    /// Recorded text only. Never open it.
    pub path: String,
    /// SHA-256 if the producer recorded it.
    pub sha256: Option<[u8; 32]>,
}

/// Direct procedure and every source referenced by overlapping positive C13 line intervals.
#[derive(Debug)]
pub struct PdbSourceProcedure {
    /// Module-symbol record offset.
    pub record: u32,
    /// Name exactly as recorded by CodeView.
    pub name: String,
    /// Unrelocated section position.
    pub entry: PdbCodeOffset,
    /// Size in bytes; zero means no code proof.
    pub code_size: u32,
    /// Unique source references from every overlapping interval, sorted for comparison.
    pub files: Vec<PdbSourceFile>,
}

/// Read selected DBI modules independently of the product's image and PDB attachment.
///
/// This reader accepts native, non-OMAP C13 for independent comparisons. The
/// selector receives recorded *text*, not paths to open. Match the PDB's
/// identity, architecture and section coordinates with the actual PE before
/// using a procedure for evidence. Neither unknown checksums nor empty
/// overlaps prove ownership. A parse error is not an empty module.
pub fn pdb_source_map(
    bytes: &[u8],
    mut select: impl FnMut(&str, &str) -> bool,
) -> Result<PdbSourceMap, SymbolsError> {
    let mut pdb = PDB::open(Cursor::new(bytes))?;
    let info = pdb.debug_information()?;
    let machine = info.machine_type()? as u16;
    let raw = pdb.raw_stream(StreamIndex(3))?.ok_or(Error::StreamNotFound(3))?;
    dbi::require_native(raw.as_slice())?;
    let sections = pdb
        .sections()?
        .ok_or(Error::AddressMapNotFound)?
        .into_iter()
        .map(|section| PdbSourceSection {
            rva: section.virtual_address,
            virtual_size: section.virtual_size,
            file_size: section.size_of_raw_data,
            executable: section.characteristics.execute(),
        })
        .collect();
    let strings = pdb.string_table()?;
    let names = match pdb.id_information() {
        Ok(ids) => inline::id_names(&ids)?,
        Err(Error::StreamNotFound(4)) => BTreeMap::new(),
        Err(e) => return Err(e.into()),
    };
    let mut modules = info.modules()?;
    let mut units = Vec::new();
    let mut ordinal = 0;
    while let Some(module) = modules.next()? {
        let current = ordinal;
        ordinal += 1;
        let name = module.module_name();
        let object = module.object_file_name();
        if !select(&name, &object) {
            continue;
        }
        let m = module.info();
        if m.lines_size != 0 {
            return Err(Error::UnimplementedFeature("C11 source provenance").into());
        }
        let stream = pdb.raw_stream(m.stream)?.ok_or(Error::StreamNotFound(m.stream.0.into()))?;
        let start = m.symbols_size as usize;
        let limit = start.checked_add(m.c13_lines_size as usize).ok_or(Error::UnexpectedEof)?;
        let raw_lines = stream.as_slice().get(start..limit).ok_or(Error::UnexpectedEof)?;
        // ModuleInfo::line_program slices the raw stream: we prove its bounds
        // above before calling it, and never call its derived lines iterator.
        let module_info =
            pdb.module_info(&module)?.ok_or(Error::StreamNotFound(m.stream.0.into()))?;
        let program = module_info.line_program()?;
        let mut spans = c13::lines(raw_lines)?;
        spans.sort_unstable_by_key(|s| (s.section, s.start));
        let mut file_records = program.files();
        let mut files = Vec::new();
        while let Some(entry) = file_records.next()? {
            files.push(source_file(entry, &strings)?);
        }
        let procedures = procedures(&module_info, &spans, &program, &strings)?;
        let (inline_sites, inline_list) = inline::collect(&module_info, &names)?;
        units.push(PdbSourceUnit {
            ordinal: current,
            module: name.into_owned(),
            object: object.into_owned(),
            files,
            procedures,
            inline_sites,
            inline_list,
        });
    }
    Ok(PdbSourceMap { machine, sections, units })
}

fn source_file(file: FileInfo<'_>, strings: &StringTable<'_>) -> pdb2::Result<PdbSourceFile> {
    let name = file.name.to_raw_string(strings)?;
    let path = utf8(name.as_bytes())?;
    let sha256 = match file.checksum {
        FileChecksum::Sha256(bytes) => Some(
            bytes.try_into().map_err(|_| Error::InvalidStreamLength("SHA-256 file checksum"))?,
        ),
        _ => None,
    };
    Ok(PdbSourceFile { path: path.into(), sha256 })
}

fn utf8(bytes: &[u8]) -> pdb2::Result<&str> {
    std::str::from_utf8(bytes)
        .map_err(|_| Error::UnimplementedFeature("non-UTF8 source provenance text"))
}

fn procedures(
    module: &pdb2::ModuleInfo<'_>,
    spans: &[c13::Span],
    program: &LineProgram<'_>,
    strings: &StringTable<'_>,
) -> pdb2::Result<Vec<PdbSourceProcedure>> {
    let mut all_files = BTreeMap::new();
    for span in spans {
        if let std::collections::btree_map::Entry::Vacant(slot) = all_files.entry(span.file.0) {
            slot.insert(source_file(program.get_file_info(span.file)?, strings)?);
        }
    }
    let mut symbols = module.symbols()?;
    let mut result = Vec::new();
    while let Some(symbol) = symbols.next()? {
        // The native Procedure variants understood by pdb2 0.11. Linker
        // publics and reference symbols have no ownership of their own.
        // Proc32EX/Proc32EX_ID are real procedure records, not ignorable
        // unrelated symbols; do not silently lose them on future corpora.
        if matches!(symbol.raw_kind(), 0x1172..=0x1175) {
            return Err(Error::UnimplementedSymbolKind(symbol.raw_kind()));
        }
        if !matches!(
            symbol.raw_kind(),
            0x100a | 0x100b | 0x110f | 0x1110 | 0x1146 | 0x1147 | 0x1155 | 0x1156
        ) {
            continue;
        }
        let SymbolData::Procedure(proc) = symbol.parse()? else {
            return Err(Error::UnimplementedSymbolKind(symbol.raw_kind()));
        };
        let section = proc.offset.section;
        let start = proc.offset.offset;
        let end =
            start.checked_add(proc.len).ok_or(Error::InvalidStreamLength("procedure extent"))?;
        let mut files = BTreeSet::new();
        if section != 0 && start < end {
            let first = spans.partition_point(|s| s.section < section);
            let stop = spans.partition_point(|s| (s.section, s.start) < (section, end));
            for span in &spans[first..stop] {
                if start < span.end {
                    files.insert(&all_files[&span.file.0]);
                }
            }
        }
        result.push(PdbSourceProcedure {
            record: symbol.index().0,
            name: utf8(proc.name.as_bytes())?.into(),
            entry: PdbCodeOffset { section, offset: start },
            code_size: proc.len,
            files: files.into_iter().cloned().collect(),
        });
    }
    Ok(result)
}
