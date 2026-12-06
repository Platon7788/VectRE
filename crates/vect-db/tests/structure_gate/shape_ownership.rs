//! Independent source-to-PE ownership metadata; no decompiler or filesystem access.
use std::collections::{BTreeMap, BTreeSet};

use object::{Object, ObjectSection, SectionFlags};
use vect_db::PdbStatus;
use vect_symbols::{
    PdbCodeOffset, PdbSourceProcedure, PdbSourceSection, PdbSourceUnit, pdb_source_map,
};

#[derive(Debug)]
pub(super) struct Unit {
    pub(super) source: String,
    pub(super) module: usize,
    pub(super) procedures: Vec<Procedure>,
    pub(super) inline_sites: Vec<String>,
    pub(super) inline_list: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Evidence {
    Direct(u64),
    NonMainFile,
    MixedFiles,
    NoLines,
    NoFileBackedCode,
}

#[derive(Debug)]
pub(super) struct Procedure {
    pub(super) name: String,
    pub(super) record: u32,
    pub(super) entry: PdbCodeOffset,
    pub(super) code_size: u32,
    pub(super) evidence: Evidence,
}

pub(super) fn observe(
    pe: &[u8],
    pdb: &[u8],
    target: &str,
    known: &BTreeMap<String, [u8; 32]>,
) -> Result<Vec<Unit>, String> {
    let exe = object::File::parse(pe).map_err(|e| e.to_string())?;
    let machine = match (exe.format(), exe.architecture()) {
        (object::BinaryFormat::Pe, object::Architecture::I386) => 0x14c,
        (object::BinaryFormat::Pe, object::Architecture::X86_64) => 0x8664,
        _ => return Err("unsupported corpus PE machine".into()),
    };
    let image = vect_image::Image::open_bytes(pe).map_err(|e| e.to_string())?;
    match vect_db::validate_pdb(&image, Some(pdb)) {
        PdbStatus::Accepted => (),
        PdbStatus::Absent => return Err("PE/PDB identity absent".into()),
        PdbStatus::Rejected(error) => return Err(format!("PE/PDB identity: {error}")),
    }
    let expected = expected_objects(target, known)?;
    let observed =
        pdb_source_map(pdb, |module, object| module_root(module, object, &expected).is_some())
            .map_err(|e| e.to_string())?;
    if observed.machine != machine {
        return Err(format!("PDB machine {:#x} disagrees with PE {machine:#x}", observed.machine));
    }
    let layouts = section_layouts(&exe, &observed.sections)?;
    let mut matched = Vec::new();
    let mut roots = BTreeSet::new();
    let mut source_files = BTreeSet::new();
    for module in observed.units {
        let (root, source) = module_root(&module.module, &module.object, &expected)
            .ok_or("selected module lost its exact DBI object binding")?;
        roots.insert(root.clone());
        if !source_files.insert(source) {
            return Err(format!("more than one module for {target}:{source}"));
        }
        let canonical = format!("{root}/corpus/src/{}", source.to_ascii_lowercase());
        matched.push(unit(module, source, &canonical, known[source], &layouts)?);
    }
    if roots.len() != 1 || matched.len() != known.len() {
        let missing: Vec<_> = known.keys().filter(|p| !source_files.contains(p.as_str())).collect();
        return Err(format!("ambiguous or missing exact module for {target}; missing {missing:?}"));
    }
    matched.sort_unstable_by(|a, b| a.source.cmp(&b.source));
    Ok(matched)
}

fn expected_objects<'a>(
    target: &str,
    known: &'a BTreeMap<String, [u8; 32]>,
) -> Result<BTreeMap<String, &'a str>, String> {
    if target.is_empty() || !target.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("invalid corpus target".into());
    }
    let mut suffixes = BTreeMap::new();
    for relative in known.keys() {
        let Some(tu) = relative.rsplit('/').next().and_then(|leaf| leaf.strip_suffix(".c")) else {
            return Err(format!("invalid source unit: {relative:?}"));
        };
        let suffix = format!("/target/corpus-obj/{target}/{tu}.obj").to_ascii_lowercase();
        if suffixes.insert(suffix, relative.as_str()).is_some() {
            return Err(format!("ambiguous object for {target}:{relative}"));
        }
    }
    Ok(suffixes)
}

fn module_root<'a>(
    module: &str,
    object: &str,
    expected: &BTreeMap<String, &'a str>,
) -> Option<(String, &'a str)> {
    let module = recorded_text(module)?;
    if module != recorded_text(object)? {
        return None;
    }
    // Both names use the entire same normalized path, and the known suffix
    // starts on a component boundary; the original checkout need not exist.
    expected.iter().find_map(|(suffix, source)| {
        module.strip_suffix(suffix).map(|root| (root.to_owned(), *source))
    })
}

fn recorded_text(text: &str) -> Option<String> {
    let path = text.replace('\\', "/").to_ascii_lowercase();
    let (drive, rest) = path.split_once(":/")?;
    if drive.len() != 1 || !drive.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    if rest.split('/').any(|p| {
        p.is_empty()
            || p == "."
            || p.ends_with(['.', ' '])
            || p.chars()
                .any(|c| c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    }) {
        return None;
    }
    Some(path)
}

#[derive(Clone, Copy)]
struct Layout {
    rva: u64,
    raw: u64,
    executable: bool,
}

fn section_layouts(
    pe: &object::File<'_>,
    proof: &[PdbSourceSection],
) -> Result<BTreeMap<usize, Layout>, String> {
    let base = pe.relative_address_base();
    let mut result = BTreeMap::new();
    for section in pe.sections() {
        let index = section.index().0;
        let reference =
            index.checked_sub(1).and_then(|i| proof.get(i)).ok_or("missing PDB section")?;
        let rva = section.address().checked_sub(base).ok_or("invalid PE section address")?;
        let raw = section.file_range().map_or(0, |(_, n)| n);
        let executable = matches!(section.flags(), SectionFlags::Coff { characteristics }
            if characteristics.0 & object::pe::IMAGE_SCN_MEM_EXECUTE.0 != 0);
        let backed = u64::from(reference.file_size).min(section.size());
        if (
            u64::from(reference.rva),
            u64::from(reference.virtual_size),
            backed,
            reference.executable,
        ) != (rva, section.size(), raw, executable)
        {
            return Err(format!("PDB section {index} disagrees with PE file layout"));
        }
        // `data` proves the file range is really present, not merely declared
        // in a section header or implicitly zero-filled.
        if raw > section.data().map_err(|e| e.to_string())?.len() as u64 {
            return Err(format!("PE section {index} is not fully file-backed"));
        }
        result.insert(index, Layout { rva, raw, executable });
    }
    if result.len() != proof.len() {
        return Err("PDB/PE section count mismatch".into());
    }
    Ok(result)
}

fn unit(
    module: PdbSourceUnit,
    source: &str,
    expected_path: &str,
    sha: [u8; 32],
    layouts: &BTreeMap<usize, Layout>,
) -> Result<Unit, String> {
    let mut origins =
        module.files.iter().filter(|f| recorded_text(&f.path).as_deref() == Some(expected_path));
    let entry = origins.next().ok_or_else(|| format!("no exact C13 source for {source}"))?;
    if origins.next().is_some() {
        return Err(format!("duplicate C13 source for {source}"));
    }
    if entry.sha256 != Some(sha) {
        return Err(format!("C13 source checksum mismatch for {source}"));
    }
    let mut procedures = Vec::new();
    for p in module.procedures {
        let owner = |f: &vect_symbols::PdbSourceFile| {
            recorded_text(&f.path).as_deref() == Some(expected_path)
        };
        let evidence = match (native_rva(&p, layouts), p.files.as_slice()) {
            (None, _) => Evidence::NoFileBackedCode,
            (Some(_), []) => Evidence::NoLines,
            (Some(rva), [file]) if owner(file) => {
                if file.sha256 != Some(sha) {
                    return Err(format!(
                        "C13 overlapping checksum disagrees for {source}:{}",
                        p.name
                    ));
                }
                Evidence::Direct(rva)
            }
            (Some(_), files) if files.iter().all(|f| !owner(f)) => Evidence::NonMainFile,
            (Some(_), _) => Evidence::MixedFiles,
        };
        procedures.push(Procedure {
            name: p.name,
            record: p.record,
            entry: p.entry,
            code_size: p.code_size,
            evidence,
        });
    }
    Ok(Unit {
        source: source.into(),
        module: module.ordinal,
        procedures,
        inline_sites: module.inline_sites,
        inline_list: module.inline_list,
    })
}

fn native_rva(proc: &PdbSourceProcedure, layouts: &BTreeMap<usize, Layout>) -> Option<u64> {
    let layout = layouts.get(&usize::from(proc.entry.section))?;
    let start = u64::from(proc.entry.offset);
    let end = start.checked_add(u64::from(proc.code_size))?;
    (layout.executable && start < end && end <= layout.raw).then_some(layout.rva + start)
}

#[cfg(test)]
#[path = "shape_ownership_tests.rs"]
mod tests;
