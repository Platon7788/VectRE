//! The linker of the harness: COFF objects laid out from CODE, their
//! relocations applied, BSS zero-filled. Every printed function is compiled
//! as an object of its own — as a reader compiles it — so nothing but the
//! text itself can serve as the declaration of what it calls.
use super::*;
use object::{
    Object, ObjectSection, ObjectSymbol, RelocationKind, RelocationTarget, SectionIndex,
    SectionKind, SymbolSection,
};

/// Address of a symbol no object defines (a callee left as the original
/// machine code, an import), by its COFF name.
pub type Externs<'a> = &'a dyn Fn(&str) -> Option<u64>;

/// One object and the harness runtime ([`runtime`]).
pub fn load_coff(obj: &[u8]) -> Result<CoffImage, String> {
    link(&[obj], &|_| None)
}

/// Link `objects` and the harness runtime.
pub fn link(objects: &[&[u8]], externs: Externs) -> Result<CoffImage, String> {
    let first = *objects.first().ok_or("link: no object")?;
    let architecture = object::File::parse(first).map_err(|e| e.to_string())?.architecture();
    let bits = if architecture == object::Architecture::X86_64 { 64 } else { 32 };
    let files = objects
        .iter()
        .copied()
        .chain([runtime::object(bits)?])
        .map(|o| object::File::parse(o).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;

    let mut va = CODE;
    let mut sections = Vec::new();
    // Per object: section → address; and (object, place in `sections`, section).
    let mut placed: Vec<HashMap<SectionIndex, u64>> = Vec::new();
    let mut loaded: Vec<(usize, usize, SectionIndex)> = Vec::new();
    for (o, file) in files.iter().enumerate() {
        let mut vas = HashMap::new();
        for section in file.sections() {
            if section.size() == 0 || !is_loadable(section.kind()) {
                continue;
            }
            va = align_up(va, 0x1000);
            vas.insert(section.index(), va);
            let bytes = section_bytes(&section)?;
            let span = align_up(bytes.len() as u64, 0x1000).max(0x1000);
            let name = section.name().unwrap_or("").to_string();
            loaded.push((o, sections.len(), section.index()));
            sections.push(MappedSection { name, va, bytes });
            va = va.checked_add(span).ok_or("COFF: VA overflow")?;
            if va > DATA {
                return Err(format!("COFF: секции залезли на DATA ({va:#x})"));
            }
        }
        placed.push(vas);
    }

    let definitions = definitions(&files, &placed)?;
    for &(o, at, index) in &loaded {
        let section = files[o].section_by_index(index).map_err(|e| e.to_string())?;
        let place_base = placed[o][&index];
        for (offset, reloc) in section.relocations() {
            let addend = reloc.addend()
                + if reloc.has_implicit_addend() {
                    read_implicit(&sections[at].bytes, offset, reloc.size())
                } else {
                    0
                };
            let s = reloc_symbol_va(&files[o], &placed[o], &definitions, externs, reloc.target())?;
            let p = place_base + offset;
            let value = match reloc.kind() {
                RelocationKind::Absolute => s as i64 + addend,
                RelocationKind::Relative => s as i64 + addend - p as i64,
                RelocationKind::ImageOffset => s as i64 + addend - CODE as i64,
                RelocationKind::Unknown if reloc.size() == 0 => continue,
                other => {
                    return Err(format!(
                        "COFF: неподдерживаемый reloc {other:?} в {}",
                        sections[at].name
                    ));
                }
            };
            write_place(&mut sections[at].bytes, offset, reloc.size(), value)?;
        }
    }

    let mut symbols = HashMap::new();
    for (file, vas) in files.iter().zip(&placed) {
        for sym in file.symbols().filter(|s| s.is_definition()) {
            let Ok(name) = sym.name() else { continue };
            let SymbolSection::Section(idx) = sym.section() else { continue };
            let Some(&base) = vas.get(&idx).filter(|_| !name.is_empty()) else { continue };
            let addr = base + sym.address();
            let name = if bits == 32 { undecorated(name) } else { name };
            symbols.entry(name.to_string()).or_insert(addr);
        }
    }
    sections.push(MappedSection {
        name: ".vect_entry".into(),
        va: STUBS,
        bytes: provider_stubs(bits),
    });
    if bits == 32 {
        sections.push(MappedSection {
            name: ".vect_crt".into(),
            va: crt32::CRT32,
            bytes: crt32::bytes(),
        });
    }
    Ok(CoffImage { sections, symbols })
}

/// The global definitions of all objects.
///
/// MSVC /O2 can retain an undefined symbol-table entry for a call even
/// though the same named function is defined in another COMDAT section.
/// Resolve it like the linker: to actual mapped code, never a stand-in.
fn definitions(
    files: &[object::File<'_>],
    placed: &[HashMap<SectionIndex, u64>],
) -> Result<vect_ir::ImageHashMap<String, u64>, String> {
    let mut out: vect_ir::ImageHashMap<String, u64> = vect_ir::ImageHashMap::default();
    for (file, vas) in files.iter().zip(placed) {
        for symbol in file.symbols().filter(|symbol| symbol.is_global()) {
            let (va, constant) = match symbol.section() {
                SymbolSection::Section(index) => {
                    let Some(&base) = vas.get(&index) else { continue };
                    let va = base.checked_add(symbol.address());
                    let kind = file.section_by_index(index).map(|s| s.kind());
                    let constant = kind.is_ok_and(|k| k == SectionKind::ReadOnlyData);
                    (va.ok_or("COFF: definition overflow")?, constant)
                }
                SymbolSection::Absolute => (symbol.address(), false),
                _ => continue,
            };
            let name = symbol.name().map_err(|e| e.to_string())?;
            // Duplicate section names are local COFF symbols and are excluded.
            // A constant (`__real@…`) comes with every object that uses it;
            // two different definitions of anything else are ambiguous.
            match out.get(name) {
                Some(_) if constant => {}
                Some(&old) if old != va => {
                    return Err(format!("COFF: ambiguous local definition of {name}"));
                }
                _ => {
                    out.insert(name.to_owned(), va);
                }
            }
        }
    }
    Ok(out)
}

fn is_loadable(kind: SectionKind) -> bool {
    matches!(
        kind,
        SectionKind::Text
            | SectionKind::Data
            | SectionKind::ReadOnlyData
            | SectionKind::ReadOnlyString
            | SectionKind::UninitializedData
            | SectionKind::Tls
    )
}

fn section_bytes(section: &object::Section<'_, '_>) -> Result<Vec<u8>, String> {
    let size = usize::try_from(section.size()).map_err(|e| e.to_string())?;
    let mut bytes = vec![0u8; size];
    if let Ok(raw) = section.data() {
        let n = raw.len().min(size);
        bytes[..n].copy_from_slice(&raw[..n]);
    }
    Ok(bytes)
}

fn reloc_symbol_va(
    file: &object::File<'_>,
    vas: &HashMap<SectionIndex, u64>,
    definitions: &vect_ir::ImageHashMap<String, u64>,
    externs: Externs,
    target: RelocationTarget,
) -> Result<u64, String> {
    match target {
        RelocationTarget::Symbol(id) => {
            let sym = file.symbol_by_index(id).map_err(|e| e.to_string())?;
            match sym.section() {
                SymbolSection::Section(idx) => {
                    let base = vas.get(&idx).ok_or_else(|| {
                        format!(
                            "reloc к немаппленной секции {}",
                            file.section_by_index(idx)
                                .ok()
                                .and_then(|s| s.name().ok())
                                .unwrap_or("?")
                        )
                    })?;
                    Ok(base + sym.address())
                }
                SymbolSection::Absolute => Ok(sym.address()),
                SymbolSection::Undefined => {
                    let name = sym.name().unwrap_or("?");
                    if let Some(&va) = definitions.get(name) {
                        Ok(va)
                    } else if name == "__ImageBase" || name == "___ImageBase" {
                        Ok(CODE)
                    } else if let Some(slot) = provider_slot(name) {
                        Ok(STUBS + 16 * slot as u64)
                    } else if let Some(va) = crt32::helper(name).or_else(|| externs(name)) {
                        Ok(va)
                    } else {
                        Err(format!("неразрешённый символ {name}"))
                    }
                }
                other => Err(format!("reloc: цель {other:?}")),
            }
        }
        RelocationTarget::Section(idx) => {
            vas.get(&idx).copied().ok_or_else(|| "reloc к немаппленной секции".into())
        }
        RelocationTarget::Absolute => Ok(0),
        _ => Err("reloc: неизвестная цель".into()),
    }
}

fn read_implicit(bytes: &[u8], offset: u64, size_bits: u8) -> i64 {
    let off = offset as usize;
    match size_bits {
        16 if off + 2 <= bytes.len() => {
            i16::from_le_bytes(bytes[off..off + 2].try_into().unwrap()) as i64
        }
        32 if off + 4 <= bytes.len() => {
            i32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as i64
        }
        64 if off + 8 <= bytes.len() => i64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()),
        _ => 0,
    }
}

fn write_place(bytes: &mut [u8], offset: u64, size_bits: u8, value: i64) -> Result<(), String> {
    let off = usize::try_from(offset).map_err(|e| e.to_string())?;
    match size_bits {
        16 => {
            let slice = bytes.get_mut(off..off + 2).ok_or("reloc за секцией")?;
            slice.copy_from_slice(&(value as i16).to_le_bytes());
        }
        32 => {
            let slice = bytes.get_mut(off..off + 4).ok_or("reloc за секцией")?;
            slice.copy_from_slice(&(value as i32).to_le_bytes());
        }
        64 => {
            let slice = bytes.get_mut(off..off + 8).ok_or("reloc за секцией")?;
            slice.copy_from_slice(&value.to_le_bytes());
        }
        0 => {}
        n => return Err(format!("reloc size {n}")),
    }
    Ok(())
}
