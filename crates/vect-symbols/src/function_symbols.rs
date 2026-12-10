//! Function labels from full and stripped PDBs, retaining aliases.
use super::{
    Cursor, FallibleIterator, PDB, PdbFunction, SymbolData, SymbolsError, collect_procedures,
};

/// All mapped procedures and function public symbols, sorted by address,
/// then procedure before public, then name. ICF aliases are retained.
pub fn pdb_function_symbols(bytes: &[u8], base: u64) -> Result<Vec<PdbFunction>, SymbolsError> {
    let mut pdb = PDB::open(Cursor::new(bytes))?;
    let map = pdb.address_map()?;
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    let mut out = Vec::new();
    while let Some(module) = modules.next()? {
        if let Some(info) = pdb.module_info(&module)? {
            collect_procedures(info.symbols()?, &map, base, &mut out)?;
        }
    }
    let globals = pdb.global_symbols()?;
    collect_procedures(globals.iter(), &map, base, &mut out)?;
    let mut symbols = globals.iter();
    while let Some(symbol) = symbols.next()? {
        if !crate::is_public(symbol.raw_kind()) {
            continue;
        }
        let Ok(SymbolData::Public(p)) = symbol.parse() else { continue };
        if !p.function {
            continue;
        }
        let Some(rva) = p.offset.to_rva(&map) else { continue };
        let Some(addr) = base.checked_add(u64::from(rva.0)) else { continue };
        out.push(PdbFunction { addr, len: 0, name: p.name.to_string().into_owned() });
    }
    out.sort_by(|a, b| {
        a.addr
            .cmp(&b.addr)
            .then_with(|| (a.len == 0).cmp(&(b.len == 0)))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.len.cmp(&b.len))
    });
    out.dedup_by(|a, b| a == b);
    Ok(out)
}
