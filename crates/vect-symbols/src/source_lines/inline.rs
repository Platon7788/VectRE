//! Name-only evidence from checked CodeView inline scope records and IPI.
//! Neither record proves a source file, instruction range, or source join.

use std::collections::{BTreeMap, BTreeSet};

use pdb2::{Error, FallibleIterator, IdData, IdInformation, ModuleInfo, SymbolData};

const LF_FUNC_ID: u16 = 0x1601;
const S_END: u16 = 0x0006;
const S_PROC_ID_END: u16 = 0x114f;
const S_INLINESITE: u16 = 0x114d;
const S_INLINESITE_END: u16 = 0x114e;
const S_INLINESITE2: u16 = 0x115d;
const S_INLINEES: u16 = 0x1168;

pub(super) fn id_names(ids: &IdInformation<'_>) -> pdb2::Result<BTreeMap<u32, String>> {
    let mut names = BTreeMap::new();
    let mut items = ids.iter();
    while let Some(item) = items.next()? {
        // raw_kind indexes the two-byte leaf header. Leave other IPI kinds
        // alone (the pinned reader need not support them).
        if item.len() < 2 {
            return Err(Error::TypeTooShort);
        }
        let id = item.index().0;
        if !is_local_id(id) || item.raw_kind() != LF_FUNC_ID {
            continue;
        }
        let IdData::Function(f) = item.parse()? else { continue };
        if let Ok(name) = std::str::from_utf8(f.name.as_bytes())
            && is_c_name(name)
        {
            names.insert(id, name.to_owned());
        }
    }
    Ok(names)
}

/// Independently sorted/deduplicated site names and S_INLINEES-list names.
/// A name can be present in both lists; the list is not proof of a site.
pub(super) fn collect(
    module: &ModuleInfo<'_>,
    ids: &BTreeMap<u32, String>,
) -> pdb2::Result<(Vec<String>, Vec<String>)> {
    let mut scopes = Vec::new();
    let mut ends = BTreeMap::new();
    let mut candidates = BTreeSet::new();
    let mut symbols = module.symbols()?;
    while let Some(symbol) = symbols.next()? {
        let start = symbol.index().0;
        let raw_kind = symbol.raw_kind();
        if let Some(terminator) = procedure_end(raw_kind) {
            let SymbolData::Procedure(proc) = symbol.parse()? else { continue };
            scopes.push(Scope {
                start,
                end: proc.end.0,
                kind: ScopeKind::Procedure {
                    parent: proc.parent.map(|p| p.0),
                    terminator,
                    live: proc.offset.section != 0
                        && proc.len != 0
                        && proc.offset.offset.checked_add(proc.len).is_some(),
                },
            });
        } else {
            match raw_kind {
                S_INLINESITE | S_INLINESITE2 => {
                    let SymbolData::InlineSite(site) = symbol.parse()? else { continue };
                    scopes.push(Scope {
                        start,
                        end: site.end.0,
                        kind: ScopeKind::Site {
                            parent: site.parent.map(|p| p.0),
                            id: site.inlinee.0,
                        },
                    });
                }
                S_END | S_PROC_ID_END | S_INLINESITE_END if symbol.raw_bytes().len() == 2 => {
                    ends.insert(start, raw_kind);
                }
                S_INLINEES => {
                    check_inlinees(symbol.raw_bytes())?;
                    let SymbolData::Inlinees(list) = symbol.parse()? else { continue };
                    // pdb2 names the elements TypeIndex; S_INLINEES values
                    // are IPI function IDs, never addresses or TPI items.
                    candidates.extend(list.inlinees.iter().filter_map(|id| local_name(ids, id.0)));
                }
                _ => {}
            }
        }
    }
    Ok((site_names(&scopes, &ends, ids), candidates.into_iter().cloned().collect()))
}

#[derive(Clone, Copy)]
struct Scope {
    start: u32,
    end: u32,
    kind: ScopeKind,
}

#[derive(Clone, Copy)]
enum ScopeKind {
    Procedure { parent: Option<u32>, terminator: u16, live: bool },
    Site { parent: Option<u32>, id: u32 },
}

fn procedure_end(kind: u16) -> Option<u16> {
    match kind {
        // S_[LG]PROC32, old _ST spellings, and S_LPROC32_DPC.
        0x110f | 0x1110 | 0x100a | 0x100b | 0x1155 => Some(S_END),
        // S_[LG]PROC32_ID and S_LPROC32_DPC_ID.
        0x1146 | 0x1147 | 0x1156 => Some(S_PROC_ID_END),
        _ => None,
    }
}

fn site_names(
    scopes: &[Scope],
    ends: &BTreeMap<u32, u16>,
    ids: &BTreeMap<u32, String>,
) -> Vec<String> {
    let mut counts = BTreeMap::new();
    for scope in scopes {
        *counts.entry(scope.end).or_insert(0usize) += 1;
    }

    // Symbol order is stream order. An explicit parent must be the current
    // procedure or inline site and enclose both the site and its terminator.
    // Keep an invalid enclosing range as a barrier until its declared end.
    let mut active: Vec<(Scope, bool)> = Vec::new();
    let mut names = BTreeSet::new();
    for &scope in scopes {
        while active.last().is_some_and(|(previous, _)| previous.end < scope.start) {
            active.pop();
        }
        if scope.end <= scope.start {
            continue;
        }
        let (kind, nested, name) = match scope.kind {
            ScopeKind::Procedure { parent, terminator, live } => {
                (terminator, parent.is_none() && live && active.is_empty(), None)
            }
            ScopeKind::Site { parent, id } => (
                S_INLINESITE_END,
                active.last().is_some_and(|(outer, valid)| {
                    *valid && parent == Some(outer.start) && scope.end < outer.end
                }),
                local_name(ids, id),
            ),
        };
        let end = ends.get(&scope.end).copied();
        // A linked procedure ID can use the regular S_END terminator;
        // an inline site still requires its specific end record.
        let terminates = end == Some(kind) || (kind == S_PROC_ID_END && end == Some(S_END));
        let valid = nested && terminates && counts[&scope.end] == 1;
        if valid {
            names.extend(name);
        }
        active.push((scope, valid));
    }
    names.into_iter().cloned().collect()
}

fn is_local_id(id: u32) -> bool {
    // IDs below the first user-defined slot and encoded cross-module
    // references cannot name a local LF_FUNC_ID record.
    (0x1000..0x8000_0000).contains(&id)
}

fn is_c_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn local_name(ids: &BTreeMap<u32, String>, id: u32) -> Option<&String> {
    if !is_local_id(id) {
        return None;
    }
    ids.get(&id).filter(|name| is_c_name(name))
}

fn check_inlinees(raw: &[u8]) -> pdb2::Result<()> {
    // raw_bytes includes the u16 kind, then u32 count and exactly count
    // u32 IPI IDs. pdb2 0.11.0 has a debug_assert on that count; keep
    // malformed data out of its parser in debug and release.
    let Some(header) = raw.get(2..6) else { return Err(Error::UnexpectedEof) };
    let count = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if count.checked_mul(4) != raw.len().checked_sub(6) {
        return Err(Error::InvalidStreamLength("S_INLINEES"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
