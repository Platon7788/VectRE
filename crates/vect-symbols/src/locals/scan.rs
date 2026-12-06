//! Ordered module stream: commit a procedure only at its recorded terminator.
use pdb2::{FallibleIterator, ProcedureSymbol, Symbol, SymbolData, SymbolIter};

use super::{
    PdbCodeOffset, PdbFrameEvidence, PdbLocal, PdbLocalLifetime, PdbLocalLocation, PdbLocalOrigin,
    PdbLocalRole, PdbLocalStorage, PdbProcedureLocals, PdbProcedurePrototype, metadata, ranges,
};

const S_BPREL32: u16 = 0x110b;
const S_REGREL32: u16 = 0x1111;
const S_LOCAL: u16 = 0x113e;
const S_END: u16 = 0x0006;
const S_INLINESITE: u16 = 0x114d;
const S_INLINESITE_END: u16 = 0x114e;
const S_PROC_ID_END: u16 = 0x114f;
const S_INLINESITE2: u16 = 0x115d;

#[derive(Clone, Copy)]
enum EndKind {
    Ordinary,
    ProcedureId,
    InlineSite,
}

impl EndKind {
    fn accepts(self, kind: u16) -> bool {
        match self {
            Self::Ordinary => kind == S_END,
            // A linked procedure may have its terminator normalized to S_END.
            Self::ProcedureId => matches!(kind, S_PROC_ID_END | S_END),
            Self::InlineSite => kind == S_INLINESITE_END,
        }
    }
}

#[derive(Clone, Copy)]
struct Scope {
    record: u32,
    end: u32,
    end_kind: EndKind,
    visible: bool,
}

impl Scope {
    fn child(
        self,
        record: u32,
        encoded_parent: u32,
        end: u32,
        end_kind: EndKind,
        lexical: bool,
    ) -> Option<Self> {
        (encoded_parent == self.record && self.record < record && record < end && end < self.end)
            .then_some(Self { record, end, end_kind, visible: self.visible && lexical })
    }
}

struct Procedure {
    result: PdbProcedureLocals,
    scopes: Vec<Scope>,
    pending: Option<usize>,
}

pub(super) fn module(
    mut symbols: SymbolIter<'_>,
    ordinal: usize,
    out: &mut Vec<PdbProcedureLocals>,
) -> pdb2::Result<()> {
    let mut current: Option<Procedure> = None;
    while let Some(symbol) = symbols.next()? {
        let at = symbol.index().0;
        let kind = symbol.raw_kind();
        let Some(active) = &mut current else {
            if is_procedure(kind)
                && let Ok(SymbolData::Procedure(p)) = symbol.parse()
            {
                current = Procedure::new(p, ordinal, at, kind);
            }
            continue;
        };
        let scope = *active.scopes.last().expect("procedure scope");
        if at >= scope.end {
            active.pending = None;
            if at != scope.end || !scope.end_kind.accepts(kind) {
                // A missing/misplaced end does not prove any attribution.
                current = None;
                if is_procedure(kind)
                    && let Ok(SymbolData::Procedure(p)) = symbol.parse()
                {
                    current = Procedure::new(p, ordinal, at, kind);
                }
            } else if active.scopes.len() == 1 {
                out.push(current.take().expect("active procedure").result);
            } else {
                active.scopes.pop();
            }
            continue;
        }
        if symbol.ends_scope() {
            // An unaccounted-for terminator makes the enclosing scope ambiguous.
            current = None;
            continue;
        }
        if symbol.starts_scope() || is_procedure(kind) || matches!(kind, 0x1172..=0x1175) {
            active.pending = None;
            if let Some(child) = nested(&symbol, scope) {
                active.scopes.push(child);
            } else {
                current = None;
            }
            continue;
        }
        if kind == metadata::S_FRAMEPROC {
            active.pending = None;
            if active.scopes.len() == 1 {
                metadata::observe_frame(&mut active.result.frame, metadata::read_frame(&symbol));
            }
            continue;
        }
        if !scope.visible {
            continue;
        }
        if ranges::is_range(kind) {
            if let Some(index) = active.pending {
                let v = &mut active.result.locals[index];
                if let Some(location) = ranges::read(&symbol) {
                    v.locations.push(location);
                } else {
                    v.unavailable_ranges += 1;
                }
            }
            continue;
        }
        active.pending = None;
        if let Some(local) = read_local(&symbol, kind, scope.record) {
            if local.origin == PdbLocalOrigin::Local {
                active.pending = Some(active.result.locals.len());
            }
            active.result.locals.push(local);
        }
    }
    Ok(())
}

impl Procedure {
    fn new(p: ProcedureSymbol<'_>, module: usize, record: u32, kind: u16) -> Option<Self> {
        if p.parent.is_some() || p.end.0 <= record || p.offset.section == 0 || p.len == 0 {
            return None;
        }
        let entry = PdbCodeOffset { section: p.offset.section, offset: p.offset.offset };
        entry.offset.checked_add(p.len)?;
        Some(Self {
            result: PdbProcedureLocals {
                module,
                record,
                name: p.name.to_string().into_owned(),
                entry,
                code_size: p.len,
                debug_start_offset: p.dbg_start_offset,
                debug_end_offset: p.dbg_end_offset,
                prototype: match procedure_end(kind) {
                    EndKind::ProcedureId => {
                        PdbProcedurePrototype::Ipi { id: p.type_index.0, tpi: None }
                    }
                    _ => PdbProcedurePrototype::Tpi(p.type_index.0),
                },
                frame: PdbFrameEvidence::Missing,
                locals: Vec::new(),
            },
            scopes: vec![Scope {
                record,
                end: p.end.0,
                end_kind: procedure_end(kind),
                visible: true,
            }],
            pending: None,
        })
    }
}

fn is_procedure(kind: u16) -> bool {
    // Includes S_LPROC32_ID, which pdb2 parses but starts_scope omits.
    matches!(kind, 0x100a | 0x100b | 0x110f | 0x1110 | 0x1146 | 0x1147 | 0x1155 | 0x1156)
}

fn procedure_end(kind: u16) -> EndKind {
    if matches!(kind, 0x1146 | 0x1147 | 0x1156 | 0x1174 | 0x1175) {
        EndKind::ProcedureId
    } else {
        EndKind::Ordinary
    }
}

fn nested(symbol: &Symbol<'_>, parent: Scope) -> Option<Scope> {
    let kind = symbol.raw_kind();
    let record = symbol.index().0;
    // An ordinary block must decode completely before it can own locals.
    // Inline scopes are also validated but never counted as the caller's.
    match kind {
        0x0207 | 0x1103 => {
            let SymbolData::Block(b) = symbol.parse().ok()? else { return None };
            parent.child(record, b.parent.0, b.end.0, EndKind::Ordinary, true)
        }
        S_INLINESITE | S_INLINESITE2 => {
            let SymbolData::InlineSite(s) = symbol.parse().ok()? else { return None };
            parent.child(record, s.parent?.0, s.end.0, EndKind::InlineSite, false)
        }
        _ => {
            // The common parent/end prefix can bound other known scope kinds;
            // it is not enough to make them lexical or to interpret payloads.
            let raw = symbol.raw_bytes();
            let encoded_parent = u32::from_le_bytes(raw.get(2..6)?.try_into().ok()?);
            let end = u32::from_le_bytes(raw.get(6..10)?.try_into().ok()?);
            parent.child(record, encoded_parent, end, procedure_end(kind), false)
        }
    }
}

fn read_local(symbol: &Symbol<'_>, kind: u16, scope: u32) -> Option<PdbLocal> {
    if !matches!(kind, S_BPREL32 | S_REGREL32 | S_LOCAL) {
        return None;
    }
    let record = symbol.index().0;
    match symbol.parse().ok()? {
        SymbolData::BasePointerRelative(v) => Some(legacy(
            record,
            scope,
            v.name,
            v.type_index.0,
            PdbLocalOrigin::BasePointerRelative,
            PdbLocalStorage::BasePointerRelative(v.offset),
        )),
        SymbolData::RegisterRelative(v) => Some(legacy(
            record,
            scope,
            v.name,
            v.type_index.0,
            PdbLocalOrigin::RegisterRelative,
            PdbLocalStorage::RegisterRelative { register: v.register.0, displacement: v.offset },
        )),
        SymbolData::Local(v) => Some(PdbLocal {
            record,
            scope,
            name: v.name.to_string().into_owned(),
            type_index: v.type_index.0,
            origin: PdbLocalOrigin::Local,
            role: if v.flags.isparam { PdbLocalRole::Parameter } else { PdbLocalRole::Local },
            optimized_out: Some(v.flags.isoptimizedout),
            compiler_generated: Some(v.flags.compgenx),
            unavailable_ranges: 0,
            locations: Vec::new(),
        }),
        _ => None,
    }
}

fn legacy(
    record: u32,
    scope: u32,
    name: pdb2::RawString<'_>,
    type_index: u32,
    origin: PdbLocalOrigin,
    storage: PdbLocalStorage,
) -> PdbLocal {
    PdbLocal {
        record,
        scope,
        name: name.to_string().into_owned(),
        type_index,
        origin,
        role: PdbLocalRole::Unspecified,
        optimized_out: None,
        compiler_generated: None,
        unavailable_ranges: 0,
        locations: vec![PdbLocalLocation {
            storage,
            lifetime: PdbLocalLifetime::Unspecified,
            piece_offset: None,
            may_have_no_name: false,
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminator_must_agree_with_the_scope_kind() {
        assert!(EndKind::Ordinary.accepts(S_END));
        assert!(!EndKind::Ordinary.accepts(S_INLINESITE_END));
        assert!(!EndKind::Ordinary.accepts(S_PROC_ID_END));
        assert!(EndKind::ProcedureId.accepts(S_PROC_ID_END));
        assert!(EndKind::ProcedureId.accepts(S_END));
        assert!(!EndKind::ProcedureId.accepts(S_INLINESITE_END));
        assert!(EndKind::InlineSite.accepts(S_INLINESITE_END));
        assert!(!EndKind::InlineSite.accepts(S_END));
    }

    #[test]
    fn hidden_parent_cannot_release_an_inner_scope_early() {
        let outer = Scope { record: 1, end: 100, end_kind: EndKind::Ordinary, visible: true };
        let inline = outer.child(10, 1, 80, EndKind::InlineSite, false).unwrap();
        let block = inline.child(20, 10, 70, EndKind::Ordinary, true).unwrap();
        assert!(!inline.visible && !block.visible);
        assert!(inline.child(20, 10, 90, EndKind::Ordinary, true).is_none());
        assert!(inline.child(20, 1, 70, EndKind::Ordinary, true).is_none());
    }
}
