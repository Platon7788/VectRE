//! Structural type decisions at actual C declarations (optional Q0 observer).
use super::{Printer, TypeHint};
use crate::signature::{Param, ParamLoc};

/// A type class evidenced by the emitter, not a guess from an integer carrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeclType {
    /// There is no positive evidence of a source class.
    Unknown,
    /// An integer of independently inferred sign and width.
    Int { signed: bool, bytes: u16 },
    /// An inferred pointer. The pointee is not part of this comparison.
    Pointer,
    /// A declaration emitted as floating-point (not merely storing such bits).
    Float { bytes: u16 },
}

/// ABI or frame placement recorded by the printer, never a printed name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeclPlace {
    /// A retained formal declaration (debug overlay may not be used by Q0).
    Parameter { index: usize, loc: ParamLoc, storage_bytes: u16 },
    /// A scalar declaration at a printer frame offset (check its native provenance before joining).
    Frame { offset: i64, storage_bytes: u16 },
}

impl From<&Param> for DeclPlace {
    fn from(p: &Param) -> Self {
        Self::Parameter { index: p.index, loc: p.loc, storage_bytes: p.size }
    }
}

/// One kept declaration decision, independent of the C spelling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TypeObservation {
    /// Where the declared value lives.
    pub place: DeclPlace,
    /// The class witnessed by the actual declaration.
    pub ty: DeclType,
}

pub(super) struct AtLine {
    pub(super) line: u32,
    pub(super) value: TypeObservation,
}

pub(super) fn from_hint(hint: TypeHint) -> DeclType {
    match hint {
        TypeHint::Unsigned { size: bytes @ (1 | 2 | 4 | 8) } => {
            DeclType::Int { signed: false, bytes }
        }
        TypeHint::Signed { size: bytes @ (1 | 2 | 4 | 8) } => DeclType::Int { signed: true, bytes },
        TypeHint::Pointer { .. } => DeclType::Pointer,
        _ => DeclType::Unknown,
    }
}

pub(super) fn hint_width(hint: TypeHint) -> u16 {
    match hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

impl Printer<'_> {
    pub(super) fn observe(&mut self, place: DeclPlace, ty: DeclType) {
        if let Some(declarations) = &mut self.observations {
            declarations.push(AtLine { line: self.line, value: TypeObservation { place, ty } });
        }
    }

    pub(super) fn observation_prefix(&mut self, first_line: u32, added: u32) {
        let Some(declarations) = &mut self.observations else { return };
        for row in declarations.iter_mut().filter(|row| row.line >= first_line) {
            row.line += added;
        }
    }

    pub(super) fn observation_filter(&mut self, kept: &[bool]) {
        let Some(declarations) = &mut self.observations else { return };
        declarations.retain(|d| kept.get(d.line as usize - 1).copied().unwrap_or(true));
    }
}
