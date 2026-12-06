//! Byte-demand transfer algebra shared by SSA and printable expressions.

use vect_ir::OpCode;

#[cfg(test)]
mod tests;

/// Which bytes of one operand can affect demanded output bytes.
#[derive(Clone, Copy)]
pub(crate) enum Part {
    /// Copy and bytewise operators need the same bytes of each input.
    Same,
    /// Modular arithmetic may propagate carry from any lower byte.
    Prefix,
    /// Any demand into a sign extension also needs its source sign byte.
    /// The caller has proved a nonzero source width.
    Sign(u16),
    /// `SubPiece(x, k)`: output byte `i` is `x`'s byte `i + k`.
    Slice(u64),
    /// `Piece(_, lo)`: `lo` (this many bytes) is the output's low bytes.
    Low(u64),
    /// `Piece(hi, _)`: `hi` starts above this many low bytes.
    High(u64),
}

impl Part {
    /// The input's bytes demanded when the output's bytes `m` are.
    pub(crate) fn carry(self, m: u64) -> u64 {
        let shift = |k: u64| u32::try_from(k).unwrap_or(u32::MAX);
        match self {
            Part::Same => m,
            Part::Prefix => whole((u64::BITS - m.leading_zeros()) as u16),
            Part::Sign(width) => {
                let low = whole(width);
                let sign = if m & !low == 0 { 0 } else { low ^ whole(width - 1) };
                (m & low) | sign
            }
            Part::Slice(k) => m.checked_shl(shift(k)).unwrap_or(0),
            Part::Low(w) => m & whole(u16::try_from(w).unwrap_or(u16::MAX)),
            Part::High(w) => m.checked_shr(shift(w)).unwrap_or(0),
        }
    }
}

/// Mask of all `size` bytes.
pub(crate) fn whole(size: u16) -> u64 {
    if size >= 64 { u64::MAX } else { (1u64 << size) - 1 }
}

/// Transfer for the checked modular/bitwise whitelist. Before using the
/// result, the caller must prove that every operand has the same nonzero
/// width as the output, within the mask and representation limits.
pub(crate) fn equal_width_part(code: OpCode, arity: usize) -> Option<Part> {
    match (code, arity) {
        (OpCode::IntAdd | OpCode::IntSub | OpCode::IntMult, 2) | (OpCode::IntNegate, 1) => {
            Some(Part::Prefix)
        }
        (OpCode::IntAnd | OpCode::IntOr | OpCode::IntXor, 2) | (OpCode::IntNot, 1) => {
            Some(Part::Same)
        }
        _ => None,
    }
}
