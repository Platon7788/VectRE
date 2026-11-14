//! Slices of assembled values (`SubPiece` over `Piece`/`SubPiece`).
//!
//! A partial register write assembles a new slot version from the old one
//! (`rcx#1 = Piece(SubPiece(rcx#0, 1), cl)`, `ssa_build::write_operand`),
//! and a later read of the written part slices it back
//! (`SubPiece(rcx#1, 0)` of width 1). Read through the assembly, the slice
//! is the written value itself; then nothing reads the assembly, DCE drops
//! it, and the old version — often the register's entry value — is no
//! longer read. Without this an `x86` `mov cl, [m]; and cl, 0Fh` made the
//! function read `ecx` on entry (a false `thiscall` object).
//!
//! Exact identities only (bytes, little-endian; `Piece(hi, lo)` puts `lo`
//! at byte 0):
//!
//! - `SubPiece(Piece(hi, lo), 0)` of `lo`'s width → `lo`;
//! - `SubPiece(Piece(hi, lo), |lo|)` of `hi`'s width → `hi`;
//! - a slice inside one half → the slice of that half;
//! - `SubPiece(SubPiece(x, a), b)` → `SubPiece(x, a + b)`, except through
//!   the read of a 32-bit register name (`SubPiece(rcx#0, 0)` of width 4 of
//!   an eight-byte slot): High maps that read to a parameter, and merged
//!   into `SubPiece(rcx#0, 1)` it would read the eight-byte slot instead.
//!
//! The 32-bit register name read itself is not folded either (comment in
//! [`fold_slices`]), nor is the upper half of a 32-bit write
//! (`Piece(SubPiece(rcx#0, 4), x)`, eight-byte slot, four-byte `x`): read
//! through that assembly it reaches the older version, keeping it alive
//! longer and leaving the newer one a single reader — High then both inlines
//! its value and keeps its assignment. Byte and word writes still fold. Slices of a stack pointer version are left alone: the frame analysis
//! reads SP arithmetic off the slot versions (`pop`/`add esp, N` after a
//! call), and a folded read would let DCE drop them.
//!
//! Whole-half results become copies (the op is rewritten to `Copy`, which
//! [`super::propagate_copies`] then threads through); the rest stay
//! `SubPiece` with a new source. A slice straddling both halves stays.

use rustc_hash::FxHashMap;
use smallvec::smallvec;
use vect_ir::{Location, OpCode, Operand, Space, SsaFunc, ValueId};

/// How a value is assembled: `Piece(hi, lo)` or `SubPiece(x, offset)`.
#[derive(Clone, Copy)]
enum Shape {
    Piece { hi: ValueId, lo: ValueId },
    Slice { of: ValueId, offset: u64 },
}

/// Fold every `SubPiece` of an assembled value (module comment).
pub fn fold_slices(f: &mut SsaFunc) {
    let mut shapes: FxHashMap<ValueId, Shape> = FxHashMap::default();
    for b in &f.blocks {
        for op in &b.ops {
            let Some(out) = op.output else { continue };
            match (op.code, op.inputs.as_slice()) {
                (OpCode::Piece, [Operand::Value(hi), Operand::Value(lo)]) => {
                    shapes.insert(out, Shape::Piece { hi: *hi, lo: *lo });
                }
                (OpCode::SubPiece, [Operand::Value(of), Operand::Const { value: offset, .. }])
                    if !register_name_read(f, *of, *offset, out) =>
                {
                    shapes.insert(out, Shape::Slice { of: *of, offset: *offset });
                }
                _ => {}
            }
        }
    }
    if shapes.is_empty() {
        return;
    }
    let size = |f: &SsaFunc, v: ValueId| u64::from(f.values[v.index()].size);
    for bi in 0..f.blocks.len() {
        for oi in 0..f.blocks[bi].ops.len() {
            let op = &f.blocks[bi].ops[oi];
            let (Some(out), OpCode::SubPiece) = (op.output, op.code) else { continue };
            let (mut of, mut offset, csize) = match op.inputs.as_slice() {
                [Operand::Value(of), Operand::Const { value, size }] => (*of, *value, *size),
                _ => continue,
            };
            // A 32-bit register name read stays a read of the register: High
            // gives it the register's variable. Folded, the written value
            // itself would be read — a frame load becomes a frame variable
            // (the C printer then backs the frame with bytes) and recognisers
            // keyed on register variables (low division, flattening state)
            // no longer see their operands.
            if is_stack_pointer(f, of) || register_name_read(f, of, offset, out) {
                continue;
            }
            let width = size(f, out);
            let start = (of, offset);
            // Each step moves to a strictly smaller value or a definition
            // earlier in the chain; the bound is a safeguard.
            for _ in 0..16 {
                match shapes.get(&of).copied() {
                    Some(Shape::Slice { of: inner, offset: a }) => {
                        of = inner;
                        offset += a;
                    }
                    Some(Shape::Piece { hi, lo }) => {
                        let lo_w = size(f, lo);
                        if offset + width <= lo_w {
                            of = lo;
                        } else if offset >= lo_w && !word_write(f, of, lo_w) {
                            of = hi;
                            offset -= lo_w;
                        } else {
                            break;
                        }
                    }
                    None => break,
                }
            }
            if (of, offset) == start {
                continue;
            }
            let whole = offset == 0 && size(f, of) == width;
            let op = &mut f.blocks[bi].ops[oi];
            if whole {
                op.code = OpCode::Copy;
                op.inputs = smallvec![Operand::Value(of)];
            } else {
                op.inputs =
                    smallvec![Operand::Value(of), Operand::Const { value: offset, size: csize }];
            }
        }
    }
}

/// `SubPiece(of, 0)` of width 4 out of an eight-byte register slot version:
/// the read of an x86 32-bit register name.
fn register_name_read(f: &SsaFunc, of: ValueId, offset: u64, out: ValueId) -> bool {
    let def = &f.values[of.index()];
    offset == 0
        && f.values[out.index()].size == 4
        && def.size == 8
        && matches!(def.location, Location::Slot(vn) if vn.space == Space::Register)
}

/// `of` is a 32-bit write of a register slot: an eight-byte assembly whose
/// low part is four bytes.
fn word_write(f: &SsaFunc, of: ValueId, lo_w: u64) -> bool {
    let def = &f.values[of.index()];
    lo_w == 4
        && def.size == 8
        && matches!(def.location, Location::Slot(vn) if vn.space == Space::Register)
}

/// A version of the stack pointer slot (`rsp`/`esp`, register file offset 32).
fn is_stack_pointer(f: &SsaFunc, v: ValueId) -> bool {
    matches!(f.values[v.index()].location,
        Location::Slot(vn) if vn.space == Space::Register && vn.offset == STACK_POINTER)
}

/// `regfile`: general register `n` at `n * 8`; `rsp` is register 4.
const STACK_POINTER: u64 = 32;
