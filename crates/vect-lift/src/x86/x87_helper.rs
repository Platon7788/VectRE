//! Functions of the C runtime that take their operands on the x87 stack:
//! `_ftol2` behind `(int)x`, `_CIpow` behind `pow(x, y)`. No calling convention
//! of C describes them, so a call of one is the operation it computes.

use iced_x86::Code;
use vect_ir::{FuncIr, IntrinsicId, Op, OpCode, Varnode};

use super::opaque::{encoding, part};
use super::operand::Emitter;
use super::regfile::{AF, CF, OF, PF, SF, ZF, st};
use super::x87::pop;

/// Numbers above iced's encodings: what a helper computes, the same by its
/// name alone, and the registers a call of it leaves behind.
const PROVEN: u32 = 0xFFFE;
const BY_NAME: u32 = 0xFFFD;
const LEFT_OVER: u32 = 0xFFFC;

/// The helpers by the C type or function that names what they compute.
const HELPERS: [&str; 20] = [
    "int32", "int64", "uint32", "uint64", "acos", "asin", "atan", "cos", "cosh", "exp", "log",
    "log10", "sin", "sinh", "sqrt", "tan", "tanh", "atan2", "fmod", "pow",
];
/// Where the functions begin, and those of two operands.
const FUNCTIONS: usize = 4;
const BINARY: usize = 17;

/// A helper of the C runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct X87Helper {
    index: usize,
    proven: bool,
}

impl X87Helper {
    /// The helper that computes `what`. `proven`: runs of its body showed it,
    /// not a name alone.
    #[must_use]
    pub fn new(what: &str, proven: bool) -> Option<Self> {
        Some(Self { index: HELPERS.iter().position(|h| *h == what)?, proven })
    }

    fn node(self) -> OpCode {
        OpCode::Intrinsic(match (self.proven, HELPERS[self.index]) {
            (true, "int32") => IntrinsicId(Code::Cvttsd2si_r32_xmmm64 as u32),
            (true, "int64") => IntrinsicId(Code::Cvttsd2si_r64_xmmm64 as u32),
            (proven, _) => {
                let base = if proven { PROVEN } else { BY_NAME };
                part(base, self.index as u32 + 1)
            }
        })
    }

    /// Put what a call of the helper at `at` does into `out`.
    pub fn lift(self, at: u64, out: &mut FuncIr) {
        let mut e = Emitter::new(out, at);
        let [eax, ecx, edx] = [0, 8, 16].map(|offset| Varnode::reg(offset, 4));
        let mut lost = vec![ecx, CF, PF, AF, ZF, SF, OF];
        match self.index {
            FUNCTIONS.. => {
                if self.index < BINARY {
                    e.unary(self.node(), st(0), st(0));
                } else {
                    // The first argument was pushed first.
                    e.binary(self.node(), st(1), st(1), st(0));
                    pop(&mut e);
                }
                lost.extend([eax, edx]);
            }
            _ if HELPERS[self.index].ends_with("32") => {
                e.unary(self.node(), eax, st(0));
                pop(&mut e);
                lost.push(edx);
            }
            _ => {
                let value = e.temp(8);
                e.unary(self.node(), value, st(0));
                pop(&mut e);
                e.binary(OpCode::SubPiece, eax, value, Varnode::constant(0, 1));
                e.binary(OpCode::SubPiece, edx, value, Varnode::constant(4, 1));
            }
        }
        for (k, register) in (1..).zip(lost) {
            e.push(Op::with_output(OpCode::Intrinsic(part(LEFT_OVER, k)), register, &[]));
        }
    }
}

/// The C function of the node `id` and whether it takes two arguments.
pub(super) fn math(id: IntrinsicId) -> Option<(&'static str, bool)> {
    let (PROVEN, part) = encoding(id) else { return None };
    let index =
        (part as usize).checked_sub(1).filter(|i| (FUNCTIONS..HELPERS.len()).contains(i))?;
    Some((HELPERS[index], index >= BINARY))
}

pub(super) fn name(id: IntrinsicId) -> Option<String> {
    let (base, part) = encoding(id);
    match base {
        PROVEN | BY_NAME => Some(format!("x87_{}", HELPERS.get((part as usize).checked_sub(1)?)?)),
        LEFT_OVER => Some(format!("x87_left_over_{part}")),
        _ => None,
    }
}

/// Whether the value is what a register holds by accident: no result.
#[must_use]
pub fn is_left_over(id: IntrinsicId) -> bool {
    encoding(id).0 == LEFT_OVER
}
