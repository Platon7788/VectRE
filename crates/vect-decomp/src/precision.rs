//! Where the x87 stack may hold another number than a `double`.
//!
//! A register of the stack is 80 bits wide, its model holds a `double`
//! (`vect-lift` `x86::x87`). Arithmetic rounds as the control word says: to a
//! `double` in a Windows process, to more or fewer digits when the program
//! changes it. What a call leaves in `ST0` may carry more bits too. Storing it
//! as a `double` drops them in the machine as in C. A comparison or a
//! conversion sees them: `2.9999999999999999` is 2 as an integer and 3 after
//! rounding to a `double`. One diagnostic names both.

use vect_ir::{Location, OpCode, Operand, Origin, SsaFunc};
use vect_lift::x86::regfile::st;
use vect_lift::x86::scalar_fp::{FpOp, rounds_by_control_word, scalar_fp};

use crate::{Diagnostic, DiagnosticKind};

/// Whether an operation only computes a floating value from its inputs.
pub(crate) fn computes_float(code: OpCode) -> bool {
    matches!(code, OpCode::Intrinsic(id) if scalar_fp(id).is_some())
}

/// Whether an operation may write memory.
pub(crate) fn clobbers_memory(op: &vect_ir::SsaOp) -> bool {
    matches!(op.code, OpCode::Store | OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_))
        && !computes_float(op.code)
}

/// What the reader of the function is told.
pub const PRECISION: &str =
    "x87 arithmetic is shown in double precision: the last digits may differ";

/// The first x87 operation whose `double` may differ from the register, if
/// there is one: one diagnostic for all of them.
#[must_use]
pub fn precision(ssa: &SsaFunc) -> Option<Diagnostic> {
    let wide = wide_values(ssa);
    let differs = |op: &vect_ir::SsaOp| {
        let OpCode::Intrinsic(id) = op.code else { return false };
        let wide = |i: &Operand| matches!((i, &wide), (Operand::Value(v), Some(w)) if w[v.index()]);
        rounds_by_control_word(id) || (scalar_fp(id).is_some() && op.inputs.iter().any(wide))
    };
    let addr = ssa.blocks.iter().flat_map(|b| &b.ops).find(|op| differs(op))?.addr;
    Some(Diagnostic { kind: DiagnosticKind::Precision, addr, message: PRECISION.into() })
}

/// For each value whether it may hold more than a `double`; `None`: no value.
fn wide_values(ssa: &SsaFunc) -> Option<Vec<bool>> {
    let on_stack = |slot: Location| match slot {
        Location::Slot(slot) => (0..8).any(|k| slot == st(k)),
        Location::Scratch => false,
    };
    let mut wide: Vec<bool> = ssa
        .values
        .iter()
        .map(|v| matches!(v.origin, Origin::Entry | Origin::Call { .. }) && on_stack(v.location))
        .collect();
    // Forward through moves, signs and the functions of the C runtime, whose
    // result comes in `ST0` as a call's does.
    loop {
        let mut changed = false;
        for b in &ssa.blocks {
            for phi in &b.phis {
                if !wide[phi.output.index()] && phi.args.iter().any(|(_, a)| wide[a.index()]) {
                    wide[phi.output.index()] = true;
                    changed = true;
                }
            }
            for op in &b.ops {
                let Some(out) = op.output.filter(|o| !wide[o.index()]) else { continue };
                let moves = match op.code {
                    OpCode::Copy | OpCode::IntXor | OpCode::IntAnd => {
                        op.inputs.iter().any(|i| matches!(i, Operand::Value(v) if wide[v.index()]))
                    }
                    OpCode::Intrinsic(id) => matches!(scalar_fp(id), Some(FpOp::Math { .. })),
                    _ => false,
                };
                if moves {
                    wide[out.index()] = true;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    wide.contains(&true).then_some(wide)
}
