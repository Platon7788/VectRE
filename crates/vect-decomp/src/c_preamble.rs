//! C helpers are emitted only when expressions can reference them.
use crate::high::{ExprKind, HighFunc};
use vect_ir::OpCode;

pub(crate) fn preamble(high: &HighFunc, bits: u32) -> &'static str {
    let mult = high.exprs.iter().any(|e| matches!(e, ExprKind::Op { code: OpCode::IntMult, .. }));
    let upper = high.exprs.iter().any(|e| match e {
        ExprKind::Op { code: OpCode::SubPiece, args, .. } => args
            .get(1)
            .is_some_and(|&i| matches!(high.expr(i), ExprKind::Const { value, .. } if *value >= 4)),
        _ => false,
    });
    if bits != 32 || !mult || !upper {
        return "#include <stdint.h>\n";
    }
    "#include <stdint.h>\n\
static uint32_t __vect_umulh(uint32_t a, uint32_t b) {\n    \
uint32_t al = a & 0xffffu, ah = a >> 16, bl = b & 0xffffu, bh = b >> 16;\n    \
uint32_t p0 = al * bl, p1 = al * bh, p2 = ah * bl, p3 = ah * bh;\n    \
uint32_t c = (p0 >> 16) + (p1 & 0xffffu) + (p2 & 0xffffu);\n    \
return p3 + (p1 >> 16) + (p2 >> 16) + (c >> 16);\n}\n"
}
