//! Calls whose printed form contradicts what the machine shows of them.

use vect_decomp::high::{ExprId, ExprKind, HighFunc, Stmt, TypeHint};

/// x86: the calls in `high` whose callee frees more stack bytes (`ret N`,
/// its [`vect_decomp::high::Passing::purge`]) than the call passes on the
/// stack — a `__stdcall` that takes one argument printed with none (the
/// argument went to a slot the function also uses for itself). In C such a
/// call pushes less than the callee pops. `(call, bytes passed, freed)`.
pub(super) fn underpassed(high: &HighFunc, bits: u32) -> Vec<(u64, u32, u32)> {
    if bits != 32 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for t in high.call_types.iter().filter(|t| t.passing.purge > 0) {
        let args = high.blocks.iter().flat_map(|b| &b.stmts).find_map(|s| match s {
            Stmt::Call { addr, args, .. } if *addr == t.addr => Some(args),
            _ => None,
        });
        let Some(args) = args else { continue };
        let regs = usize::from(t.passing.ecx_edx);
        let last = args.len().saturating_sub(usize::from(t.passing.eax));
        // A `double` or a 64-bit integer takes two stack words.
        let wide = |i: usize| (i < 64 && t.doubles & (1 << i) != 0) || size(high, args[i]) > 4;
        let passed: u32 = (regs..last).map(|i| if wide(i) { 8 } else { 4 }).sum();
        if passed < t.passing.purge {
            out.push((t.addr, passed, t.passing.purge));
        }
    }
    out
}

/// Bytes of the value `e`, as the printer types it.
fn size(high: &HighFunc, e: ExprId) -> u16 {
    match high.expr(e) {
        ExprKind::Const { size, .. } | ExprKind::Load { size, .. } | ExprKind::Op { size, .. } => {
            *size
        }
        ExprKind::Var(v) => match high.vars.get(v.index()).map(|x| x.hint) {
            Some(
                TypeHint::Unsigned { size }
                | TypeHint::Signed { size }
                | TypeHint::Pointer { size }
                | TypeHint::Unknown { size },
            ) => size,
            None => 4,
        },
    }
}
