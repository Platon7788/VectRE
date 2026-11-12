//! x86 EDX:EAX return as one `uint64_t`.
//!
//! An eight-byte integer return on x86 lives in two registers. High knows the
//! value of each at every block with `Return` ([`HighFunc::ret_values`]); the
//! C return is their composition. At each such block a fresh variable
//! `R = Piece(edx, eax)` is assigned just before the `Return` and becomes the
//! block's return value, so out-of-SSA treats it like any other return
//! variable. If any returning block lacks either half, nothing changes and the
//! printer keeps its refusal: a guessed half would be a fabricated value.
use super::*;

/// Compose the EDX:EAX return at every returning block; `true` when done.
pub(super) fn compose(high: &mut HighFunc, sig: &Signature, abi: &Abi) -> bool {
    if abi.bits != 32 {
        return false;
    }
    let Some(ret) = sig.ret.filter(|r| r.kind == ValueKind::Int && r.size > abi.ptr) else {
        return false;
    };
    if ret.size != 2 * abi.ptr {
        return false;
    }
    let Some(hi_slot) = abi.ret_hi else { return false };
    let lo_slot = abi.ret_int;
    let value = |high: &HighFunc, block: BlockId, slot: u64| {
        high.ret_values.iter().find(|&&(b, s, _)| b == block && s == slot).map(|&(_, _, v)| v)
    };
    // (block index, statement index of its Return, lo, hi) — all or nothing.
    let mut sites = Vec::new();
    for (bi, b) in high.blocks.iter().enumerate() {
        let Some(si) = b.stmts.iter().position(|s| matches!(s, Stmt::Return { .. })) else {
            continue;
        };
        let (Some(lo), Some(hi)) =
            (value(high, b.id, lo_slot.offset), value(high, b.id, hi_slot.offset))
        else {
            return false;
        };
        sites.push((bi, si, lo, hi));
    }
    if sites.is_empty() {
        return false;
    }
    for (n, (bi, si, lo, hi)) in sites.into_iter().enumerate() {
        let lo = word(high, lo, abi.ptr);
        let hi = word(high, hi, abi.ptr);
        let piece = high.intern(ExprKind::Op {
            code: OpCode::Piece,
            args: [hi, lo].into_iter().collect(),
            size: ret.size,
        });
        let r = high.intern_var(
            format!("ret64_{n}"),
            TypeHint::Unknown { size: ret.size },
            VarOrigin::Scratch,
        );
        let addr = match high.blocks[bi].stmts[si] {
            Stmt::Return { addr, .. } => addr,
            _ => high.blocks[bi].start,
        };
        high.blocks[bi].stmts.insert(si, Stmt::Assign { dst: r, src: piece, addr });
        let id = high.blocks[bi].id;
        high.ret_values.retain(|&(b, s, _)| !(b == id && s == lo_slot.offset));
        high.ret_values.push((id, lo_slot.offset, r));
    }
    true
}

/// A register half as a word: the variable itself when it already is one.
fn word(high: &mut HighFunc, v: VarId, ptr: u16) -> ExprId {
    let var = high.intern(ExprKind::Var(v));
    let size = match high.vars[v.index()].hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    };
    if size == ptr {
        return var;
    }
    let zero = high.intern(ExprKind::Const { value: 0, size: 1 });
    high.intern(ExprKind::Op {
        code: OpCode::SubPiece,
        args: [var, zero].into_iter().collect(),
        size: ptr,
    })
}
