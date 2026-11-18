//! A 128-by-64 division whose operands are extensions of 8-byte values.
//!
//! `cqo; idiv r64` (signed `%` and `/` of `lua_Integer`, `luaV_mod`) lifts
//! to `IntSRem(Piece(SubPiece(IntSExt(a), 8), a), IntSExt(b))` of 16 bytes,
//! `xor edx, edx; div r64` to `IntDiv(Piece(0, a), IntZExt(b))`. Both
//! operands are 8-byte values extended the way the operation reads them
//! (sign for `s/`/`s%`, zero for `/`/`%`), so the 16-byte result is the
//! 8-byte operation's, extended the same way. The instruction traps exactly
//! when the 8-byte C operation is undefined: `/ 0`, and `MIN / -1` — the
//! only quotient of such operands that does not fit in 64 bits.
//!
//! The node becomes `IntSExt(IntSDiv(a, b))` (or `IntZExt`), and the low
//! slice above it ([`super::slice`]) is the 8-byte operation. A variable
//! operand (`v18 = Piece(SubPiece(IntSExt(a), 8), a)`, read by both `s/`
//! and `s%`) contributes its own low slice, not its definition's operands:
//! those may read memory that has changed since.
use super::*;

/// How deep [`same`] compares two trees.
const SAME_DEPTH: usize = 8;

/// The extension an operand of a division is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ext {
    Zero,
    Sign,
}

impl Ext {
    fn code(self) -> OpCode {
        match self {
            Ext::Zero => OpCode::IntZExt,
            Ext::Sign => OpCode::IntSExt,
        }
    }
}

/// How to get the 8-byte value an operand extends.
#[derive(Clone, Copy)]
enum Narrow {
    /// This node, of at most eight bytes.
    Node(ExprId),
    /// The low eight bytes of this variable.
    Low(ExprId),
    /// This constant, as eight bytes.
    Const(u64),
}

pub(super) fn narrow_divisions(high: &mut HighFunc) {
    let defs = single_defs(high);
    for i in 0..high.exprs.len() {
        let ExprKind::Op { code, args, size: 16 } = &high.exprs[i] else { continue };
        let ext = match code {
            OpCode::IntDiv | OpCode::IntRem => Ext::Zero,
            OpCode::IntSDiv | OpCode::IntSRem => Ext::Sign,
            _ => continue,
        };
        let (code, &[a, b]) = (*code, &args[..]) else { continue };
        let (Some(x), Some(y)) =
            (operand(high, &defs, a, ext, true), operand(high, &defs, b, ext, true))
        else {
            continue;
        };
        let x = build(high, x, ext);
        let y = build(high, y, ext);
        let op = high.intern(ExprKind::Op { code, args: smallvec::smallvec![x, y], size: 8 });
        high.exprs[i] = ExprKind::Op { code: ext.code(), args: smallvec::smallvec![op], size: 16 };
    }
}

/// The 8-byte value the 16-byte operand `e` is the `ext`-extension of. A
/// variable (`follow`) qualifies by its single definition's shape.
fn operand(
    high: &HighFunc,
    defs: &[Option<ExprId>],
    e: ExprId,
    ext: Ext,
    follow: bool,
) -> Option<Narrow> {
    if expr_size(high, e) != 16 {
        return None;
    }
    match high.expr(e) {
        ExprKind::Op { code, args, .. } if *code == ext.code() && args.len() == 1 => {
            (expr_size(high, args[0]) <= 8).then_some(Narrow::Node(args[0]))
        }
        // The arena holds a wide constant as a `u64`: its upper bytes are zero
        // (the lifter's `xorps` zero; no pass folds an extension of a negative
        // constant into a 16-byte one — the convention `fold_constant_slices`
        // relies on too). Sign extension then needs bit 63 clear.
        ExprKind::Const { value, .. } => {
            (ext == Ext::Zero || (*value as i64) >= 0).then_some(Narrow::Const(*value))
        }
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
            let (hi, lo) = (args[0], args[1]);
            let ok = expr_size(high, lo) == 8
                && match ext {
                    Ext::Zero => is_zero(high, hi),
                    Ext::Sign => sign_of(high, hi, lo),
                };
            ok.then_some(Narrow::Node(lo))
        }
        ExprKind::Var(v) if follow => {
            let src = defs.get(v.index()).copied().flatten()?;
            operand(high, defs, src, ext, false)?;
            Some(Narrow::Low(e))
        }
        _ => None,
    }
}

/// The 8-byte node of `n`.
fn build(high: &mut HighFunc, n: Narrow, ext: Ext) -> ExprId {
    match n {
        Narrow::Node(x) if expr_size(high, x) == 8 => x,
        Narrow::Node(x) => {
            high.intern(ExprKind::Op { code: ext.code(), args: smallvec::smallvec![x], size: 8 })
        }
        Narrow::Low(v) => {
            let zero = high.intern(ExprKind::Const { value: 0, size: 4 });
            high.intern(ExprKind::Op {
                code: OpCode::SubPiece,
                args: smallvec::smallvec![v, zero],
                size: 8,
            })
        }
        Narrow::Const(value) => high.intern(ExprKind::Const { value, size: 8 }),
    }
}

/// A zero of any width, possibly extended.
fn is_zero(high: &HighFunc, e: ExprId) -> bool {
    match high.expr(e) {
        ExprKind::Const { value: 0, .. } => true,
        ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt, args, .. } if args.len() == 1 => {
            is_zero(high, args[0])
        }
        _ => false,
    }
}

/// `hi` (8 bytes) is the sign of `lo`: `SubPiece(IntSExt(lo), 8)` (`cqo`)
/// or `IntSRight(lo, 63)` (`sar rdx, 63`).
fn sign_of(high: &HighFunc, hi: ExprId, lo: ExprId) -> bool {
    if expr_size(high, hi) != 8 {
        return false;
    }
    match high.expr(hi) {
        ExprKind::Op { code: OpCode::SubPiece, args, .. } if args.len() == 2 => {
            semantic::subpiece_offset(high, args) == Some(8)
                && matches!(high.expr(args[0]),
                    ExprKind::Op { code: OpCode::IntSExt, args: inner, size: 16 }
                        if inner.len() == 1 && same(high, inner[0], lo, SAME_DEPTH))
        }
        ExprKind::Op { code: OpCode::IntSRight, args, .. } if args.len() == 2 => {
            matches!(high.expr(args[1]), ExprKind::Const { value: 63, .. })
                && same(high, args[0], lo, SAME_DEPTH)
        }
        _ => false,
    }
}

/// Two trees of one expression that compute the same value: the same node,
/// or the same shape over the same variables, constants and loads (loads
/// of one expression read memory at the same point).
fn same(high: &HighFunc, a: ExprId, b: ExprId, depth: usize) -> bool {
    if a == b {
        return true;
    }
    if depth == 0 {
        return false;
    }
    match (high.expr(a), high.expr(b)) {
        (ExprKind::Var(x), ExprKind::Var(y)) => x == y,
        (ExprKind::Const { value: x, size: s }, ExprKind::Const { value: y, size: t }) => {
            x == y && s == t
        }
        (ExprKind::Load { addr: x, size: s, .. }, ExprKind::Load { addr: y, size: t, .. }) => {
            s == t && same(high, *x, *y, depth - 1)
        }
        (
            ExprKind::Op { code: c, args: x, size: s },
            ExprKind::Op { code: d, args: y, size: t },
        ) => {
            c == d
                && s == t
                && x.len() == y.len()
                && x.iter().zip(y.iter()).all(|(&p, &q)| same(high, p, q, depth - 1))
        }
        _ => false,
    }
}

/// For each variable assigned exactly once, and not a φ, an entry value or
/// a call result: the source of that assignment.
fn single_defs(high: &HighFunc) -> Vec<Option<ExprId>> {
    let n = high.vars.len();
    let mut count = vec![0u32; n];
    let mut src = vec![None; n];
    for s in high.blocks.iter().flat_map(|b| &b.stmts) {
        match s {
            Stmt::Assign { dst, src: e, .. } if dst.index() < n => {
                count[dst.index()] += 1;
                src[dst.index()] = Some(*e);
            }
            Stmt::Call { ret: Some(r), .. } if r.index() < n => count[r.index()] += 2,
            _ => {}
        }
    }
    for &(v, _) in high.entry_values.iter().chain(&high.call_values) {
        if let Some(c) = count.get_mut(v.index()) {
            *c += 2;
        }
    }
    (0..n)
        .map(|i| src[i].filter(|_| count[i] == 1 && !high.phi.get(i).copied().unwrap_or(false)))
        .collect()
}
