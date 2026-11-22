//! A double-width division whose operands are extensions of single-width
//! values: 128-by-64 on x64, 64-by-32 on x86.
//!
//! `cqo; idiv r64` (signed `%` and `/` of `lua_Integer`, `luaV_mod`) lifts
//! to `IntSRem(Piece(SubPiece(IntSExt(a), 8), a), IntSExt(b))` of 16 bytes,
//! `xor edx, edx; div r64` to `IntDiv(Piece(0, a), IntZExt(b))`. On x86,
//! `cdq; idiv r32` and `xor edx, edx; div r32` (or `m32`) lift the same way
//! one width down: an 8-byte division of `Piece(edx, eax)`. Both operands
//! are values of the single width `N` (8 or 4 bytes) extended the way the
//! operation reads them (sign for `s/`/`s%`, zero for `/`/`%`), so the
//! double-width result is the `N`-byte operation's, extended the same way.
//!
//! The instruction traps (`#DE`) exactly when the `N`-byte C operation is
//! undefined. Unsigned: the quotient of `zext(x) / zext(y)` is at most `x`,
//! so it always fits `N` bytes — only `/ 0` traps, and `x / 0` is undefined
//! in C. Signed: `|sext(x) / sext(y)| ≤ |x|`, which fits except for
//! `MIN / -1` (quotient `2^(8N-1)`): the instruction traps, and C leaves
//! both `MIN / -1` and `MIN % -1` undefined (C11 6.5.5p6) — on x86 and x64
//! a compiler emits the same trapping `idiv` for them. With `/ 0` the two
//! agree again. So no defined C execution differs from the machine's.
//!
//! The node becomes `IntSExt(IntSDiv(a, b))` (or `IntZExt`), and the low
//! slice above it ([`super::slice`] on x64, `return_bits::project_gp32` on
//! x86) is the `N`-byte operation. A variable operand (`v18 =
//! Piece(SubPiece(IntSExt(a), 8), a)`, read by both `s/` and `s%`)
//! contributes its own low slice, not its definition's operands: those may
//! read memory that has changed since. An upper half reached through a
//! variable's definition (x86 keeps `edx` in its own variable) may be
//! compared with the lower half only when that definition reads no memory.
//! A real double-width dividend (`div` after `mul`, an upper word that is
//! a value of its own) stays a refused double-width division.
use super::defs::dominating_defs;
use super::*;
use traps::{SAME_DEPTH, reads_memory, same};

/// How many variable definitions and `Piece` halves [`half`] follows.
const HOPS: usize = 6;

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

/// The double width of a division and the single width it narrows to.
#[derive(Clone, Copy)]
struct Width {
    wide: u16,
    narrow: u16,
}

/// How to get the single-width value an operand extends.
#[derive(Clone, Copy)]
enum Narrow {
    /// This node, of at most the single width.
    Node(ExprId),
    /// The low single-width bytes of this variable.
    Low(ExprId),
    /// This constant, at the single width.
    Const(u64),
}

/// `bits`: the mode. 16-byte divisions narrow in either; 8-byte ones only
/// on x86, where they are the `EDX:EAX` form (x64 divides 8 bytes natively).
pub(super) fn narrow_divisions(high: &mut HighFunc, bits: u32) {
    let defs = dominating_defs(high);
    for i in 0..high.exprs.len() {
        let ExprKind::Op { code, args, size } = &high.exprs[i] else { continue };
        let w = match *size {
            16 => Width { wide: 16, narrow: 8 },
            8 if bits == 32 => Width { wide: 8, narrow: 4 },
            _ => continue,
        };
        let ext = match code {
            OpCode::IntDiv | OpCode::IntRem => Ext::Zero,
            OpCode::IntSDiv | OpCode::IntSRem => Ext::Sign,
            _ => continue,
        };
        let (code, &[a, b]) = (*code, &args[..]) else { continue };
        let (Some(x), Some(y)) =
            (operand(high, &defs, a, ext, w, true), operand(high, &defs, b, ext, w, true))
        else {
            continue;
        };
        let x = build(high, x, ext, w);
        let y = build(high, y, ext, w);
        let fresh = high.exprs.len();
        let op =
            high.intern(ExprKind::Op { code, args: smallvec::smallvec![x, y], size: w.narrow });
        // A node interned before may be a double-width division of its own
        // (`div cx`): only a new one is known narrow.
        if op.index() >= fresh {
            high.narrow_divisions.push(op);
        }
        high.exprs[i] =
            ExprKind::Op { code: ext.code(), args: smallvec::smallvec![op], size: w.wide };
    }
}

/// The single-width value the double-width operand `e` is the
/// `ext`-extension of. A variable (`follow`) qualifies by its single
/// definition's shape.
fn operand(
    high: &HighFunc,
    defs: &[Option<ExprId>],
    e: ExprId,
    ext: Ext,
    w: Width,
    follow: bool,
) -> Option<Narrow> {
    if expr_size(high, e) != w.wide {
        return None;
    }
    match high.expr(e) {
        ExprKind::Op { code, args, .. } if *code == ext.code() && args.len() == 1 => {
            (expr_size(high, args[0]) <= w.narrow).then_some(Narrow::Node(args[0]))
        }
        ExprKind::Const { value, .. } => narrow_const(*value, ext, w).map(Narrow::Const),
        ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => {
            operand(high, defs, args[0], ext, w, follow)
        }
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
            let (hi, lo) = (args[0], args[1]);
            let ok = expr_size(high, lo) == w.narrow
                && match ext {
                    Ext::Zero => is_zero(high, defs, hi, HOPS),
                    Ext::Sign => sign_of(high, defs, hi, lo, w.narrow, false, HOPS),
                };
            ok.then_some(Narrow::Node(lo))
        }
        ExprKind::Var(v) if follow => {
            let src = defs.get(v.index()).copied().flatten()?;
            operand(high, defs, src, ext, w, false)?;
            Some(Narrow::Low(e))
        }
        _ => None,
    }
}

/// The single-width constant a double-width one extends.
///
/// The arena holds a 16-byte constant as a `u64`: its upper bytes are zero
/// (the lifter's `xorps` zero; no pass folds an extension of a negative
/// constant into a 16-byte one — the convention `fold_constant_slices`
/// relies on too). Sign extension then needs bit 63 clear. An 8-byte
/// constant is whole: it must equal the extension of its low four bytes.
fn narrow_const(value: u64, ext: Ext, w: Width) -> Option<u64> {
    if w.wide == 16 {
        return (ext == Ext::Zero || (value as i64) >= 0).then_some(value);
    }
    let low = const_in_width(value, w.narrow);
    let extended = match ext {
        Ext::Zero => low,
        Ext::Sign => low as u32 as i32 as i64 as u64,
    };
    (extended == value).then_some(low)
}

/// The single-width node of `n`.
fn build(high: &mut HighFunc, n: Narrow, ext: Ext, w: Width) -> ExprId {
    match n {
        Narrow::Node(x) if expr_size(high, x) == w.narrow => x,
        Narrow::Node(x) => high.intern(ExprKind::Op {
            code: ext.code(),
            args: smallvec::smallvec![x],
            size: w.narrow,
        }),
        Narrow::Low(v) => {
            let zero = high.intern(ExprKind::Const { value: 0, size: 4 });
            high.intern(ExprKind::Op {
                code: OpCode::SubPiece,
                args: smallvec::smallvec![v, zero],
                size: w.narrow,
            })
        }
        Narrow::Const(value) => high.intern(ExprKind::Const { value, size: w.narrow }),
    }
}

/// What `e` is through one step: the source of a singly defined variable,
/// or the `Piece` half a `SubPiece` of a `Piece` (directly or through such
/// a variable) selects. `true` with it: a definition was crossed.
fn half(high: &HighFunc, defs: &[Option<ExprId>], e: ExprId) -> Option<(ExprId, bool)> {
    let def = |x: ExprId| match high.expr(x) {
        ExprKind::Var(v) => defs.get(v.index()).copied().flatten(),
        _ => None,
    };
    match high.expr(e) {
        ExprKind::Var(_) => def(e).map(|s| (s, true)),
        ExprKind::Op { code: OpCode::SubPiece, args, size } if args.len() == 2 => {
            let (src, crossed) = match def(args[0]) {
                Some(s) => (s, true),
                None => (args[0], false),
            };
            let ExprKind::Op { code: OpCode::Piece, args: parts, .. } = high.expr(src) else {
                return None;
            };
            let [hi, lo] = parts[..] else { return None };
            let (lo_w, off) = (expr_size(high, lo), semantic::subpiece_offset(high, args)?);
            if off == 0 && lo_w == *size {
                Some((lo, crossed))
            } else if off == u64::from(lo_w) && expr_size(high, hi) == *size {
                Some((hi, crossed))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// A zero of any width, possibly copied, extended or held by a variable,
/// or `x ^ x`/`x - x` (`xor edx, edx` before the lifter folds it) or `x &
/// 0` ([`identities::absorbed`]) of a defined `x`: a parameter or a
/// variable with a dominating definition — an undefined read must not
/// vanish into a zero.
fn is_zero(high: &HighFunc, defs: &[Option<ExprId>], e: ExprId, hops: usize) -> bool {
    match high.expr(e) {
        ExprKind::Const { value, size } => {
            matches!(size, 1 | 2 | 4 | 8 | 16) && const_in_width(*value, *size) == 0
        }
        ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt, args, size }
            if args.len() == 1 && expr_size(high, args[0]) <= *size =>
        {
            is_zero(high, defs, args[0], hops)
        }
        // A copy keeps its width: one between widths is no copy.
        ExprKind::Op { code: OpCode::Copy, args, size }
            if args.len() == 1 && expr_size(high, args[0]) == *size =>
        {
            is_zero(high, defs, args[0], hops)
        }
        ExprKind::Op { code, args, size }
            if identities::absorbed(high, *code, args, *size) == Some(0) =>
        {
            defined(high, defs, e, SAME_DEPTH)
        }
        _ if hops > 0 => half(high, defs, e).is_some_and(|(x, _)| is_zero(high, defs, x, hops - 1)),
        _ => false,
    }
}

/// `hi` (`n` bytes) is the sign of `lo`: `SubPiece(IntSExt(lo), n)`
/// (`cqo`/`cdq`) or `IntSRight(lo, 8n - 1)` (`sar edx, 31`), possibly held
/// by a variable or a `Piece` half. Once a definition is `crossed`, the
/// compared tree must read no memory: a load there ran at another point.
fn sign_of(
    high: &HighFunc,
    defs: &[Option<ExprId>],
    hi: ExprId,
    lo: ExprId,
    n: u16,
    crossed: bool,
    hops: usize,
) -> bool {
    if expr_size(high, hi) != n {
        return false;
    }
    let matches_lo = |x: ExprId| equal(high, defs, x, lo, crossed);
    match high.expr(hi) {
        ExprKind::Op { code: OpCode::SubPiece, args, .. }
            if args.len() == 2
                && semantic::subpiece_offset(high, args) == Some(u64::from(n))
                && matches!(high.expr(args[0]),
                    ExprKind::Op { code: OpCode::IntSExt, args: inner, size }
                        if *size == 2 * n
                            && inner.len() == 1
                            && expr_size(high, inner[0]) == n
                            && matches_lo(inner[0])) =>
        {
            true
        }
        ExprKind::Op { code: OpCode::IntSRight, args, .. }
            if args.len() == 2
                && matches!(high.expr(args[1]), ExprKind::Const { value, .. }
                    if *value == u64::from(8 * n - 1))
                && expr_size(high, args[0]) == n
                && matches_lo(args[0]) =>
        {
            true
        }
        _ if hops > 0 => half(high, defs, hi)
            .is_some_and(|(x, c)| sign_of(high, defs, x, lo, n, crossed || c, hops - 1)),
        _ => false,
    }
}

/// `x` and `lo` hold the same value: [`same`] trees once each is followed
/// through variable definitions and `Piece` halves ([`half`]; `mov edx,
/// eax` copies `eax` into `edx`'s own variable). A tree reached across a
/// definition (or `crossed` already) must read no memory.
fn equal(high: &HighFunc, defs: &[Option<ExprId>], x: ExprId, lo: ExprId, crossed: bool) -> bool {
    let chain = |mut e: ExprId, mut crossed: bool| {
        let mut out = vec![(e, crossed)];
        for _ in 0..HOPS {
            let Some((next, c)) = half(high, defs, e) else { break };
            (e, crossed) = (next, crossed || c);
            out.push((e, crossed));
        }
        out
    };
    let (xs, ls) = (chain(x, crossed), chain(lo, false));
    xs.iter().any(|&(a, ca)| {
        ls.iter().any(|&(b, cb)| {
            same(high, a, b, SAME_DEPTH) && !((ca || cb) && reads_memory(high, a, SAME_DEPTH))
        })
    })
}

/// Every variable `e` reads is a parameter or has a dominating definition,
/// and `e` reads no memory.
fn defined(high: &HighFunc, defs: &[Option<ExprId>], e: ExprId, depth: usize) -> bool {
    match high.expr(e) {
        ExprKind::Const { .. } => true,
        ExprKind::Var(v) => {
            matches!(high.vars.get(v.index()).map(|x| x.origin), Some(VarOrigin::Param { .. }))
                || defs.get(v.index()).is_some_and(Option::is_some)
        }
        ExprKind::Load { .. } => false,
        ExprKind::Op { args, .. } => {
            depth > 0 && args.iter().all(|&a| defined(high, defs, a, depth - 1))
        }
    }
}
