//! Scalar SSE floating-point intrinsics print as C `float`/`double`
//! arithmetic.
//!
//! The lifter keeps `addsd`, `cvttsd2si` and the like as intrinsic nodes
//! over bit patterns; [`vect_lift::x86::scalar_fp`] says what each computes.
//! Values stay bit patterns in the C too (`uint64_t` for a `double` lane): a
//! static helper per operation copies its operands into `double`s, computes
//! and copies the result back. On x86-64 (and x86 with SSE2, the MSVC
//! default) a C `double` operation is that instruction under the default
//! rounding mode, so the helper is the instruction's exact meaning:
//!
//! - `minsd`/`maxsd` are `a < b ? a : b` / `a > b ? a : b` — the second
//!   operand wins on NaN and on equal values (`-0.0` vs `+0.0`), as in SSE;
//! - truncation to an integer gives the integer indefinite (only the sign
//!   bit set) for NaN and out-of-range values, as the instruction does,
//!   instead of C's undefined behaviour;
//! - only width-consistent nodes print; any other shape stays an explicit
//!   boundary. So does `sqrtsd`/`sqrtss`: C's `sqrt` is a library call at
//!   `/Od`, and the emitted C links no runtime.
use super::ctype::tw;
use super::*;
use smallvec::SmallVec;
use vect_lift::x86::scalar_fp::{FpBin, FpOp, scalar_fp};

/// Drop the destination-lane input of operations that ignore its value
/// (`sqrtsd`, `cvtsi2sd`, `cvtss2sd`, `cvtsd2ss`: the decoder names the
/// destination as read because its upper lanes survive). A vector register
/// read only there no longer keeps its 16 bytes alive.
pub(super) fn normalize(high: &mut HighFunc) {
    for e in &mut high.exprs {
        if let ExprKind::Op { code: OpCode::Intrinsic(id), args, .. } = e
            && args.len() == 2
            && scalar_fp(*id).is_some_and(|op| !op.reads_dest())
        {
            let src = args[1];
            args.clear();
            args.push(src);
        }
    }
}

/// The scalar floating-point operation an intrinsic node computes, if its
/// argument and result widths are the operation's own.
pub(super) fn op_of(high: &HighFunc, code: OpCode, args: &[ExprId], size: u16) -> Option<FpOp> {
    let OpCode::Intrinsic(id) = code else { return None };
    let op = scalar_fp(id)?;
    let widths: SmallVec<[u16; 2]> = args.iter().map(|&a| expr_size(high, a)).collect();
    let fits = match op {
        FpOp::Bin { width, .. } => widths[..] == [width, width] && size == width,
        // A library call in C: see the module comment.
        FpOp::Sqrt { .. } => false,
        FpOp::FromInt { int_width, width } => widths[..] == [int_width] && size == width,
        FpOp::ToIntTrunc { width, int_width } => widths[..] == [width] && size == int_width,
        FpOp::Widen => widths[..] == [4] && size == 8,
        FpOp::Narrow => widths[..] == [8] && size == 4,
    };
    fits.then_some(op)
}

fn tag(op: FpOp) -> String {
    let fw = |w: u16| if w == 4 { "ss" } else { "sd" };
    match op {
        FpOp::Bin { op, width } => {
            let name = match op {
                FpBin::Add => "add",
                FpBin::Sub => "sub",
                FpBin::Mul => "mul",
                FpBin::Div => "div",
                FpBin::Min => "min",
                FpBin::Max => "max",
            };
            format!("{name}{}", fw(width))
        }
        FpOp::Sqrt { width } => format!("sqrt{}", fw(width)),
        FpOp::FromInt { int_width, width } => format!("cvtsi{}2{}", int_width * 8, fw(width)),
        FpOp::ToIntTrunc { width, int_width } => format!("cvtt{}2si{}", fw(width), int_width * 8),
        FpOp::Widen => "cvtss2sd".into(),
        FpOp::Narrow => "cvtsd2ss".into(),
    }
}

fn name(p: &Printer, op: FpOp) -> String {
    format!("__vect_fp_{}_{:X}", tag(op), p.func_addr)
}

/// Print a call of the operation's helper.
pub(super) fn emit(
    p: &mut Printer,
    high: &HighFunc,
    code: OpCode,
    args: &[ExprId],
    size: u16,
) -> bool {
    let Some(op) = op_of(high, code, args, size) else { return false };
    p.write(&name(p, op));
    p.write("(");
    for (i, &a) in args.iter().enumerate() {
        if i > 0 {
            p.write(", ");
        }
        emit_expr(p, high, a);
    }
    p.write(")");
    p.set_out(CTy::U(tw(&p.abi, size)), Shape::Atom);
    true
}

fn uint(width: u16) -> &'static str {
    if width == 4 { "uint32_t" } else { "uint64_t" }
}

fn float(width: u16) -> &'static str {
    if width == 4 { "float" } else { "double" }
}

/// Define the operation's helper (once per function; the caller dedups).
pub(super) fn declare(p: &mut Printer, op: FpOp, first: bool) {
    if first {
        p.write("#include <string.h>\n");
    }
    let name = name(p, op);
    let def = match op {
        FpOp::Bin { op, width } => {
            let (u, f) = (uint(width), float(width));
            let r = match op {
                FpBin::Add => "a + b",
                FpBin::Sub => "a - b",
                FpBin::Mul => "a * b",
                FpBin::Div => "a / b",
                FpBin::Min => "a < b ? a : b",
                FpBin::Max => "a > b ? a : b",
            };
            format!(
                "static {u} {name}({u} x, {u} y) {{ {f} a, b, r; memcpy(&a, &x, {width}); memcpy(&b, &y, {width}); r = {r}; memcpy(&x, &r, {width}); return x; }}"
            )
        }
        FpOp::Sqrt { .. } => unreachable!("sqrt is a boundary"),
        FpOp::FromInt { int_width, width } => {
            let (u, f) = (uint(width), float(width));
            let (ui, si) = (uint(int_width), if int_width == 4 { "int32_t" } else { "int64_t" });
            format!(
                "static {u} {name}({ui} x) {{ {f} r = ({f})({si})x; {u} y; memcpy(&y, &r, {width}); return y; }}"
            )
        }
        FpOp::ToIntTrunc { width, int_width } => {
            let (u, f) = (uint(width), float(width));
            let (ui, si) = (uint(int_width), if int_width == 4 { "int32_t" } else { "int64_t" });
            // Valid exactly when the truncated value fits: above
            // `-2^(n-1) - 1` and below `2^(n-1)`. Where `-2^(n-1) - 1` is not
            // representable in the source format, `>= -2^(n-1)` says the same.
            let s = if width == 4 { "f" } else { "" };
            let (lo, hi, indefinite) = match (width, int_width) {
                (8, 4) => ("a > -2147483649.0".to_string(), "2147483648.0", "0x80000000U"),
                (_, 4) => (format!("a >= -2147483648.0{s}"), "2147483648.0", "0x80000000U"),
                _ => (
                    format!("a >= -9223372036854775808.0{s}"),
                    "9223372036854775808.0",
                    "0x8000000000000000ULL",
                ),
            };
            format!(
                "static {ui} {name}({u} x) {{ {f} a; memcpy(&a, &x, {width}); if (!({lo} && a < {hi}{s})) return {indefinite}; return ({ui})({si})a; }}"
            )
        }
        FpOp::Widen => format!(
            "static uint64_t {name}(uint32_t x) {{ float a; double r; uint64_t y; memcpy(&a, &x, 4); r = a; memcpy(&y, &r, 8); return y; }}"
        ),
        FpOp::Narrow => format!(
            "static uint32_t {name}(uint64_t x) {{ double a; float r; uint32_t y; memcpy(&a, &x, 8); r = (float)a; memcpy(&y, &r, 4); return y; }}"
        ),
    };
    p.write(&def);
    p.write("\n");
}
