//! Scalar floating-point operations, SSE and x87, as C arithmetic.
//!
//! The lifter keeps `addsd`, `fmul`, `cvttsd2si` and the like as intrinsic
//! nodes over bit patterns; [`vect_lift::x86::scalar_fp`] says what each
//! computes. A C `double` operation is that operation: compilers use SSE for
//! it, on x86 too. `float` is the same except that MSVC keeps intermediate
//! results of 32-bit code in a `double`, so there they are cast
//! ([`text`]). What C does not say exactly is a helper:
//!
//! - `minsd`/`maxsd` are `a < b ? a : b` / `a > b ? a : b` — the second
//!   operand wins on NaN and on equal values (`-0.0` vs `+0.0`);
//! - a relation that holds for a NaN is the negation of the opposite one, and
//!   two need each operand twice ([`text::declare`]).
//!
//! A conversion to an integer is C's: compilers for these processors give the
//! instruction's result for a value out of range too.
//!
//! [`types`] decides which variables are `double` and `float`; the others hold
//! bits, and `__vect_bits_f64`/`__vect_f64_to_bits` go between.
use super::*;
use smallvec::SmallVec;
use vect_lift::x86::scalar_fp::{FpOp, scalar_fp};

mod sse_sqrt;
mod text;
pub(super) mod types;
pub(super) use sse_sqrt::{SqrtSupport, close_function};
pub(super) use text::{
    declare, emit_arg, emit_bits, emit_declared_float_value, emit_moved, emit_truth, memory,
};

/// Drop the destination-lane input of operations that ignore its value
/// (`sqrtsd`, `cvtsi2sd`, `cvtss2sd`, `cvtsd2ss`: the decoder names the
/// destination as read because its upper lanes survive). A vector register
/// read only there no longer keeps its 16 bytes alive. An extension of a floating
/// value to its own width is a copy of it, and so is its low part as wide as it.
pub(super) fn normalize(high: &mut HighFunc) {
    for i in 0..high.exprs.len() {
        if let ExprKind::Op { code: OpCode::IntZExt | OpCode::SubPiece, args, size } =
            &high.exprs[i]
            && let Some(&x) = args.first()
            && args.get(1).is_none_or(|_| semantic::subpiece_offset(high, args) == Some(0))
            && operation(high, x).is_some_and(|(op, _)| result(op) == Some(*size))
        {
            high.copy_expr(ExprId(i as u32), x);
        }
    }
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
        FpOp::Sqrt { width } => widths[..] == [width] && size == width,
        FpOp::FromInt { int_width, width } => widths[..] == [int_width] && size == width,
        FpOp::ToIntTrunc { width, int_width } => widths[..] == [width] && size == int_width,
        FpOp::Widen => widths[..] == [4] && size == 8,
        FpOp::Narrow => widths[..] == [8] && size == 4,
        FpOp::Relation { width, .. } => widths[..] == [width, width] && size == 1,
        FpOp::Quiet => widths[..] == [8] && size == 8,
        // `vect_analysis::fold_relations` leaves none that is read.
        FpOp::Compare { .. } => false,
        FpOp::Math { binary, .. } => {
            size == 8 && widths.len() == 1 + usize::from(binary) && widths.iter().all(|w| *w == 8)
        }
    };
    fits.then_some(op)
}

/// The operation of `e` when it is one, with its operands.
fn operation(high: &HighFunc, e: ExprId) -> Option<(FpOp, &[ExprId])> {
    let ExprKind::Op { code, args, size } = high.expr(e) else { return None };
    Some((op_of(high, *code, args, *size)?, args))
}

/// The width of the floating value `op` gives; `None`: an integer.
fn result(op: FpOp) -> Option<u16> {
    match op {
        FpOp::Bin { width, .. } | FpOp::Sqrt { width } | FpOp::FromInt { width, .. } => Some(width),
        FpOp::Widen | FpOp::Quiet | FpOp::Math { .. } => Some(8),
        FpOp::Narrow => Some(4),
        FpOp::ToIntTrunc { .. } | FpOp::Relation { .. } | FpOp::Compare { .. } => None,
    }
}

/// The width of `op`'s operands as floating values; `None`: integers.
fn operand(op: FpOp) -> Option<u16> {
    match op {
        FpOp::Bin { width, .. }
        | FpOp::Sqrt { width }
        | FpOp::ToIntTrunc { width, .. }
        | FpOp::Relation { width, .. }
        | FpOp::Compare { width } => Some(width),
        FpOp::Narrow | FpOp::Quiet | FpOp::Math { .. } => Some(8),
        FpOp::Widen => Some(4),
        FpOp::FromInt { .. } => None,
    }
}

/// A sign operation over bits: `x ^ sign` is `-x`, `x & ~sign` is `fabs(x)`.
fn sign(high: &HighFunc, e: ExprId) -> Option<(bool, ExprId)> {
    let ExprKind::Op { code, args, size: size @ (4 | 8) } = high.expr(e) else { return None };
    let [x, k] = args[..] else { return None };
    let ExprKind::Const { value, .. } = *high.expr(k) else { return None };
    let bit = 1u64 << (size * 8 - 1);
    match code {
        OpCode::IntXor if value == bit => Some((true, x)),
        OpCode::IntAnd if value == bit - 1 => Some((false, x)),
        _ => None,
    }
}

/// A parameter printed as `double` or `float`, in the place the C caller puts
/// it: Win64 (and x86 `__vectorcall`) passes it in its vector register, other
/// x86 functions take it on the stack.
pub(super) fn float_param(p: &Printer, param: &crate::signature::Param) -> bool {
    let on_stack = matches!(param.loc, crate::signature::ParamLoc::Stack { .. });
    let width = param.size == 8 || (param.size == 4 && on_stack && p.abi.bits == 32);
    param.kind == ValueKind::Float && width
}

/// The name of a parameter in the header: one whose body reads its bits is
/// `aN_f` there, and `aN` the bits.
pub(super) fn header_name(p: &Printer, param: &crate::signature::Param) -> String {
    let name = format!("a{}", param.index);
    let bits = float_param(p, param) && !p.floats.contains_key(&name);
    if bits { format!("{name}_f") } else { name }
}

/// At entry, the bits of each such parameter (`memcpy` keeps every one of
/// them, NaN payloads included).
pub(super) fn float_param_bits(p: &mut Printer, sig: &Signature) {
    for param in sig.params.iter().filter(|q| float_param(p, q)).collect::<Vec<_>>() {
        let from = header_name(p, param);
        if from.ends_with("_f") {
            let (i, bits) = (param.index, param.size * 8);
            p.write(&format!("    uint{bits}_t a{i} = __vect_f{bits}_to_bits({from});\n"));
        }
    }
}

/// `id` is a floating value of `width` bytes whatever reads it: a result, or a
/// variable that is one.
pub(super) fn is_value(p: &Printer, high: &HighFunc, id: ExprId, width: u16) -> bool {
    let named = |name: String| p.floats.get(&name) == Some(&width);
    match high.expr(id) {
        ExprKind::Var(v) => named(var_c_name(&high.vars[v.index()])),
        ExprKind::Load { addr, class, .. } => frame_slot(high, *addr, *class, &p.abi)
            .is_some_and(|k| !p.frame.memory.backed(k) && named(p.frame.slot_name(k))),
        ExprKind::Op { code: OpCode::Copy, args, .. } => is_value(p, high, args[0], width),
        ExprKind::Const { .. } => false,
        ExprKind::Op { .. } => match (operation(high, id), sign(high, id)) {
            (Some((op, _)), _) => result(op) == Some(width),
            (None, Some((_, x))) => is_value(p, high, x, width),
            (None, None) => false,
        },
    }
}

/// A floating argument whose C object already holds the bits. Its address
/// can be read without expressing an x86 floating value copy. Operations
/// (other than an exact copy) and byte-backed frame loads are not lvalues
/// of this C type.
pub(super) fn double_lvalue(p: &Printer, high: &HighFunc, mut id: ExprId) -> Option<String> {
    for _ in 0..MAX_PRINT_DEPTH {
        let name = match *high.expr(id) {
            ExprKind::Var(v) => var_c_name(&high.vars[v.index()]),
            ExprKind::Load { addr, size: 8, class } => {
                let offset = frame_slot(high, addr, class, &p.abi)?;
                if p.frame.memory.backed(offset) {
                    return None;
                }
                p.frame.slot_name(offset)
            }
            ExprKind::Op { code: OpCode::Copy, ref args, size: 8 } if args.len() == 1 => {
                id = args[0];
                continue;
            }
            _ => return None,
        };
        return (p.floats.get(&name) == Some(&8)).then_some(name);
    }
    None
}

/// A name read as an integer: the bits of one that is a floating value.
pub(super) fn emit_name_bits(p: &mut Printer, name: &str) -> bool {
    let Some(&width) = p.floats.get(name) else { return false };
    p.write(&format!("__vect_f{}_to_bits({name})", width * 8));
    p.set_out(CTy::U(width), Shape::Atom);
    true
}

/// What is assigned to the name.
pub(super) fn emit_assigned(p: &mut Printer, high: &HighFunc, name: &str, src: ExprId) {
    match p.floats.get(name).copied() {
        Some(width) if p.seen_bits.contains(name) => emit_moved(p, high, src, width),
        Some(width) => text::emit_number(p, high, src, width),
        None => emit_top(p, high, src),
    }
}

/// The C type of a name that is a floating value.
pub(super) fn type_of(p: &Printer, name: &str) -> Option<&'static str> {
    p.floats.get(name).map(|w| if *w == 4 { "float" } else { "double" })
}
