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
use vect_lift::x86::scalar_fp::{FpBin, FpFlag, FpOp, compare_flag, scalar_fp};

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
        // Never printed whole: its flags print one by one ([`flag_of`]).
        FpOp::Compare { .. } => false,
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
        FpOp::Compare { width } => format!("ucomi{}", fw(width)),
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
        FpOp::Compare { .. } => unreachable!("a compare prints by its flags"),
    };
    p.write(&def);
    p.write("\n");
}

// ── Scalar compares: one flag at a time ─────────────────────────────────

/// A flag of a scalar compare, `SubPiece(ucomisd(a, b), k):1`: the compare's
/// width, the flag and the compared operands.
pub(super) fn flag_of(high: &HighFunc, e: ExprId) -> Option<(u16, FpFlag, [ExprId; 2])> {
    let ExprKind::Op { code: OpCode::SubPiece, args, size: 1 } = high.expr(e) else {
        return None;
    };
    let [cmp, off] = args[..] else { return None };
    let ExprKind::Const { value, .. } = *high.expr(off) else { return None };
    let ExprKind::Op { code: OpCode::Intrinsic(id), args: ops, size: 3 } = high.expr(cmp) else {
        return None;
    };
    let FpOp::Compare { width } = scalar_fp(*id)? else { return None };
    let [a, b] = ops[..] else { return None };
    let flag = compare_flag(value)?;
    (expr_size(high, a) == width && expr_size(high, b) == width).then_some((width, flag, [a, b]))
}

fn flag_tag(flag: FpFlag) -> &'static str {
    match flag {
        FpFlag::Carry => "cf",
        FpFlag::Parity => "pf",
        FpFlag::Zero => "zf",
    }
}

fn flag_name(p: &Printer, width: u16, flag: FpFlag) -> String {
    format!("{}_{}", name(p, FpOp::Compare { width }), flag_tag(flag))
}

/// Print a compare flag as its helper's call.
pub(super) fn emit_flag(p: &mut Printer, high: &HighFunc, e: ExprId) -> bool {
    let Some((width, flag, [a, b])) = flag_of(high, e) else { return false };
    p.write(&flag_name(p, width, flag));
    p.write("(");
    emit_expr(p, high, a);
    p.write(", ");
    emit_expr(p, high, b);
    p.write(")");
    p.set_out(CTy::U(1), Shape::Atom);
    true
}

/// Define a compare flag's helper. IEEE: unordered (a NaN operand) sets all
/// three; otherwise CF is `a < b` and ZF is `a == b`.
pub(super) fn declare_flag(p: &mut Printer, width: u16, flag: FpFlag, first: bool) {
    if first {
        p.write("#include <string.h>\n");
    }
    let (u, f) = (uint(width), float(width));
    let r = match flag {
        FpFlag::Carry => "!(a >= b)",
        FpFlag::Parity => "a != a || b != b",
        FpFlag::Zero => "!(a < b || a > b)",
    };
    let name = flag_name(p, width, flag);
    p.write(&format!(
        "static uint8_t {name}({u} x, {u} y) {{ {f} a, b; memcpy(&a, &x, {width}); memcpy(&b, &y, {width}); return {r}; }}\n"
    ));
}

/// Split the three-byte result of a scalar compare into its flags: C has no
/// three-byte integer, and the code reads the flags one by one anyway. A
/// variable defined by a compare and read only as `SubPiece(v, k):1` becomes
/// one byte variable per flag read, each assigned at the compare's own
/// position (the operands are evaluated where the compare evaluated them,
/// with nothing between), and each read is that variable.
pub(super) fn split_compares(high: &mut HighFunc) {
    // Variables defined by a compare: (block, stmt, var, compare expr).
    let mut defs: Vec<(usize, usize, VarId, ExprId)> = Vec::new();
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if let Stmt::Assign { dst, src, .. } = s
                && let ExprKind::Op { code: OpCode::Intrinsic(id), size: 3, args } = high.expr(*src)
                && args.len() == 2
                && matches!(scalar_fp(*id), Some(FpOp::Compare { .. }))
            {
                defs.push((bi, si, *dst, *src));
            }
        }
    }
    if defs.is_empty() {
        return;
    }
    let targets: HashSet<VarId> = defs.iter().map(|d| d.2).collect();
    let var_of = |high: &HighFunc, e: ExprId| match high.expr(e) {
        ExprKind::Var(v) if targets.contains(v) => Some(*v),
        _ => None,
    };
    // Reads: `SubPiece(Var(v), k):1` at a flag offset is fine; any other
    // occurrence of `Var(v)` keeps `v` whole.
    let mut flag_reads: Vec<(ExprId, VarId, u64)> = Vec::new();
    let mut whole: HashSet<VarId> = HashSet::new();
    for (i, e) in high.exprs.iter().enumerate() {
        let ExprKind::Op { code, args, size } = e else { continue };
        for (ai, &a) in args.iter().enumerate() {
            let Some(v) = var_of(high, a) else { continue };
            let offset = match args.get(1).map(|&o| high.expr(o)) {
                Some(ExprKind::Const { value, .. })
                    if *code == OpCode::SubPiece && ai == 0 && *size == 1 =>
                {
                    compare_flag(*value).map(|_| *value)
                }
                _ => None,
            };
            match offset {
                Some(k) => flag_reads.push((ExprId(i as u32), v, k)),
                None => {
                    whole.insert(v);
                }
            }
        }
    }
    for b in &high.blocks {
        for s in &b.stmts {
            let direct: SmallVec<[ExprId; 4]> = match s {
                Stmt::Assign { src, .. } => [*src].into_iter().collect(),
                Stmt::Store { addr, val, .. } => [*addr, *val].into_iter().collect(),
                Stmt::Call { args, .. } => args.iter().copied().collect(),
                Stmt::Branch { cond, .. } => cond.iter().copied().collect(),
                Stmt::Return { val, .. } => val.iter().copied().collect(),
                Stmt::JumpInd { target, .. } => [*target].into_iter().collect(),
            };
            for e in direct {
                if let Some(v) = var_of(high, e) {
                    whole.insert(v);
                }
            }
        }
    }
    for &(p, _, a) in &high.phi_args {
        whole.extend([p, a]);
    }
    whole.extend(high.entry_values.iter().map(|(v, _)| *v));
    let mut inserts: Vec<(usize, usize, Vec<Stmt>)> = Vec::new();
    for &(bi, si, v, cmp) in &defs {
        if whole.contains(&v) {
            continue;
        }
        let mut offsets: Vec<u64> = flag_reads.iter().filter(|r| r.1 == v).map(|r| r.2).collect();
        offsets.sort_unstable();
        offsets.dedup();
        let Stmt::Assign { addr, .. } = high.blocks[bi].stmts[si] else { continue };
        let base = high.vars[v.index()].name.clone();
        let mut stmts = Vec::new();
        for k in offsets {
            let Some(flag) = compare_flag(k) else { continue };
            let fv = high.intern_var(
                format!("{base}_{}", flag_tag(flag)),
                TypeHint::Unsigned { size: 1 },
                VarOrigin::Scratch,
            );
            let off = high.intern(ExprKind::Const { value: k, size: 1 });
            let read = high.intern(ExprKind::Op {
                code: OpCode::SubPiece,
                args: [cmp, off].into_iter().collect(),
                size: 1,
            });
            stmts.push(Stmt::Assign { dst: fv, src: read, addr });
            for r in flag_reads.iter().filter(|r| r.1 == v && r.2 == k) {
                high.exprs[r.0.index()] = ExprKind::Var(fv);
            }
        }
        inserts.push((bi, si, stmts));
    }
    // Last position first, so earlier positions stay valid.
    inserts.sort_by_key(|x| std::cmp::Reverse((x.0, x.1)));
    for (bi, si, stmts) in inserts {
        high.blocks[bi].stmts.splice(si..=si, stmts);
    }
}

// ── Win64 floating parameters ────────────────────────────────────────────

/// A parameter printed as `double`: Win64 (and x86 `__vectorcall`) passes
/// it in its vector register, so the C caller puts it in the same place.
/// x86 passes floats on the stack through x87 loads, which may quiet a
/// signalling NaN: refused there.
pub(super) fn float_param(p: &Printer, param: &crate::signature::Param) -> bool {
    let in_register = p.abi.bits == 64 || matches!(param.loc, crate::signature::ParamLoc::Reg(_));
    in_register && param.kind == ValueKind::Float && param.size == 8
}

/// At entry, each `double` parameter's bits become the `uint64_t` the body
/// reads ([`declare_float_params`]'s helper: `memcpy` keeps every bit, NaN
/// payloads included).
pub(super) fn float_param_bits(p: &mut Printer, sig: &Signature) {
    let floats: Vec<usize> =
        sig.params.iter().filter(|q| float_param(p, q)).map(|q| q.index).collect();
    for i in floats {
        p.write(&format!("    uint64_t a{i} = __vect_f64_to_bits(a{i}_f);\n"));
    }
}

/// The helper [`float_param_bits`] calls, once per translation unit.
pub(super) fn declare_float_params(p: &mut Printer, sig: &Signature) {
    if !sig.params.iter().any(|q| float_param(p, q)) {
        return;
    }
    p.write(
        "#include <string.h>\n#ifndef __VECT_F64_TO_BITS\n#define __VECT_F64_TO_BITS\n\
         static uint64_t __vect_f64_to_bits(double x) { uint64_t y; memcpy(&y, &x, 8); return y; }\n\
         #endif\n",
    );
}
