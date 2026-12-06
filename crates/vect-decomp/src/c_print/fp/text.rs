//! The text of floating-point expressions.
use super::*;
use vect_lift::x86::scalar_fp::{FpBin, Outcomes};

/// How tight the text around an operand binds: a looser operand gets
/// parentheses.
type Binding = u8;
const ANY: Binding = 0;
const SUM: Binding = 1;
const PRODUCT: Binding = 2;
const UNARY: Binding = 3;
const ATOM: Binding = 4;

fn name(width: u16) -> &'static str {
    if width == 4 { "float" } else { "double" }
}

/// A floating value moved somewhere its bits are seen, or assigned.
pub(in super::super) fn emit_moved(p: &mut Printer, high: &HighFunc, id: ExprId, width: u16) {
    emit(p, high, id, width, ANY);
}

/// Store into an actual float member without retyping the member or taking
/// a float-returning helper's x87 ABI route on x86 for a raw-bit source.
pub(in super::super) fn emit_declared_float_value(
    p: &mut Printer,
    high: &HighFunc,
    id: ExprId,
    width: u16,
) {
    if is_value(p, high, id, width) {
        emit_moved(p, high, id, width);
        return;
    }
    let bits = int_name(false, width);
    let value = name(width);
    p.write(&format!("((union {{ {bits} bits; {value} value; }}) {{ .bits = ("));
    emit_top(p, high, id);
    p.write(") }).value");
}

/// A floating value for something that computes with it.
pub(in super::super) fn emit_arg(p: &mut Printer, high: &HighFunc, id: ExprId, width: u16) {
    emit(p, high, id, width, SUM);
}

/// A floating value assigned to something that only computes with it.
pub(super) fn emit_number(p: &mut Printer, high: &HighFunc, id: ExprId, width: u16) {
    match operation(high, id) {
        Some((FpOp::Quiet, args)) => emit(p, high, args[0], width, ANY),
        _ => emit(p, high, id, width, ANY),
    }
}

/// The value `id` as a `float` or `double` of `width` bytes.
fn emit(p: &mut Printer, high: &HighFunc, id: ExprId, width: u16, around: Binding) {
    if !p.enter_expr() {
        return;
    }
    if !known(p, high, id, width, around) {
        p.write(&format!("__vect_bits_f{}(", width * 8));
        super::super::emit_top(p, high, id);
        p.write(")");
    }
    p.expr_depth -= 1;
}

/// [`emit()`] where `id` has a floating text of its own.
fn known(p: &mut Printer, high: &HighFunc, id: ExprId, width: u16, around: Binding) -> bool {
    match high.expr(id) {
        ExprKind::Var(v) => {
            let name = var_c_name(&high.vars[v.index()]);
            let float = p.floats.get(&name) == Some(&width);
            if float {
                p.write(&name);
            }
            float
        }
        ExprKind::Const { value, .. } => match literal(*value, width) {
            Some(text) if around == ATOM && text.starts_with('-') => {
                p.write(&format!("({text})"));
                true
            }
            Some(text) => {
                p.write(&text);
                true
            }
            None => false,
        },
        ExprKind::Load { addr, size, class } if *size == width => {
            match frame_slot(high, *addr, *class, &p.abi) {
                Some(offset) if p.frame.memory.backed(offset) => {
                    super::super::memory::emit_float_load(p, offset, width)
                }
                Some(offset) => {
                    let name = p.frame.slot_name(offset);
                    let float = p.floats.get(&name) == Some(&width);
                    if float {
                        p.write(&name);
                    }
                    float
                }
                None => {
                    load(p, high, *addr, width, around);
                    true
                }
            }
        }
        ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => {
            emit(p, high, args[0], width, around);
            true
        }
        _ => match operation(high, id) {
            Some((op, args)) if result(op) == Some(width) => {
                let args: SmallVec<[ExprId; 2]> = args.into();
                if sse_sqrt::of_expr(high, id, op).is_some() {
                    sse_sqrt::emit_typed(p, high, args[0], width);
                } else {
                    compute(p, high, op, &args, around);
                }
                true
            }
            Some(_) => false,
            None => match sign(high, id) {
                Some((true, x)) => {
                    parenthesized(p, around > UNARY, |p| {
                        p.write("-");
                        emit(p, high, x, width, ATOM);
                    });
                    true
                }
                // `fabsf` is a macro in the library of 32-bit code.
                Some((false, x)) => {
                    let open = if width == 4 { "(float)fabs(" } else { "fabs(" };
                    parenthesized(p, around > UNARY && width == 4, |p| {
                        p.write(open);
                        emit(p, high, x, width, SUM);
                        p.write(")");
                    });
                    true
                }
                None => false,
            },
        },
    }
}

/// A floating value in memory. One that cannot change is its literal; where the
/// rights of the section prove nothing, the value in the file is a comment.
fn load(p: &mut Printer, high: &HighFunc, addr: ExprId, width: u16, around: Binding) {
    let held = data_names::constant(p, high, addr, width);
    let text = held.and_then(|c| literal(c.bits, width));
    match (held, text) {
        (Some(c), Some(text)) if c.fixed => {
            parenthesized(p, around == ATOM && text.starts_with('-'), |p| p.write(&text));
        }
        (Some(c), Some(text)) => {
            memory(p, high, addr, width, true);
            let size = if width == 4 {
                f64::from(f32::from_bits(c.bits as u32)).abs()
            } else {
                f64::from_bits(c.bits).abs()
            };
            // Other numbers are no constants of a program.
            if size == 0.0 || (1e-30..1e30).contains(&size) {
                p.write(&format!(" /* {text} */"));
            }
        }
        _ => memory(p, high, addr, width, true),
    }
}

/// `*(double *)addr`, or the field of a structure that is one.
pub(in super::super) fn memory(
    p: &mut Printer,
    high: &HighFunc,
    addr: ExprId,
    width: u16,
    read: bool,
) {
    if !try_emit_typed_mem(p, high, addr, width, Access { read, float: true }) {
        p.write(&format!("*({} *)", name(width)));
        let m = p.mark();
        if data_names::emit_cell(p, high, addr, width) {
            p.insert_at(m, "&");
        } else {
            emit_wrapped(p, high, addr);
        }
    }
}

fn parenthesized(p: &mut Printer, with: bool, text: impl FnOnce(&mut Printer)) {
    if with {
        p.write("(");
    }
    text(p);
    if with {
        p.write(")");
    }
}

/// `bits` as a C literal; `None`: an infinity or a NaN.
fn literal(bits: u64, width: u16) -> Option<String> {
    if width == 4 {
        let v = f32::from_bits(bits as u32);
        return v.is_finite().then(|| format!("{v:?}f"));
    }
    let v = f64::from_bits(bits);
    v.is_finite().then(|| format!("{v:?}"))
}

/// A call of a function over floating values.
fn call(p: &mut Printer, high: &HighFunc, function: &str, args: &[ExprId], width: u16) {
    p.write(function);
    p.write("(");
    for (i, &a) in args.iter().enumerate() {
        if i > 0 {
            p.write(", ");
        }
        emit(p, high, a, width, SUM);
    }
    p.write(")");
}

/// An operation whose result is a floating value.
fn compute(p: &mut Printer, high: &HighFunc, op: FpOp, args: &[ExprId], around: Binding) {
    match op {
        FpOp::Bin { op: op @ (FpBin::Min | FpBin::Max), width } => {
            let name = if op == FpBin::Min { "min" } else { "max" };
            call(p, high, &format!("__vect_{name}_f{}", width * 8), args, width);
        }
        FpOp::Bin { op, width } => {
            let (sign, binding) = match op {
                FpBin::Add => ("+", SUM),
                FpBin::Sub => ("-", SUM),
                FpBin::Mul => ("*", PRODUCT),
                _ => ("/", PRODUCT),
            };
            // 32-bit code keeps more digits than a `float` between operations.
            let narrow = width == 4 && p.abi.bits == 32 && around > ANY;
            if narrow {
                p.write("(float)");
            }
            parenthesized(p, narrow || around > binding, |p| {
                operand(p, high, args, 0, binding);
                p.write(&format!(" {sign} "));
                operand(p, high, args, 1, binding + 1);
            });
        }
        FpOp::Sqrt { width } => {
            let open = if width == 4 { "(float)sqrt" } else { "sqrt" };
            parenthesized(p, width == 4 && around > UNARY, |p| call(p, high, open, args, width));
        }
        FpOp::Math { function, .. } => call(p, high, function, args, 8),
        FpOp::FromInt { int_width, width } => parenthesized(p, around > UNARY, |p| {
            p.write(&format!("({})", name(width)));
            let m = p.mark();
            emit_wrapped(p, high, args[0]);
            if p.last_out.0 != CTy::I(int_width) {
                p.insert_at(m, &format!("({})", int_name(true, int_width)));
            }
        }),
        FpOp::Widen => parenthesized(p, around > UNARY, |p| {
            p.write("(double)");
            emit(p, high, args[0], 4, UNARY);
        }),
        FpOp::Narrow => parenthesized(p, around > UNARY, |p| {
            p.write("(float)");
            emit(p, high, args[0], 8, UNARY);
        }),
        // Arithmetic quiets its operands itself.
        FpOp::Quiet if around > ANY || quiet(high, args[0]) => {
            emit(p, high, args[0], 8, around);
        }
        FpOp::Quiet => call(p, high, "__vect_quiet", args, 8),
        FpOp::ToIntTrunc { .. } | FpOp::Relation { .. } | FpOp::Compare { .. } => {
            unreachable!("an integer result")
        }
    }
}

/// Whether `id` is no signalling NaN.
fn quiet(high: &HighFunc, id: ExprId) -> bool {
    match high.expr(id) {
        ExprKind::Const { value, .. } => !f64::from_bits(*value).is_nan(),
        _ => operation(high, id).is_some_and(|(op, _)| result(op).is_some()),
    }
}

/// Operand `k` of a binary operation. A `float` widened for a `double`
/// operation needs no cast beside a `double`.
fn operand(p: &mut Printer, high: &HighFunc, args: &[ExprId], k: usize, around: Binding) {
    let widened = |e: ExprId| match operation(high, e) {
        Some((FpOp::Widen, inner)) => Some(inner[0]),
        _ => None,
    };
    match widened(args[k]) {
        Some(inner) if widened(args[1 - k]).is_none() => emit(p, high, inner, 4, around),
        _ => emit(p, high, args[k], expr_size(high, args[k]), around),
    }
}

/// The text of an operation as an integer: a truth, a converted number, or the
/// bits of a floating value.
pub(in super::super) fn emit_bits(
    p: &mut Printer,
    high: &HighFunc,
    code: OpCode,
    args: &[ExprId],
    size: u16,
) -> bool {
    let Some(op) = op_of(high, code, args, size) else { return false };
    if let Some(width) = sse_sqrt::width(code, op) {
        sse_sqrt::emit_bits(p, high, args[0], width);
        return true;
    }
    match op {
        FpOp::Relation { .. } => relation(p, high, op, args, false),
        FpOp::ToIntTrunc { width, int_width } => {
            let whole = std::mem::take(&mut p.top_bare);
            let ty = int_name(true, int_width);
            p.write(&match whole {
                true => format!("({ty})"),
                false => format!("({})({ty})", int_name(false, int_width)),
            });
            emit(p, high, args[0], width, UNARY);
            p.set_out(if whole { CTy::I(int_width) } else { CTy::U(int_width) }, Shape::Other);
        }
        _ => {
            p.write(&format!("__vect_f{}_to_bits(", size * 8));
            compute(p, high, op, args, ANY);
            p.write(")");
            p.set_out(CTy::U(size), Shape::Atom);
        }
    }
    true
}

/// The truth of the relation `id`, or of its opposite; `false`: `id` is none.
pub(in super::super) fn emit_truth(
    p: &mut Printer,
    high: &HighFunc,
    id: ExprId,
    opposite: bool,
) -> bool {
    if let ExprKind::Op { code: OpCode::BoolNot, args, .. } = high.expr(id) {
        return emit_truth(p, high, args[0], !opposite);
    }
    let Some((op @ FpOp::Relation { .. }, args)) = operation(high, id) else { return false };
    let args: SmallVec<[ExprId; 2]> = args.into();
    relation(p, high, op, &args, opposite);
    true
}

fn relation(p: &mut Printer, high: &HighFunc, op: FpOp, args: &[ExprId], opposite: bool) {
    let FpOp::Relation { width, outcomes } = op else { return };
    let holds = if opposite { outcomes.others() } else { outcomes };
    let whole = std::mem::take(&mut p.top_bare);
    let (less, equal, greater) = (Outcomes::LESS, Outcomes::EQUAL, Outcomes::GREATER);
    let itself = args[0] == args[1];
    let sign = |set: Outcomes| {
        let known = [
            (less, "<"),
            (equal, "=="),
            (greater, ">"),
            (less.or(equal), "<="),
            (greater.or(equal), ">="),
            (equal.others(), "!="),
        ];
        // A value differs from itself when it is a NaN.
        let set = match set {
            Outcomes::UNORDERED if itself => equal.others(),
            set if itself && set == Outcomes::UNORDERED.others() => equal,
            set => set,
        };
        known.iter().find(|(s, _)| *s == set).map(|(_, text)| *text)
    };
    let function = |set: Outcomes| match set {
        Outcomes::UNORDERED => Some("__vect_unordered"),
        set if set == less.or(greater) => Some("__vect_differ"),
        _ => None,
    };
    let compared = |p: &mut Printer, text: &str| {
        operand(p, high, args, 0, SUM);
        p.write(&format!(" {text} "));
        operand(p, high, args, 1, SUM);
    };
    let shape = if let Some(text) = sign(holds) {
        parenthesized(p, !whole, |p| compared(p, text));
        if whole { Shape::Other } else { Shape::Paren }
    } else if let Some(text) = sign(holds.others()) {
        p.write("!(");
        compared(p, text);
        p.write(")");
        Shape::Other
    } else {
        let name = function(holds).or_else(|| {
            p.write("!");
            function(holds.others())
        });
        call(p, high, name.unwrap_or("__vect_unordered"), args, width);
        Shape::Other
    };
    p.set_out(CTy::I(4), shape);
}

/// The functions the text may call. Those it does not are removed
/// ([`super::super::unused`]).
pub(in super::super) fn declare(p: &mut Printer, high: &HighFunc, sig: &Signature) {
    let mut library: BTreeSet<(&'static str, bool)> = BTreeSet::new();
    let mut found = types::crosses_calls(high, sig);
    for e in (0..high.exprs.len()).map(|i| ExprId(i as u32)) {
        match operation(high, e) {
            Some((FpOp::Math { function, binary }, _)) => library.insert((function, binary)),
            Some((op @ FpOp::Sqrt { .. }, _)) if sse_sqrt::of_expr(high, e, op).is_none() => {
                library.insert(("sqrt", false))
            }
            Some(_) => false,
            None if matches!(sign(high, e), Some((false, _))) => library.insert(("fabs", false)),
            None => continue,
        };
        found = true;
    }
    if !found {
        return;
    }
    callees::declare_library(p, "memcpy");
    for (function, binary) in library {
        if p.libc.insert(function) {
            let params = if binary { "double, double" } else { "double" };
            p.write(&format!("double {function}({params});\n"));
        }
    }
    let mut helper = |name: &str, text: String| {
        let guard = name.to_uppercase();
        p.write(&format!("#ifndef {guard}\n#define {guard}\nstatic {text}\n#endif\n"));
    };
    for size in [4u16, 8] {
        let (value, bits, n) = (name(size), int_name(false, size), size * 8);
        for (name, from, to) in [
            (format!("__vect_f{n}_to_bits"), value, bits),
            (format!("__vect_bits_f{n}"), bits, value),
        ] {
            let body = format!("{to} y; memcpy(&y, &x, {size}); return y;");
            helper(&name, format!("{to} {name}({from} x) {{ {body} }}"));
        }
        for (name, sign) in [("min", "<"), ("max", ">")] {
            let name = format!("__vect_{name}_f{n}");
            let body = format!("return a {sign} b ? a : b;");
            helper(&name, format!("{value} {name}({value} a, {value} b) {{ {body} }}"));
        }
    }
    let truth =
        |name: &str, test: &str| format!("int {name}(double a, double b) {{ return {test}; }}");
    for (name, test) in
        [("__vect_unordered", "a != a || b != b"), ("__vect_differ", "a < b || a > b")]
    {
        helper(name, truth(name, test));
    }
    let name = "__vect_quiet";
    let body = "if (x != x) { uint64_t y; memcpy(&y, &x, 8); y |= 1ULL << 51; memcpy(&x, &y, 8); } return x;";
    helper(name, format!("double {name}(double x) {{ {body} }}"));
}
