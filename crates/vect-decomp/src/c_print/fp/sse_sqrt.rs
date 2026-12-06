//! Native scalar SSE square roots in C, including the integer-bit paths.
use super::*;
use vect_lift::x86::scalar_fp::sse_sqrt_width;

#[derive(Default)]
pub(in super::super) struct SqrtSupport {
    used: bool,
    raw64: bool,
}

/// Call only after `op_of` has checked the normalized operands and width.
pub(super) fn width(code: OpCode, op: FpOp) -> Option<u16> {
    match (code, op) {
        (OpCode::Intrinsic(id), FpOp::Sqrt { width }) if sse_sqrt_width(id) == Some(width) => {
            Some(width)
        }
        _ => None,
    }
}

pub(super) fn of_expr(high: &HighFunc, id: ExprId, op: FpOp) -> Option<u16> {
    let ExprKind::Op { code, .. } = high.expr(id) else { return None };
    width(*code, op)
}

pub(super) fn emit_typed(p: &mut Printer, high: &HighFunc, src: ExprId, width: u16) {
    p.write(if width == 4 { "_mm_cvtss_f32(" } else { "_mm_cvtsd_f64(" });
    emit_vector(p, high, src, width);
    p.write(")");
}

pub(super) fn emit_bits(p: &mut Printer, high: &HighFunc, src: ExprId, width: u16) {
    if width == 4 {
        p.write("((uint32_t)_mm_cvtsi128_si32(_mm_castps_si128(");
        emit_vector(p, high, src, width);
        p.write(")))");
    } else {
        p.sse_sqrt.raw64 = true;
        p.write("(((union __vect_sqrt_lane64) { .v = _mm_castpd_si128(");
        emit_vector(p, high, src, width);
        p.write(") }).u[0])");
    }
    p.set_out(CTy::U(width), Shape::Paren);
}

fn emit_vector(p: &mut Printer, high: &HighFunc, src: ExprId, width: u16) {
    p.sse_sqrt.used = true;
    p.write(if width == 4 { "_mm_sqrt_ss(" } else { "_mm_sqrt_sd(_mm_setzero_pd(), " });
    if source_is_float(p, high, src, width) {
        p.write(if width == 4 { "_mm_set_ss(" } else { "_mm_set_sd(" });
        emit_arg(p, high, src, width);
        p.write(")");
    } else if width == 4 {
        p.write("_mm_castsi128_ps(_mm_cvtsi32_si128((int32_t)(");
        emit_top(p, high, src);
        p.write(")))");
    } else {
        // A 64-bit scalar-to-XMM integer intrinsic is not shared by PE32
        // and PE64. Keep the payload unsigned and evaluate it just once.
        p.sse_sqrt.raw64 = true;
        p.write("_mm_castsi128_pd(((union __vect_sqrt_lane64) { .u = { (uint64_t)(");
        emit_top(p, high, src);
        p.write("), 0 } }).v)");
    }
    p.write(")");
}

fn source_is_float(p: &Printer, high: &HighFunc, mut src: ExprId, width: u16) -> bool {
    for _ in 0..MAX_PRINT_DEPTH {
        match high.expr(src) {
            ExprKind::Op { code: OpCode::Copy, args, size } if *size == width => {
                let [next] = args[..] else { return false };
                src = next;
            }
            ExprKind::Load { addr, size, .. } if *size == width => {
                // Reading an actual float struct member through uint* is
                // not an admissible way to obtain its bits in C.
                return super::super::types::has_scalar_field(
                    p,
                    high,
                    *addr,
                    width,
                    Access::FLOAT_READ,
                ) || is_value(p, high, src, width);
            }
            _ => return is_value(p, high, src, width),
        }
    }
    false
}

const HEADER: &str = "#include <emmintrin.h>\n";
const LANES: &str = "union __vect_sqrt_lane64 { __m128i v; uint64_t u[2]; };\n";
const ON: &str =
    "#if defined(__clang__)\n#pragma float_control(push)\n#pragma STDC FENV_ACCESS ON\n#endif\n";
const POP: &str = "#if defined(__clang__)\n#pragma float_control(pop)\n#endif\n";
const END: &str = "}\n";

/// Scope Clang's rounding policy to this function. Otherwise optimized
/// builds can evaluate a constant operand under a fixed rounding mode.
/// Either the entire wrapper fits the cap or none of it is emitted.
pub(in super::super) fn close_function(
    p: &mut Printer,
    body: usize,
    body_line: u32,
    locals: &mut std::ops::Range<usize>,
) {
    if !p.sse_sqrt.used || p.truncated {
        p.write(END);
        return;
    }
    let lanes = if p.sse_sqrt.raw64 {
        "#ifndef __VECT_SQRT_LANE64\n#define __VECT_SQRT_LANE64\n".to_owned() + LANES + "#endif\n"
    } else {
        String::new()
    };
    let prefix = format!("{HEADER}{lanes}{ON}");
    let extra = prefix.len() + END.len() + POP.len();
    if p.text.len().saturating_add(extra) > p.cap {
        p.truncated = true;
        return;
    }
    let lines = prefix.bytes().filter(|&b| b == b'\n').count() as u32;
    p.text.insert_str(body, &prefix);
    p.line += lines;
    p.observation_prefix(body_line, lines);
    for span in p.spans.iter_mut().filter(|span| span.line >= body_line) {
        span.line += lines;
    }
    for symbol in p.symbols.iter_mut().filter(|symbol| symbol.line >= body_line) {
        symbol.line += lines;
    }
    // Keep 'body' before the new support and move only the locals: the
    // unused-declaration pass retains these lines with the function header.
    locals.start += prefix.len();
    locals.end += prefix.len();
    p.write(END);
    p.write(POP);
}
