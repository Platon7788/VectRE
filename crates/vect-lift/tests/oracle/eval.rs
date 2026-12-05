//! What the known floating-point nodes compute, for the interpreter side of
//! the x87 oracle.

use vect_ir::IntrinsicId;
use vect_lift::x86::scalar_fp::{FpBin, FpOp, exact_value, scalar_fp};
use vect_lift::x86::{is_value, status_word};

/// The value of the node `id`, if the table (`scalar_fp`) knows it. An unknown
/// value is all ones: a program that depends on it shows a difference.
pub fn intrinsic(id: IntrinsicId, inputs: &[u128]) -> Option<u128> {
    if id == status_word() {
        return Some(0xBAFF | inputs[0] << 8 | inputs[1] << 10 | inputs[2] << 14);
    }
    if let Some(value) = exact_value(id, inputs) {
        return Some(value);
    }
    let Some(op) = scalar_fp(id) else { return is_value(id).then_some(u128::MAX) };
    let wide = |k: usize| f64::from_bits(inputs[k] as u64);
    Some(match op {
        FpOp::Widen => f64::from(f32::from_bits(inputs[0] as u32)).to_bits().into(),
        FpOp::Narrow => (wide(0) as f32).to_bits().into(),
        FpOp::ToIntTrunc { width: 8, int_width } => {
            let limit = if int_width == 4 { 2f64.powi(31) } else { 2f64.powi(63) };
            let v = wide(0).trunc();
            let fits = v >= -limit && v < limit;
            let bits = 8 * u32::from(int_width);
            match fits {
                true => u128::from(v as i64 as u64) & ((1 << bits) - 1),
                false => 1 << (bits - 1),
            }
        }
        FpOp::Bin { op, width: 8 } => {
            let (a, b) = (wide(0), wide(1));
            let value = match op {
                FpBin::Add => a + b,
                FpBin::Sub => a - b,
                FpBin::Mul => a * b,
                FpBin::Div => a / b,
                FpBin::Min | FpBin::Max => return None,
            };
            value.to_bits().into()
        }
        FpOp::Sqrt { width: 8 } => wide(0).sqrt().to_bits().into(),
        _ => return None,
    })
}
