//! Conditions of floating-point compares.
//!
//! A compare leaves "less", "unordered" and "equal" in three flags, and code
//! asks for a set of outcomes through them: `jbe` for `CF | ZF`, `test ah, 5;
//! jp` for the parity of two. What a flag expression answers for each of the
//! four outcomes says which set it is, whatever its form.

use rustc_hash::FxHashMap;
use smallvec::smallvec;
use vect_ir::{OpCode, Operand, SsaFunc, SsaOp, ValueId};
use vect_lift::x86::scalar_fp::{FpOp, Outcomes, compare_flag, relation, scalar_fp};

/// The compared operands and their width.
type Compared = (u16, Operand, Operand);

/// A byte that depends on nothing but one compare: its value for each of
/// [`Outcomes::EACH`].
type Answers = [u8; 4];

/// `None`: a constant, whatever is compared (`lahf` has some in its byte).
type Known = FxHashMap<ValueId, (Option<Compared>, Answers)>;

/// Replace what depends on one compare alone by the relation of its operands.
///
/// In place, as [`super::fold_conditions`]: the operands are defined before the
/// compare, and so before everything that reads its flags.
pub fn fold_relations(f: &mut SsaFunc) {
    let mut compares: FxHashMap<ValueId, Compared> = FxHashMap::default();
    for op in f.blocks.iter().flat_map(|b| &b.ops) {
        if let (OpCode::Intrinsic(id), Some(out), &[a, b]) = (op.code, op.output, &op.inputs[..])
            && let Some(FpOp::Compare { width }) = scalar_fp(id)
        {
            compares.insert(out, (width, a, b));
        }
    }
    if compares.is_empty() {
        return;
    }
    let mut known: Known = FxHashMap::default();
    // Blocks are in the order of addresses: a jump back reads what is not yet
    // known, and the last round finds nothing new.
    loop {
        let before = known.len();
        for op in f.blocks.iter_mut().flat_map(|b| &mut b.ops) {
            let Some(out) = op.output.filter(|o| !known.contains_key(o)) else { continue };
            let Some((compared, answers)) = answers(op, &compares, &known) else { continue };
            known.insert(out, (compared, answers));
            let Some((width, a, b)) = compared else { continue };
            if answers.iter().any(|a| *a > 1) || answers == [answers[0]; 4] {
                continue;
            }
            let outcomes = Outcomes::EACH
                .into_iter()
                .zip(answers)
                .filter(|(_, answer)| *answer == 1)
                .fold(Outcomes::NONE, |all, (outcome, _)| all.or(outcome));
            op.code = OpCode::Intrinsic(relation(width, outcomes));
            op.inputs = smallvec![a, b];
        }
        if known.len() == before {
            return;
        }
    }
}

fn answers(
    op: &SsaOp,
    compares: &FxHashMap<ValueId, Compared>,
    known: &Known,
) -> Option<(Option<Compared>, Answers)> {
    if let (OpCode::SubPiece, &[Operand::Value(v), Operand::Const { value, .. }]) =
        (op.code, &op.inputs[..])
        && let Some(compared) = compares.get(&v)
    {
        let set = compare_flag(value)?.outcomes();
        return Some((Some(*compared), Outcomes::EACH.map(|one| set.contains(one).into())));
    }
    let mut compared = None;
    let mut read = |input: &Operand| match *input {
        Operand::Const { value, size: 1 } => Some([value as u8; 4]),
        Operand::Const { .. } => None,
        Operand::Value(v) => {
            let &(of, answers) = known.get(&v)?;
            let same = of.is_none() || *compared.get_or_insert(of) == of;
            same.then_some(answers)
        }
    };
    let a = read(op.inputs.first()?)?;
    let b = match op.inputs.get(1) {
        // A count has a width of its own.
        Some(Operand::Const { value, .. })
            if matches!(op.code, OpCode::IntLeft | OpCode::IntRight) =>
        {
            [(*value).min(8) as u8; 4]
        }
        Some(input) => read(input)?,
        None => [0; 4],
    };
    let compute: fn(u8, u8) -> u8 = match (op.code, op.inputs.len()) {
        (OpCode::Copy, 1) => |a, _| a,
        // The whole of a byte.
        (OpCode::SubPiece, 2) if b == [0; 4] => |a, _| a,
        (OpCode::BoolNot, 1) => |a, _| (a == 0).into(),
        (OpCode::BoolAnd, 2) => |a, b| (a != 0 && b != 0).into(),
        (OpCode::BoolOr, 2) => |a, b| (a != 0 || b != 0).into(),
        (OpCode::IntEqual, 2) => |a, b| (a == b).into(),
        (OpCode::IntNotEqual, 2) => |a, b| (a != b).into(),
        (OpCode::IntAnd, 2) => |a, b| a & b,
        (OpCode::IntOr, 2) => |a, b| a | b,
        (OpCode::IntXor, 2) => |a, b| a ^ b,
        (OpCode::IntLeft, 2) => |a, b| a.checked_shl(b.into()).unwrap_or(0),
        (OpCode::IntRight, 2) => |a, b| a.checked_shr(b.into()).unwrap_or(0),
        _ => return None,
    };
    Some((compared.flatten(), std::array::from_fn(|k| compute(a[k], b[k]))))
}
