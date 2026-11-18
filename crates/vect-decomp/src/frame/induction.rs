//! Указатель, шагающий по кадру: φ, чей аргумент — она сама плюс
//! неотрицательная константа (`lea edx, [esp+18h]` перед циклом, `lea edx,
//! [edx+1]` в теле — встроенный `strcpy` в локальный буфер,
//! `luaO_str2num`).
//!
//! Обычное `join` видит на входе `Known(k)`, по обратной дуге `Known(k +
//! 1)` и даёт `Lost`: каждый доступ через указатель — «смещение потеряно».
//! Но адрес — `SP + k + n·d` при `n ≥ 0` витков и шаге `d ≥ 0`: база `k`
//! — нижняя граница, протяжённость неизвестна, ровно `Indexed(k)` (так кадр
//! уже понимает `rep movs`).
//!
//! Правило φ ([`phi_rel`]): аргумент, полученный из выхода самой φ
//! цепочкой переносов и сдвигов на константы с суммой `d` ([`self_step`]),
//! вносит не своё отношение, а отношение φ: при `d == 0` — его самого, при
//! `d > 0` — `Indexed(k)` от `Known(k)`/`Indexed(k)` φ (`Lost`/`Top` — как
//! есть). Шаг вниз (`d < 0`) базу нижней границей не оставляет — такой
//! аргумент идёт обычным `join` и даёт `Lost`. Вклад зависит от текущего
//! значения φ монотонно: `Bottom → Known → Indexed → Lost`, и неподвижная
//! точка достигается так же, как без правила.

use super::*;

/// Сколько определений идти назад от аргумента φ к её выходу.
const STEP_DEPTH: usize = 32;

/// Слагаемое операции: операнд-константа или значение, равное константе
/// ([`consts::values`]), — знаково по своей ширине.
pub(super) fn addend(ssa: &SsaFunc, consts: &[Option<u64>], op: &SsaOp, i: usize) -> Option<i64> {
    const_in(op, i).or_else(|| {
        let v = value_in(op, i)?;
        Some(sext((*consts.get(v.index())?)?, size_of(ssa, v)?))
    })
}

/// Шаги аргументов каждой φ с хотя бы одним аргументом-шагом: `(блок, φ)`
/// → по аргументу `Some(d)`, если он — выход φ плюс `d`.
pub(super) type Steps = ImageHashMap<(usize, usize), Vec<Option<i64>>>;

pub(super) fn steps(ssa: &SsaFunc, abi: &Abi, consts: &[Option<u64>]) -> Steps {
    let defs = definitions(ssa);
    let mut out = Steps::default();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (pi, phi) in b.phis.iter().enumerate() {
            let s: Vec<Option<i64>> = phi
                .args
                .iter()
                .map(|&(_, a)| self_step(ssa, abi, consts, &defs, phi.output, a))
                .collect();
            if s.iter().any(Option::is_some) {
                out.insert((bi, pi), s);
            }
        }
    }
    out
}

/// `arg == phi + d`: цепочка `Copy`, `SubPiece(_, 0)`/`Piece(_, lo)`/
/// расширений ширины указателя и `IntAdd`/`IntSub` с константой от `arg`
/// назад до `phi`. Сумма сдвигов — `d`.
fn self_step(
    ssa: &SsaFunc,
    abi: &Abi,
    consts: &[Option<u64>],
    defs: &[Option<(usize, usize)>],
    phi: ValueId,
    arg: ValueId,
) -> Option<i64> {
    let ptr = abi.ptr;
    // Шаг — по модулю ширины указателя: `add edx, 0x7FFFFFFF` дважды и
    // `add edx, 1` — это −1 на x86, не 2³² − 1.
    let width = |d: i64| sext(d as u64, ptr);
    let ptr_sized =
        |op: &SsaOp, i: usize| value_in(op, i).and_then(|v| size_of(ssa, v)) == Some(ptr);
    let (mut v, mut d) = (arg, 0i64);
    for _ in 0..STEP_DEPTH {
        if v == phi {
            return Some(width(d));
        }
        let op = def_op(ssa, defs, v)?;
        v = match op.code {
            OpCode::Copy => value_in(op, 0)?,
            OpCode::SubPiece if const_in(op, 1) == Some(0) && size_of(ssa, v) == Some(ptr) => {
                value_in(op, 0)?
            }
            OpCode::Piece if ptr_sized(op, 1) => value_in(op, 1)?,
            OpCode::IntZExt | OpCode::IntSExt if ptr_sized(op, 0) => value_in(op, 0)?,
            OpCode::IntAdd => match (addend(ssa, consts, op, 1), addend(ssa, consts, op, 0)) {
                (Some(c), _) => {
                    d = d.checked_add(c)?;
                    value_in(op, 0)?
                }
                (_, Some(c)) => {
                    d = d.checked_add(c)?;
                    value_in(op, 1)?
                }
                _ => return None,
            },
            OpCode::IntSub => {
                d = d.checked_sub(addend(ssa, consts, op, 1)?)?;
                value_in(op, 0)?
            }
            _ => return None,
        };
    }
    None
}

/// Отношение φ с правилом шага ([модуль](self)); `steps` — шаги её
/// аргументов, если они есть.
pub(super) fn phi_rel(rel: &[Rel], phi: &vect_ir::Phi, steps: Option<&Vec<Option<i64>>>) -> Rel {
    let cur = rel_of(rel, phi.output);
    phi.args.iter().enumerate().fold(Rel::Bottom, |acc, (i, (_, a))| {
        let r = match steps.and_then(|s| s.get(i).copied().flatten()) {
            Some(0) => cur,
            Some(d) if d > 0 => match cur {
                Rel::Known(k) | Rel::Indexed(k) => Rel::Indexed(k),
                r => r,
            },
            _ => rel_of(rel, *a),
        };
        acc.join(r)
    })
}
