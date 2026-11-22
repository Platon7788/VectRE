//! Деления, которые могут отказать (`#DE`), — эффект для DCE.
//!
//! `div`/`idiv` даёт частное и остаток, и обычно читают одно из них. Мёртвое
//! деление уходит, только если равное (та же знаковость, те же входы — один
//! отказ) живо в том же блоке **и между ними нет эффекта**
//! ([`super::has_effect`]): иначе отказ переехал бы через запись, вызов или
//! отказ страницы. Непокрытое — корень; следующие равные за ним без эффекта
//! между — покрыты им.
//!
//! Константный делитель снимает отказ, только если делимое доказанно —
//! расширение своей младшей половины ([`OpCode::division_may_trap`]): x86
//! делит пару `EDX:EAX`, и мусор в `EDX` переполняет частное.
use vect_ir::{OpCode, Operand, SsaFunc, SsaOp, ValueId};

/// Сколько `Copy` проходят проверки делимого.
const HOPS: usize = 6;

/// Выходы делений, которые могут отказать и чей отказ не вычисляет живое
/// равное деление блока без эффекта между ними (модульный комментарий).
pub(super) fn trapping_division_roots(f: &SsaFunc, live: &[bool]) -> Vec<ValueId> {
    let defs = op_defs(f);
    let mut out = Vec::new();
    for b in &f.blocks {
        // (позиция, знаковость, входы, выход)
        let mut divs: Vec<(usize, bool, &[Operand], ValueId)> = Vec::new();
        // effects[k] — эффектов среди ops[..k].
        let mut effects = Vec::with_capacity(b.ops.len() + 1);
        effects.push(0usize);
        for (k, op) in b.ops.iter().enumerate() {
            effects.push(effects[k] + usize::from(super::has_effect(op.code)));
            if let (Some(signed), Some(o)) = (op.code.division_signedness(), op.output)
                && may_trap(f, &defs, op)
            {
                divs.push((k, signed, &op.inputs[..], o));
            }
        }
        let mut kept: Vec<bool> = divs.iter().map(|d| live[d.3.index()]).collect();
        for i in 0..divs.len() {
            if kept[i] {
                continue;
            }
            let (p, signed, inputs, o) = divs[i];
            let covered = divs.iter().enumerate().any(|(j, &(q, s, x, _))| {
                let (lo, hi) = if p < q { (p, q) } else { (q, p) };
                j != i && kept[j] && s == signed && x == inputs && effects[hi] == effects[lo + 1]
            });
            if !covered {
                kept[i] = true;
                out.push(o);
            }
        }
    }
    out
}

/// Операция `op` (деление или остаток) может отказать: делитель не
/// константа без отказа или делимое не доказанное расширение своей
/// младшей половины ([`OpCode::division_may_trap`]).
fn may_trap(f: &SsaFunc, defs: &[Option<(usize, usize)>], op: &SsaOp) -> bool {
    let Some(signed) = op.code.division_signedness() else { return false };
    let divisor = match op.inputs.get(1) {
        Some(Operand::Const { value, size }) => Some((*value, *size)),
        _ => None,
    };
    let extended =
        divisor.is_some() && op.inputs.first().is_some_and(|x| extended(f, defs, x, signed, HOPS));
    op.code.division_may_trap(divisor, extended)
}

/// Значение → (блок, индекс операции), что его определяет.
fn op_defs(f: &SsaFunc) -> Vec<Option<(usize, usize)>> {
    let mut out = vec![None; f.values.len()];
    for (bi, b) in f.blocks.iter().enumerate() {
        for (k, op) in b.ops.iter().enumerate() {
            if let Some(o) = op.output {
                out[o.index()] = Some((bi, k));
            }
        }
    }
    out
}

fn def<'f>(f: &'f SsaFunc, defs: &[Option<(usize, usize)>], x: &Operand) -> Option<&'f SsaOp> {
    let Operand::Value(v) = x else { return None };
    let (b, k) = defs.get(v.index()).copied().flatten()?;
    f.blocks.get(b)?.ops.get(k)
}

fn size_of(f: &SsaFunc, x: &Operand) -> u16 {
    match x {
        Operand::Const { size, .. } => *size,
        Operand::Value(v) => f.values.get(v.index()).map_or(0, |d| d.size),
    }
}

/// `x` — нулевое (`signed` — знаковое) расширение своей младшей половины:
/// константа, расширение не шире половины или `Piece(hi, lo)`, где `hi` —
/// ноль или знак `lo`.
fn extended(
    f: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    x: &Operand,
    signed: bool,
    hops: usize,
) -> bool {
    if let Operand::Const { value, size } = x {
        return OpCode::constant_dividend_extended(*value, *size, signed);
    }
    let size = size_of(f, x);
    let Some(op) = def(f, defs, x) else { return false };
    match (op.code, &op.inputs[..]) {
        (OpCode::Copy, [a]) if hops > 0 && size_of(f, a) == size => {
            extended(f, defs, a, signed, hops - 1)
        }
        (OpCode::IntZExt, [a]) if !signed => size_of(f, a) * 2 <= size,
        (OpCode::IntSExt, [a]) if signed => size_of(f, a) * 2 <= size,
        (OpCode::Piece, [hi, lo]) => {
            let n = size_of(f, lo);
            n * 2 == size
                && size_of(f, hi) == n
                && if signed { sign_of(f, defs, hi, lo, n, HOPS) } else { zero(f, defs, hi, HOPS) }
        }
        _ => false,
    }
}

/// `x` — ноль: константа, `Copy`/расширение/младшая часть нуля, `v ^ v`
/// или `v - v`.
fn zero(f: &SsaFunc, defs: &[Option<(usize, usize)>], x: &Operand, hops: usize) -> bool {
    if let Operand::Const { value, size } = x {
        let mask = if *size >= 8 { u64::MAX } else { (1u64 << (u32::from(*size) * 8)) - 1 };
        return value & mask == 0;
    }
    let Some(op) = def(f, defs, x) else { return false };
    match (op.code, &op.inputs[..]) {
        (OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt, [a]) if hops > 0 => {
            zero(f, defs, a, hops - 1)
        }
        (OpCode::IntXor | OpCode::IntSub, [a, b]) => a == b,
        // The low part of zero.
        (OpCode::SubPiece, [a, Operand::Const { value: 0, .. }]) if hops > 0 => {
            zero(f, defs, a, hops - 1)
        }
        _ => false,
    }
}

/// `hi` (`n` байт) — знак `lo`: `IntSRight(lo, 8n - 1)` (`sar edx, 31`) или
/// `SubPiece(IntSExt(lo), n)` (`cdq`/`cqo`), возможно через `Copy`.
fn sign_of(
    f: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    hi: &Operand,
    lo: &Operand,
    n: u16,
    hops: usize,
) -> bool {
    if let (Operand::Const { value: h, .. }, Operand::Const { value: l, .. }) = (hi, lo) {
        let bits = u32::from(n) * 8;
        if bits == 0 || bits > 32 {
            return false;
        }
        let mask = (1u64 << bits) - 1;
        let sign = if (l & mask) >> (bits - 1) & 1 == 1 { mask } else { 0 };
        return h & mask == sign;
    }
    let Some(op) = def(f, defs, hi) else { return false };
    match (op.code, &op.inputs[..]) {
        (OpCode::Copy, [a]) if hops > 0 => sign_of(f, defs, a, lo, n, hops - 1),
        (OpCode::IntSRight, [a, Operand::Const { value, .. }]) => {
            *value == u64::from(n) * 8 - 1 && size_of(f, a) == n && same(f, defs, a, lo, HOPS)
        }
        (OpCode::SubPiece, [s, Operand::Const { value, .. }]) if *value == u64::from(n) => {
            def(f, defs, s).is_some_and(|w| match (w.code, &w.inputs[..]) {
                (OpCode::IntSExt, [a]) => size_of(f, a) == n && same(f, defs, a, lo, HOPS),
                _ => false,
            })
        }
        _ => false,
    }
}

/// `a` и `b` — одно значение, возможно через `Copy` с любой стороны.
fn same(
    f: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    a: &Operand,
    b: &Operand,
    hops: usize,
) -> bool {
    let chain = |mut x: Operand| {
        let mut out = vec![x];
        for _ in 0..hops {
            match def(f, defs, &x).map(|op| (op.code, op.inputs.first().copied())) {
                Some((OpCode::Copy, Some(next))) => {
                    x = next;
                    out.push(x);
                }
                _ => break,
            }
        }
        out
    };
    let (xs, ys) = (chain(*a), chain(*b));
    xs.iter().any(|x| ys.contains(x))
}
