//! Константы значений SSA для правила шага 2 (F30c): слагаемое `IntAdd` /
//! `IntSub` с SP, которое не операнд-константа, а значение, равное
//! константе.
//!
//! Кадр больше страницы MSVC открывает не `sub rsp, N`, а `mov eax, N`,
//! вызовом пробы и (x64) `sub rsp, rax`; x86-проба сама опускает `esp` на
//! `eax` — её сдвиг стоит в Low как `esp = esp - eax` (F30c,
//! `vect_analysis::apply_call_sp_effects`). В SSA `eax` — четыре младших
//! байта восьмибайтового слота: `SubPiece(Piece(hi, Copy N), 0)`. Без этой
//! таблицы вычитание неизвестного делало SP `Lost`, и весь кадр за пробой —
//! «смещение потеряно».
//!
//! Только перенос значения: `Copy`, `SubPiece`, `Piece`, `IntZExt`,
//! `IntSExt` — никакой арифметики, так что константа здесь та же, что
//! исполнение даст на любом входе. φ — не константа (даже с равными
//! аргументами: цикл здесь не нужен, и проще не врать).

use vect_ir::{OpCode, Operand, SsaFunc};

/// Известные биты значения: `value` верно там, где в `known` стоит 1.
/// `Piece` старшей неизвестной половины и младшей константы известен
/// младшей половиной — её и читает `SubPiece(_, 0)` (`eax` из слота `rax`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Bits {
    value: u64,
    known: u64,
}

/// Беззнаковое значение каждого `ValueId`, равного константе во всю свою
/// ширину; `None` — не константа или не выведено.
pub(super) fn values(ssa: &SsaFunc) -> Vec<Option<u64>> {
    let n = ssa.values.len();
    let mut bits: Vec<Option<Bits>> = vec![None; n];
    // Определение доминирует над использованием, но блоки идут не в порядке
    // доминирования: проходы до неподвижной точки, обычно два.
    loop {
        let mut changed = false;
        for b in &ssa.blocks {
            for op in &b.ops {
                let Some(o) = op.output else { continue };
                let Some(size) = ssa.values.get(o.index()).map(|d| d.size) else { continue };
                let new = eval(op.code, &op.inputs, size, &bits, ssa)
                    .map(|x| Bits { value: x.value & mask(size), known: x.known & mask(size) })
                    .filter(|x| x.known != 0);
                // Известное только растёт (входы только растут): проход
                // кончается.
                if new.is_some() && new != bits[o.index()] {
                    bits[o.index()] = new;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    bits.iter()
        .zip(&ssa.values)
        .map(|(b, d)| b.filter(|b| b.known == mask(d.size)).map(|b| b.value))
        .collect()
}

fn mask(size: u16) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (u32::from(size) * 8)) - 1 }
}

/// Известные биты операнда и его ширина; неизвестное значение — ничего
/// не известно (`known == 0`), ширина та же.
fn operand(i: &Operand, known: &[Option<Bits>], ssa: &SsaFunc) -> Option<(Bits, u16)> {
    match i {
        Operand::Const { value, size } => {
            Some((Bits { value: *value & mask(*size), known: mask(*size) }, *size))
        }
        Operand::Value(v) => {
            let size = ssa.values.get(v.index())?.size;
            let b = known.get(v.index()).copied().flatten().unwrap_or(Bits { value: 0, known: 0 });
            Some((b, size))
        }
    }
}

fn eval(
    code: OpCode,
    inputs: &[Operand],
    out_size: u16,
    known: &[Option<Bits>],
    ssa: &SsaFunc,
) -> Option<Bits> {
    let arg = |i: usize| operand(inputs.get(i)?, known, ssa);
    match code {
        OpCode::Copy | OpCode::IntZExt => {
            let (b, size) = arg(0)?;
            // Расширение нулями: биты выше входа известны и равны нулю.
            let ext = if code == OpCode::IntZExt { mask(out_size) & !mask(size) } else { 0 };
            Some(Bits { value: b.value, known: b.known | ext })
        }
        OpCode::IntSExt => {
            let (b, size) = arg(0)?;
            (b.known == mask(size)).then(|| {
                let bits = u32::from(size) * 8;
                let v = if bits >= 64 {
                    b.value
                } else {
                    ((b.value << (64 - bits)) as i64 >> (64 - bits)) as u64
                };
                Bits { value: v, known: u64::MAX }
            })
        }
        OpCode::SubPiece => {
            let (b, _) = arg(0)?;
            let (off, _) = arg(1)?;
            (off.known == u64::MAX || off.known == mask(arg(1)?.1))
                .then_some(off.value)
                .filter(|&o| o < 8)
                .map(|o| Bits { value: b.value >> (o * 8), known: b.known >> (o * 8) })
        }
        OpCode::Piece => {
            let (hi, _) = arg(0)?;
            let (lo, lo_size) = arg(1)?;
            (lo_size < 8).then(|| {
                let sh = u32::from(lo_size) * 8;
                Bits { value: (hi.value << sh) | lo.value, known: (hi.known << sh) | lo.known }
            })
        }
        _ => None,
    }
}
