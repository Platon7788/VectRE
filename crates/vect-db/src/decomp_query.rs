//! Запросы декомпилятора (B1) — по строчке на ядро.
//!
//! `abi_of` — не запрос: `Abi::for_bits(bits)` дешевле, чем искать его в
//! кэше, как `queries::disassembler`. `frame` — единственный запрос этого
//! модуля пока: `vir_ssa(f)` даёт SSA после проходов, `analyze_frame` из
//! `vect-decomp` считает кадр. Отказ лифтера (`vir_low(f).refused` не пуст)
//! и отказ построителя SSA — оба честно названы в `Diagnostic { kind:
//! Refusal, .. }` с `Frame::empty()`, а не паника и не пустой ответ: кадр
//! наследует тотальность decomp (спек §5.1). Лифтер проверяется первым — его
//! отказ называет инструкцию по адресу, тогда как `vir_ssa` на той же
//! причине вернул бы только общее «функция поднята не целиком».

use vect_decomp::abi::Abi;
use vect_decomp::frame::{Frame, analyze_frame};
use vect_decomp::{Budget, Diagnostic, DiagnosticKind, Partial, Profile};

use crate::queries::{Function, vir_low, vir_ssa};
use crate::{Db, ImageInput};

/// ABI образа: `bits` только из `ImageInput.parsed`, как у `disassembler`.
pub fn abi_of(db: &dyn Db, img: ImageInput) -> Abi {
    Abi::for_bits(img.parsed(db).bits())
}

/// Кадр функции `f` (B1, задача 3): читает только `vir_low`/`vir_ssa` и
/// `bits` образа — `abi_of` не запрос, и патчей не видит сам, только через
/// то, что видят они.
#[salsa::tracked(returns(ref))]
pub fn frame<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<Frame> {
    let entry = f.entry(db);
    if let Some(r) = vir_low(db, img, f).refused.first() {
        return Partial::partial(
            Frame::empty(),
            Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: r.error.to_string() },
        );
    }
    let ssa = match vir_ssa(db, img, f) {
        Ok(ssa) => ssa,
        Err(e) => {
            return Partial::partial(
                Frame::empty(),
                Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: e.to_string() },
            );
        }
    };
    analyze_frame(ssa, &abi_of(db, img), Budget::for_profile(Profile::Default))
}
