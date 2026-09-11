//! Подъём машинных инструкций в VIR-Low.
//!
//! Границей служит трейт [`Lifter`]: всё выше по стеку работает с варнодами и
//! не знает, какая архитектура их породила. Реализаций в A2 две —
//! 64- и 32-битный x86, — и они делят почти весь код, различаясь шириной
//! указателя и таблицей соглашений вызова.

#![forbid(unsafe_code)]

pub mod x86;

use vect_ir::FuncIr;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LiftError {
    /// Мнемоника, которую эта стадия не поднимает.
    ///
    /// Отказ, а не тихий пропуск: инструкция, выпавшая из VIR, превращается в
    /// анализ, уверенно рассуждающий о коде, которого он не видел.
    #[error("unsupported instruction: {0}")]
    Unsupported(String),
    /// Операнд, которому нет варнода — регистр, не моделируемый этой стадией.
    #[error("unsupported operand {index} of {mnemonic}")]
    UnsupportedOperand { mnemonic: String, index: u32 },
}

/// Перевод одной инструкции в операции VIR.
pub trait Lifter {
    /// Тип декодированной инструкции.
    type Insn;

    /// Поднять одну инструкцию, дописав операции в `out`.
    fn lift(&self, insn: &Self::Insn, out: &mut FuncIr) -> Result<(), LiftError>;

    /// Ширина указателя в байтах.
    fn pointer_size(&self) -> u16;
}
