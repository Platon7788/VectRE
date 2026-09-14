//! Ядро декомпилятора VectRE — типы устойчивости, общие для всех стадий.
//!
//! Здесь нет ни одной строки декомпиляции: это тот минимум, на который
//! опираются все остальные стадии B. Сами стадии придут позже — B1 добавит
//! `frame` и `signature`, B2 `high`, B3 `structure`, B4 `decompile`, — но
//! каждая будет
//! считать свой бюджет одним [`Meter`] и возвращать свой ответ одним
//! [`Partial`]. Крейт базу (`vect-db`, salsa) не видит и видеть не должен:
//! он оперирует только чистыми типами, а входы ему передают запросы.
//!
//! [`Budget`] — единственное место во всём декомпиляторе, где живут лимиты.
//! Ни одна стадия не заводит своих порогов: она получает [`Budget`],
//! оборачивает его в [`Meter`] и тратит. Исчерпание любого лимита —
//! операций, итераций, узлов e-графа или времени — не паника и не пустой
//! ответ, а [`Exhausted`], который стадия кладёт в [`Diagnostic`] и
//! возвращает как частичный результат.
//!
//! [`Partial`] — форма ответа каждой стадии (спек §5.1: тотальность —
//! каждый запрос отвечает; то, что стадия сделать не смогла, названо в
//! `diagnostics`, а не проглочено). [`Partial::complete`] — ответ, за
//! который стадия ручается целиком; [`Partial::partial`] — ответ с честной
//! оговоркой, почему он неполон.

pub mod abi;
mod budget;
mod diagnostic;
pub mod frame;
pub mod high;
mod high_eval;
mod high_simplify;
pub mod signature;
pub mod structure;
mod structure_build;
mod structure_eval;

pub use abi::{Abi, Convention};
pub use budget::{Budget, Exhausted, Meter, Profile};
pub use diagnostic::{Diagnostic, DiagnosticKind};
pub use frame::{CallSite, Frame, Rel, Slot, SlotKind, StackArg, analyze_frame, check_frame};
pub use high::{
    AliasClass, CallTarget, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, Var, VarId,
    VarOrigin, build_high,
};
pub use high_eval::eval_high;
pub use high_simplify::{simplify, simplify_wrong_add0_to_zero};
pub use signature::{
    CallerSite, Confidence, Param, ParamLoc, Return, Signature, ValueKind, caller_site,
    infer_signature,
};
pub use structure::{Label, Region, RegionId, Structured, SwitchArm};
pub use structure_build::{
    build_structure, deopt_cmp_tree, deopt_jump_thread, deopt_tail_merge, stmt_coverage,
};
pub use structure_eval::eval_structure;

/// Ответ стадии: значение и честная оговорка о том, что осталось несделанным.
///
/// Тотальность (спек §5.1): запрос всегда отвечает. Если стадия упёрлась в
/// бюджет, встретила обфускацию или отказалась разбирать вход — она не
/// паникует и не возвращает пустоту, а кладёт значение (пусть частичное) в
/// `value`, снимает `done` и называет причину в `diagnostics`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partial<T> {
    /// Значение, полученное стадией — целиком при `done`, частично иначе.
    pub value: T,
    /// `true`, если стадия ручается за ответ целиком; `false` — если в
    /// `diagnostics` названо то, что осталось несделанным.
    pub done: bool,
    /// Всё, что стадия не смогла сделать или сочла подозрительным.
    pub diagnostics: Vec<Diagnostic>,
}

// `partial` намеренно назван как тип: это часть API из брифа (спек §5.1).
#[allow(clippy::self_named_constructors)]
impl<T> Partial<T> {
    /// Полный ответ: стадия ручается за него целиком, `diagnostics` пуст.
    pub fn complete(value: T) -> Self {
        Partial { value, done: true, diagnostics: Vec::new() }
    }

    /// Частичный ответ с единственной причиной, почему он неполон.
    pub fn partial(value: T, why: Diagnostic) -> Self {
        Partial { value, done: false, diagnostics: vec![why] }
    }

    /// Добавить ещё одну причину; ответ остаётся частичным.
    pub fn push(&mut self, d: Diagnostic) {
        self.diagnostics.push(d);
    }
}
