//! Ядро декомпилятора VectRE — типы устойчивости и печать C.
//!
//! Крейт базу (`vect-db`, salsa) не видит и видеть не должен: он оперирует
//! только чистыми типами, а входы ему передают запросы. Каждая стадия
//! считает свой бюджет одним [`Meter`] и возвращает свой ответ одним
//! [`Partial`]. [`emit_c`] печатает подмножество C из дерева регионов.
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
mod byte_mask;
mod c_check;
mod c_preamble;
pub mod c_print;
mod c_regions;
mod cmp_switch_safety;
mod diagnostic;
mod dispatcher;
pub mod frame;
mod frame_dead;
pub mod high;
mod high_eval;
mod high_simplify;
mod infer;
mod names;
pub mod out_of_ssa;
mod precision;
pub mod signature;
pub mod structure;
mod structure_build;
mod structure_eval;
mod switch_sel;
mod write_reach;

pub use abi::{Abi, Convention};
pub use budget::{Budget, Exhausted, Meter, Profile};
pub use c_check::{
    CFunctionHeader, CHECK_BITS, CPrintedShape, CReadability, CShape, CShapeError, CheckSkip,
    ParameterWrite, UndefinedRead, c_function_headers, c_function_shapes, c_printed_shape,
    parameter_writes, undefined_reads,
};
pub use c_print::{
    Decompiled, MAX_C_BYTES, Span, Symbol, SymbolSpan, emit_c, emit_c_capped, emit_c_full,
    emit_c_named, types_for_func,
};
pub use diagnostic::{Diagnostic, DiagnosticKind};
pub use frame::{
    CallSite, Frame, Rel, Slot, SlotKind, StackArg, analyze_frame, analyze_frame_with, check_frame,
};
pub use high::{
    AliasClass, CallTarget, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, Var, VarId,
    VarOrigin, build_high,
};
pub use high_eval::{CalleeReads, EvalTrace, eval_high, eval_high_traced};
pub use high_simplify::{simplify, simplify_wrong_add0_to_zero};
pub use infer::infer;
pub use names::{CellConstant, DataNames, DataSym, NameLookup, c_function_name};
pub use precision::precision;
pub use signature::{
    CallerSite, Confidence, Demand, HighHalf, ImportRegs, OutParam, Param, ParamLoc, ReadWidth,
    Return, ReturnHints, Signature, SiteHints, ValueKind, caller_site, caller_sites,
    caller_sites_kept, in_fixpoint, infer_signature, infer_signature_with, tail_targets,
};
pub use structure::{CopyStats, Label, Region, RegionId, Structured, SwitchArm, copy_stats};
pub use structure_build::{
    build_structure, deopt_cmp_tree, deopt_jump_thread, deopt_tail_merge, has_irreducible_loop,
    stmt_coverage,
};
pub use structure_eval::eval_structure;

/// Ответ стадии: значение и честная оговорка о том, что осталось несделанным.
///
/// Тотальность (спек §5.1): запрос всегда отвечает. Если стадия упёрлась в
/// бюджет, встретила обфускацию или отказалась разбирать вход — она не
/// паникует и не возвращает пустоту, а кладёт значение (пусть частичное) в
/// `value`, снимает `done` и называет причину в `diagnostics`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
    /// Nothing is missing: only the last digits of floating-point numbers may
    /// differ ([`DiagnosticKind::Precision`]).
    #[must_use]
    pub fn is_approximate(&self) -> bool {
        let precision = |d: &Diagnostic| d.kind == DiagnosticKind::Precision;
        !self.done && !self.diagnostics.is_empty() && self.diagnostics.iter().all(precision)
    }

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
