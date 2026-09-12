//! Анализы. Каждый — обычная функция от явных входов: ни базы данных, ни
//! лайфтаймов, ни знания о формате образа.
//!
//! Это не стилистическое предпочтение, а условие стадии A4: обернуть чистую
//! функцию в запрос `salsa` стоит одной строки, а вытащить её обратно из
//! запроса — переписывания.

#![forbid(unsafe_code)]

mod cfg_recovery;
mod code_source;
mod discovery;
mod lift_function;
mod passes;
mod ssa_build;
mod ssa_metrics;

pub use cfg_recovery::recover_cfg;
pub use code_source::CodeSource;
pub use discovery::discover_functions;
pub use lift_function::{LiftedFunc, Refusal, lift_function};
pub use passes::{eliminate_dead, fold_conditions, propagate_copies, run_passes};
pub use ssa_build::{SsaBuildError, build_ssa};
pub use ssa_metrics::{FlagMetrics, flag_metrics};
