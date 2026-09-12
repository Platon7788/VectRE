//! Анализы. Каждый — обычная функция от явных входов: ни базы данных, ни
//! лайфтаймов, ни знания о формате образа.
//!
//! Это не стилистическое предпочтение, а условие стадии A4: обернуть чистую
//! функцию в запрос `salsa` стоит одной строки, а вытащить её обратно из
//! запроса — переписывания.
//!
//! Стадия A3 добавила сюда цепочку:
//!
//! - [`lift_function`] — подъём функции целиком: блоки CFG в одну арену
//!   [`vect_ir::FuncIr`] по возрастанию адреса, отказ поимённо в
//!   [`Refusal`], а не молча;
//! - [`build_ssa`] — VIR-SSA по Braun et al. над слотами
//!   [`vect_ir::RegisterLayout`]: локальная нумерация, чтение через
//!   предшественников, удаление тривиальных φ;
//! - [`propagate_copies`], [`fold_conditions`], [`eliminate_dead`] —
//!   три прохода над `&mut SsaFunc` (протяжка копий, распознавание условий
//!   по таблице флагов, удаление мёртвых операций), и [`run_passes`],
//!   гоняющий их в порядке копии → условия → DCE;
//! - [`flag_metrics`] — счёт флаговых операций и оставшихся чтений флагов,
//!   число, которым стадия отчитывается.
//!
//! Всё это — `fn(&…) -> …` или `fn(&mut SsaFunc) -> …`: ни один не берёт образ,
//! диск или машину. Оракул 2 — который доказывает, что проходы не изменили
//! наблюдаемого поведения, — здесь не живёт: он сравнивает исполнение Low и
//! SSA на общих состояниях, а исполнитель лежит в `vect-vir-interp`. Его
//! харнесс на синтетике — `crates/vect-analysis/tests/oracle2/mod.rs`, а
//! ворота-корпус по пяти образам (`ssa-census`) — в `vect-cli`, где виден и
//! `vect-image`.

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
