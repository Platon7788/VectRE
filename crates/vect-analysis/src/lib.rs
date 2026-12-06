//! Анализы. Каждый — обычная функция от явных входов: ни базы данных, ни
//! лайфтаймов, ни знания о формате образа.
//!
//! Это не стилистическое предпочтение, а условие стадии A4: обернуть чистую
//! функцию в запрос `salsa` стоит одной строки, а вытащить её обратно из
//! запроса — переписывания.
//!
//! Стадия A3 добавила сюда цепочку:
//!
//! - [`lift_function()`] — подъём функции целиком: блоки CFG в одну арену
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
//! диск или машину.
//!
//! Стадия B1 (задача 3b) добавила [`stack_purge`] — `ret imm` функции по её
//! Low — и [`build_ssa_with_purges`]: та же SSA, но за `Call` по адресу из
//! таблицы построитель двигает SP ещё и на снятые вызываемым аргументы.
//! [`build_ssa`] — она же с пустой таблицей. Кто заполняет таблицу — тот,
//! кто видит тела вызываемых (`vect-db`: `call_purges` по `vir_low` цели);
//! ядро само по-прежнему внутрипроцедурно.
//!
//! Стадия A4 обернула каждое из них в запрос `salsa` в крейте `vect-db` — и
//! ядра этого не заметили. Так и должно оставаться: **ядро базу не видит**.
//! Байты приходят через [`CodeSource`] (в `vect-db` его реализует источник
//! над страницами, и каждый `bytes_at` там записывается как зависимость
//! запроса от одной страницы), всё остальное — структурами; `&dyn Db`,
//! ручки запросов и лайфтайм `'db` в сигнатуру ядра не попадают. Отсюда же
//! правило про параллелизм: `rayon` допустим только внутри листового ядра,
//! которое не зовёт обратно ни один запрос (поднять пять тысяч блоков
//! параллельно — можно; позвать `cfg(g)` из-под `par_iter` — нельзя), и
//! никогда вокруг запросов: запрос изнутри `rayon` берёт замки базы из
//! чужого потока, и это взаимная блокировка (архитектурный спек §5.5).
//! Сейчас `rayon` не использует ни одно ядро; правило записано на будущее.
//!
//! Отдельно от анализов — [`oracle2`]: сравнение, которым оракул 2
//! доказывает, что проходы не изменили наблюдаемого поведения. Оно берёт
//! две машины из `vect-vir-interp`, гоняет Low и SSA на одном состоянии и
//! сравнивает всё, кроме флагов; это не анализ и в запрос `salsa` не
//! пойдёт. Живёт здесь, потому что нужно двоим — харнессу синтетики
//! (`crates/vect-analysis/tests/oracle2/mod.rs`) и воротам-корпусу по пяти
//! образам (`ssa-census` в `vect-cli`, где виден и `vect-image`), — а
//! состояние кладётся в машину по раскладке регистрового файла x86,
//! которой исполнитель не знает.

#![forbid(unsafe_code)]

/// Версия алгоритма обнаружения функций VectRE (F10, дизайн 2026-10-05
/// §8.1): входит в штамп сохранённого индекса функций (`vect-project`),
/// индекс другой версии — устаревший, обнаружение идёт заново. **Поднимать
/// вместе с любым изменением, которое меняет список функций при тех же
/// байтах, seed'ах и фактах rdex**: `discovery.rs` здесь, запросы
/// обнаружения `vect-db` (семена, фильтры экспорта, слоты указателей),
/// правила `noreturn`/`purge`, влияющие на границы. v2 — DUMP-SEED
/// (семена паспорта дампера, поиск прологов в коде без затравок, бюджет
/// проверки кандидата). v3 — STRUCT-RED (куски `.pdata` с
/// `UNW_FLAG_CHAININFO` — части своей функции, хвост останавливается на
/// чужом начале `.pdata`). v4 — CRASH-CLM (цель вызова внутри чужой
/// записи `.pdata` — не функция). v5 — RGN-2 (функция не выходит за свой
/// модуль дампа; код вне модулей не делает функцией цель внутри модуля).
pub const DISCOVERY_ANALYZER: &str = "discovery-v5";

mod cfg_recovery;
mod code_source;
mod discovery;
mod extent;
pub mod fingerprint;
mod frame_calls;
mod guard_calls;
mod lift_function;
mod noreturn;
mod noreturn_self;
pub mod oracle2;
mod passes;
mod prologue;
mod purge;
mod purge_infer;
pub mod scc;
mod sp_effects;
mod ssa_build;
mod ssa_metrics;
mod x87_calls;
mod x87_helpers;
mod x87_status;

pub use cfg_recovery::{recover_cfg, recover_cfg_in, recover_cfg_until, recover_cfg_with};
pub use code_source::CodeSource;
pub use discovery::{
    DiscoveryCancelled, DiscoveryProgress, SANE_INSNS_MAX, clear_cancel, clear_progress,
    direct_call_targets, discover_functions, discover_functions_cancellable,
    discover_functions_checked, discover_functions_late, discovery_stage, install_cancel,
    install_progress, installed_cancel,
};
pub use extent::{Extent, FunctionChunks, clamp_overlapping_bounds};
pub use frame_calls::{FrameCallEffect, apply_frame_calls, has_frame_return};
pub use guard_calls::{apply_guard_calls, jump_slot};
pub use lift_function::{LiftedFunc, Refusal, lift_function};
pub use noreturn::{
    AllReturn, CallExits, ExitSummary, NoReturnTargets, SummaryOf, direct_callee, exit_summary,
    is_noreturn_import, slot_of, solve_noreturn, solve_noreturn_until, summarize, summarize_in,
    summarize_until,
};
pub use noreturn_self::{SelfTerminate, is_current_process_import, is_terminate_import};
pub use passes::{
    eliminate_dead, fold_conditions, fold_relations, fold_slices, forward_spills, join_branches,
    propagate_copies, run_passes, visit_architectural_escape_values,
};
pub use prologue::{hole_starts, seedless_starts};
pub use purge::{
    OwnExits, OwnRets, StackEffect, TAIL_CHAIN_MAX, inherit_effect, own_exits, stack_effect,
    stack_purge,
};
pub use purge_infer::{InferredPurges, PurgeKind, infer_call_purges};
pub use sp_effects::{CallSpEffects, SpShift, apply_call_sp_effects};
pub use ssa_build::{SsaBuildError, build_ssa, build_ssa_with_keeps, build_ssa_with_purges};
pub use ssa_metrics::{FlagMetrics, flag_metrics};
pub use x87_calls::apply_x87_calls;
pub use x87_helpers::apply_x87_helpers;
pub use x87_status::apply_x87_status;
