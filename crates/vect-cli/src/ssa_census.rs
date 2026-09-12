//! SSA одной функции — как её видит человек, и перепись SSA по образу.
//!
//! Живёт отдельно от `main.rs` по той же причине, что и `census.rs`: у
//! бинаря нет библиотеки, а тесты обязаны звать ровно тот код, который
//! печатает подкоманда, — они включают этот файл через `#[path]`.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use vect_analysis::{LiftedFunc, flag_metrics};
use vect_ir::{OpCode, SsaFunc};
use vect_lift::x86::X86Lifter;

/// Текст подкоманды `ssa`: функция через `Display`, затем расшифровка
/// интринсиков и строка метрик флагов.
///
/// `vect-ir` печатает `INTRINSIC#n` — номер без имени, потому что имя знает
/// только лифтер. Расшифровка — легендой в конце, а не заменой в строках:
/// строка операции остаётся ровно той, что печатает `Display`, и её можно
/// искать в выводе по тому же тексту, что и в тестах `vect-ir`.
pub fn render_ssa(lifted: &LiftedFunc, ssa: &SsaFunc) -> String {
    let mut out = ssa.to_string();

    let ids: BTreeSet<u32> = ssa
        .blocks
        .iter()
        .flat_map(|b| b.ops.iter())
        .filter_map(|op| match op.code {
            OpCode::Intrinsic(id) => Some(id.0),
            _ => None,
        })
        .collect();
    if !ids.is_empty() {
        out.push_str("интринсики:\n");
        for n in ids {
            let name = X86Lifter::intrinsic_name(vect_ir::IntrinsicId(n))
                .unwrap_or_else(|| "?".to_owned());
            let _ = writeln!(out, "  INTRINSIC#{n} = {name}");
        }
    }

    let m = flag_metrics(&lifted.ir, ssa);
    let removed = m.low_flag_ops.saturating_sub(m.ssa_flag_ops);
    let _ = writeln!(
        out,
        "флаговых операций: в Low {}, в SSA {} (удалено {removed}, {:.1}%), чтений флагов {}",
        m.low_flag_ops,
        m.ssa_flag_ops,
        100.0 * removed as f64 / m.low_flag_ops.max(1) as f64,
        m.ssa_flag_reads
    );
    out
}
