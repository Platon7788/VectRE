//! Метрики флагов (спек §6.3): сколько флаговых операций было в Low, сколько
//! осталось в SSA после проходов и сколько операций всё ещё читают флаги.

use vect_ir::{FuncIr, Location, OpCode, Operand, SsaFunc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlagMetrics {
    /// Операции Low с выходом во флаг-слот.
    pub low_flag_ops: usize,
    /// Операции SSA с выходом во флаг-слот. Разница с `low_flag_ops` —
    /// сколько убрали проходы.
    pub ssa_flag_ops: usize,
    /// Операции SSA (не φ, не `SubPiece`/`Piece`), читающие значение
    /// флаг-слота: то, что свёртке условий (задача 7) ещё предстоит убрать,
    /// и то, что читает флаги по праву — `adc`, `pushf`, `setcc`.
    pub ssa_flag_reads: usize,
}

/// Метрики одной функции: `low` — как её поднял лифтер, `ssa` — что от неё
/// осталось после проходов.
pub fn flag_metrics(low: &FuncIr, ssa: &SsaFunc) -> FlagMetrics {
    let layout = &ssa.layout;
    let is_flag_slot = |loc: Location| match loc {
        Location::Slot(slot) => layout.is_flag(slot),
        Location::Scratch => false,
    };
    let low_flag_ops = low
        .ops()
        .filter(|(_, op)| {
            op.output.and_then(|vn| layout.slot_of(vn)).is_some_and(|s| layout.is_flag(s))
        })
        .count();
    let mut ssa_flag_ops = 0;
    let mut ssa_flag_reads = 0;
    for op in ssa.blocks.iter().flat_map(|b| b.ops.iter()) {
        if op.output.is_some_and(|o| is_flag_slot(ssa.values[o.index()].location)) {
            ssa_flag_ops += 1;
        }
        if matches!(op.code, OpCode::SubPiece | OpCode::Piece) {
            continue;
        }
        let reads_flag = op.inputs.iter().any(|i| match i {
            Operand::Value(v) => is_flag_slot(ssa.values[v.index()].location),
            Operand::Const { .. } => false,
        });
        if reads_flag {
            ssa_flag_reads += 1;
        }
    }
    FlagMetrics { low_flag_ops, ssa_flag_ops, ssa_flag_reads }
}
