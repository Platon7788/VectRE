//! Транзитивные входы локальной сводки (CS-2): какие входные значения
//! функции доходят до её прямых вызовов и хвостов.
//!
//! Функция, которая только передаёт `rcx` дальше (`call g` без чтения
//! `rcx`), сама его не читает — «использование на входе» CS-1 его не видит,
//! а вход у неё есть: его читает `g`. Сборка ([`super::compose`]) добавит
//! такой регистр, если он во входах вызываемого; здесь — только какие
//! входные значения могут лежать в каждом слоте в точке вызова.
//!
//! **Несёт** значение то, что его копирует или сужает/расширяет без смены
//! смысла: `Copy`, `IntZExt`/`IntSExt` (`mov ecx, eax` на x64), `SubPiece`
//! от нуля, на x86 — сборка слота `Piece(старое, новое)` (новое), и φ
//! (любой аргумент). Ответ «может нести» — объединение: вход сводки —
//! «может читаться». Сквозь вызов значение не несётся (значение вызова —
//! новое): недосчёт, а не ложь, и он виден сверкой с PDB.

use super::summary::{CallPass, PASSES_MAX};
use super::*;

/// Описания точек [`CallPass`] функции и признак переполнения ([`PASSES_MAX`]
/// точек или неподвижная точка масок не сошлась за `ROUNDS_MAX` обходов).
pub(super) fn call_passes(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    calls_map: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    meter: &mut Meter,
) -> Result<(Vec<CallPass>, bool), Exhausted> {
    const ROUNDS_MAX: usize = 64;
    let universe = super::summary_registers(abi);
    let index_of = |slot: Varnode| universe.iter().position(|&u| u == slot);
    let tails: ImageHashSet<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    let is_site = |op: &SsaOp| match op.code {
        OpCode::Call => matches!(op.inputs.first(), Some(Operand::Const { .. })),
        OpCode::Branch | OpCode::CBranch => tails.contains(&op.addr),
        _ => false,
    };
    let sites = ssa.blocks.iter().flat_map(|b| &b.ops).filter(|op| is_site(op)).count();
    if sites == 0 {
        return Ok((Vec::new(), false));
    }
    if sites > PASSES_MAX {
        return Ok((Vec::new(), true));
    }

    let mut mask = vec![0u64; ssa.values.len()];
    for (&slot, &v) in entries {
        if let Some(i) = index_of(slot) {
            mask[v.index()] |= 1 << i;
        }
    }
    let gp_slot =
        |v: ValueId| matches!(ssa.values[v.index()].location, Location::Slot(s) if s.offset < 128);
    let mut settled = false;
    for _ in 0..ROUNDS_MAX {
        let mut changed = false;
        let mut join = |out: ValueId, from: u64, mask: &mut [u64]| {
            if from & !mask[out.index()] != 0 {
                mask[out.index()] |= from;
                changed = true;
            }
        };
        for b in &ssa.blocks {
            for phi in &b.phis {
                meter.spend_ops(1)?;
                let from = phi.args.iter().fold(0, |m, &(_, a)| m | mask[a.index()]);
                join(phi.output, from, &mut mask);
            }
            for op in &b.ops {
                meter.spend_ops(1)?;
                let Some(out) = op.output else { continue };
                let input = |i: usize| match op.inputs.get(i) {
                    Some(&Operand::Value(v)) => Some(v),
                    _ => None,
                };
                let carried = match op.code {
                    OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt => input(0),
                    OpCode::SubPiece
                        if matches!(op.inputs.get(1), Some(Operand::Const { value: 0, .. })) =>
                    {
                        input(0)
                    }
                    OpCode::Piece if abi.bits == 32 && gp_slot(out) => input(1),
                    _ => None,
                };
                if let Some(v) = carried {
                    let from = mask[v.index()];
                    join(out, from, &mut mask);
                }
            }
        }
        if !changed {
            settled = true;
            break;
        }
    }
    if !settled {
        return Ok((Vec::new(), true));
    }

    let mut out: Vec<CallPass> = Vec::with_capacity(sites);
    for (bi, b) in ssa.blocks.iter().enumerate() {
        if !b.ops.iter().any(|op| is_site(op)) {
            continue;
        }
        // Версии каждого слота от начала блока вперёд — одна прогулка по
        // блоку, а не поиск назад от каждой точки (веер вызовов).
        let mut cur: Vec<SmallVec<[ValueId; 2]>> =
            universe.iter().map(|&slot| reaching(ssa, calls_map, entries, bi, 0, slot)).collect();
        for op in &b.ops {
            meter.spend_ops(1)?;
            if is_site(op) {
                meter.spend_ops(universe.len() as u64)?;
                let regs: Vec<(Varnode, u64)> = universe
                    .iter()
                    .zip(&cur)
                    .enumerate()
                    .filter_map(|(i, (&slot, vs))| {
                        // Версии нет — слот не тронут: в нём своё входное значение.
                        let m = if vs.is_empty() {
                            1 << i
                        } else {
                            vs.iter().fold(0, |m, v| m | mask[v.index()])
                        };
                        (m != 0).then_some((slot, m))
                    })
                    .collect();
                out.push(CallPass { at: op.addr, regs });
            }
            if let Some(o) = op.output
                && let Location::Slot(s) = ssa.values[o.index()].location
                && let Some(i) = index_of(s)
            {
                cur[i] = SmallVec::from_slice(&[o]);
            }
            if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                for &v in calls_map.get(&op.addr).into_iter().flatten() {
                    if let Location::Slot(s) = ssa.values[v.index()].location
                        && let Some(i) = index_of(s)
                    {
                        cur[i] = SmallVec::from_slice(&[v]);
                    }
                }
            }
        }
    }
    out.sort_by_key(|p| p.at);
    out.dedup_by_key(|p| p.at);
    Ok((out, false))
}
