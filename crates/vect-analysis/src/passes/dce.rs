//! Удаление мёртвого кода (спек §6.3).

use rustc_hash::{FxHashMap, FxHashSet};
use vect_ir::{Location, OpCode, Operand, Origin, Space, SsaBlock, SsaFunc, ValueId, Varnode};

/// Живы: `Store`, передачи управления, `Load` (может дать ошибку страницы),
/// `Intrinsic` (побочные эффекты неизвестны) — и значения нефлаговых слотов,
/// текущие в точках выхода: в конце блока с `Return`, `BranchInd`, переходом
/// на адрес вне функции или без преемников — и **перед каждым**
/// `Call`/`CallInd`, где бы в блоке он ни стоял. Флаги в этих точках мертвы
/// по ABI. Всё недостижимое от живых по входам — удаляется: операции без
/// эффекта с мёртвым выходом и φ, которых никто не читает.
///
/// Точка выхода у вызова — сам вызов, а не конец его блока: `call`
/// завершает инструкцию, не блок, и регистр, перезаписанный после вызова,
/// в конце блока несёт уже другую версию — а вызываемый видел прежнюю.
/// Оракул 2 останавливается на вызове наружу и сравнивает регистры именно
/// там.
///
/// Операция с эффектом остаётся, даже если её выход мёртв: `Load` в
/// значение, которое никто не читает, всё равно может отказать по странице,
/// и оракул сравнивает отказы.
///
/// После прохода `values` перенумерованы (`SsaFunc::compact`), и
/// `live_out_candidates` **неполон**: записи про удалённые значения
/// выброшены — флаги в точках выхода и слоты блоков, не бывших точками
/// выхода.
pub fn eliminate_dead(f: &mut SsaFunc) {
    let n = f.values.len();
    let mut live = vec![false; n];
    let mut work: Vec<ValueId> = Vec::new();
    let mark = |v: ValueId, live: &mut Vec<bool>, work: &mut Vec<ValueId>| {
        if !live[v.index()] {
            live[v.index()] = true;
            work.push(v);
        }
    };

    // 1. Корни.
    let starts: FxHashSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    for b in &f.blocks {
        for op in &b.ops {
            if !has_effect(op.code) {
                continue;
            }
            for input in &op.inputs {
                if let Operand::Value(v) = input {
                    mark(*v, &mut live, &mut work);
                }
            }
            if let Some(o) = op.output {
                mark(o, &mut live, &mut work);
            }
        }
        if is_exit_point(b, &starts) {
            for &(slot, v) in &b.live_out_candidates {
                if !f.layout.is_flag(slot) {
                    mark(v, &mut live, &mut work);
                }
            }
        }
        for reaching in reaching_at_calls(f, b) {
            for (slot, v) in reaching {
                if !f.layout.is_flag(slot) {
                    mark(v, &mut live, &mut work);
                }
            }
        }
    }

    // 2. Замыкание по входам операций и аргументам φ.
    let def_inputs = index_defs(f);
    while let Some(v) = work.pop() {
        for &u in &def_inputs[v.index()] {
            mark(u, &mut live, &mut work);
        }
    }

    // 3. Удаление — и перенумерация: определения, оставшиеся без операции
    // или φ, выбрасываются из `values`.
    let mut defined = vec![false; n];
    for b in &mut f.blocks {
        b.ops.retain(|op| has_effect(op.code) || op.output.is_some_and(|o| live[o.index()]));
        b.phis.retain(|p| live[p.output.index()]);
        for op in &b.ops {
            if let Some(o) = op.output {
                defined[o.index()] = true;
            }
        }
        for p in &b.phis {
            defined[p.output.index()] = true;
        }
    }
    let removed: Vec<bool> = f
        .values
        .iter()
        .enumerate()
        .map(|(i, d)| d.origin != Origin::Entry && !defined[i])
        .collect();
    f.compact(&removed);
}

/// Операция, которую нельзя удалить независимо от того, читают ли её выход.
fn has_effect(c: OpCode) -> bool {
    matches!(
        c,
        OpCode::Store
            | OpCode::Load
            | OpCode::Branch
            | OpCode::CBranch
            | OpCode::BranchInd
            | OpCode::Call
            | OpCode::CallInd
            | OpCode::Return
            | OpCode::Intrinsic(_)
    )
}

/// Блок, в конце которого регистры видит кто-то снаружи функции. Вызовы
/// сюда не входят — у них своя точка, см. [`reaching_at_calls`].
///
/// `starts` — начала всех блоков: переход на адрес не из них уводит наружу.
/// У `CBranch` наружу могут вести обе дороги: взятая — целью, невзятая —
/// проваливанием на `b.end`, когда там нет блока (функция кончается
/// условным переходом — `recover_cfg` с границей сразу за ним не заводит
/// лидера для следующей инструкции, и `succs` содержит только взятую цель).
fn is_exit_point(b: &SsaBlock, starts: &FxHashSet<u64>) -> bool {
    if b.succs.is_empty() {
        return true;
    }
    let Some(last) = b.ops.last() else { return false };
    let leaves = |target: &Operand| match target {
        Operand::Const { value, .. } => !starts.contains(value),
        Operand::Value(_) => true,
    };
    match last.code {
        OpCode::Return | OpCode::BranchInd => true,
        OpCode::Branch => last.inputs.first().is_none_or(leaves),
        OpCode::CBranch => last.inputs.first().is_none_or(leaves) || !starts.contains(&b.end),
        _ => false,
    }
}

/// Текущее значение каждого регистрового слота перед каждым `Call`/`CallInd`
/// блока — по одному списку на вызов; пусто, если вызовов нет.
///
/// Слот, записанный в блоке до вызова, несёт последнюю такую запись; иначе —
/// значение на входе блока: φ этого блока, а без неё — `live_out_candidates`
/// любого предшественника (без φ они у всех предшественников одинаковы —
/// иначе построитель завёл бы φ). У блока без предшественников на входе
/// только `Entry`-значения, а их DCE не удаляет — регистр в машине и так
/// нетронут, — так что начинать можно с пустого.
fn reaching_at_calls(f: &SsaFunc, b: &SsaBlock) -> Vec<Vec<(Varnode, ValueId)>> {
    if !b.ops.iter().any(|op| matches!(op.code, OpCode::Call | OpCode::CallInd)) {
        return Vec::new();
    }
    let mut cur: FxHashMap<Varnode, ValueId> = FxHashMap::default();
    if let Some(&pred) = b.preds.first() {
        cur.extend(f.block(pred).live_out_candidates.iter().copied());
    }
    for phi in &b.phis {
        if let Location::Slot(slot) = f.values[phi.output.index()].location {
            cur.insert(slot, phi.output);
        }
    }
    let mut out = Vec::new();
    for op in &b.ops {
        if matches!(op.code, OpCode::Call | OpCode::CallInd) {
            out.push(cur.iter().map(|(&s, &v)| (s, v)).collect());
        }
        // Временная — сама себе слот (`Location::Slot` над `Space::Temp`), но
        // регистром не является: вызываемый её не видит.
        if let Some(o) = op.output
            && let Location::Slot(slot) = f.values[o.index()].location
            && slot.space == Space::Register
        {
            cur.insert(slot, o);
        }
    }
    out
}

/// `ValueId` → значения, которые читает его определение: входы операции
/// или аргументы φ. У `Entry` их нет.
fn index_defs(f: &SsaFunc) -> Vec<Vec<ValueId>> {
    let mut inputs: Vec<Vec<ValueId>> = vec![Vec::new(); f.values.len()];
    for b in &f.blocks {
        for p in &b.phis {
            inputs[p.output.index()] = p.args.iter().map(|&(_, v)| v).collect();
        }
        for op in &b.ops {
            if let Some(o) = op.output {
                inputs[o.index()] = op
                    .inputs
                    .iter()
                    .filter_map(|i| match i {
                        Operand::Value(v) => Some(*v),
                        Operand::Const { .. } => None,
                    })
                    .collect();
            }
        }
    }
    inputs
}
