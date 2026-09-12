//! Протяжка копий (спек §6.1).

use rustc_hash::FxHashMap;
use vect_ir::{OpCode, Operand, SsaFunc, ValueId};

/// `v = Copy u` ⇒ читатели `v` читают `u`. Само определение остаётся —
/// его уберёт DCE, если больше никто не читает.
///
/// Цепочки `w = Copy v; v = Copy u` протягиваются до корня: каждый читатель
/// `w` читает `u`. Цикла у цепочки быть не может — значение определено один
/// раз, а копия читает то, что уже определено.
///
/// Ширины у `Copy` совпадают всегда (доккомментарий опкода); проверка —
/// страховка: копия с несовпадающей шириной не протягивается.
///
/// `live_out_candidates` **не** трогается — и это не упущение. Там названы
/// версии слотов, а `rax#1 = Copy rcx#0` — версия `rax`, не `rcx`: именно
/// это определение записывает регистр (исполнитель пишет сквозь по слоту
/// определения, спек §7.1), и если `rax` жив на выходе, DCE обязан
/// укорениться в `rax#1`, а не в `rcx#0` — иначе он снимет запись, и машина
/// на выходе покажет старый `rax`. Оракул 2 это видит на первом же `mov`.
/// Поэтому здесь не `replace_uses` (он переписывает и `live_out_candidates`
/// — верно для замены версии той же переменной, как у тривиальной φ), а
/// свой обход входов и аргументов φ.
pub fn propagate_copies(f: &mut SsaFunc) {
    let mut source: FxHashMap<ValueId, ValueId> = FxHashMap::default();
    for b in &f.blocks {
        for op in &b.ops {
            if op.code == OpCode::Copy
                && let (Some(out), [Operand::Value(src)]) = (op.output, op.inputs.as_slice())
                && f.values[out.index()].size == f.values[src.index()].size
            {
                source.insert(out, *src);
            }
        }
    }
    if source.is_empty() {
        return;
    }
    // Корень каждой копии — заранее, а не поиском при каждом чтении: у самой
    // большой функции notepad десятки тысяч копий.
    let root_of = |mut v: ValueId| {
        while let Some(&s) = source.get(&v) {
            v = s;
        }
        v
    };
    let roots: FxHashMap<ValueId, ValueId> =
        source.keys().map(|&out| (out, root_of(out))).collect();
    let map = |v: &mut ValueId| {
        if let Some(&r) = roots.get(v) {
            *v = r;
        }
    };
    // Один обход функции, а не поиск на каждую копию.
    for b in &mut f.blocks {
        for phi in &mut b.phis {
            for (_, arg) in &mut phi.args {
                map(arg);
            }
        }
        for op in &mut b.ops {
            for input in &mut op.inputs {
                if let Operand::Value(v) = input {
                    map(v);
                }
            }
        }
    }
}
