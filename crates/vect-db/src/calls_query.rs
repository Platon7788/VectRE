//! Кто кого зовёт — прямыми `call`, запросами.
//!
//! [`direct_calls`] — запрос по функции: цели прямых вызовов из её `cfg`,
//! ядром `direct_call_targets` — тем же, что ищет функции в
//! `discover_functions`. Байты — через [`PageSource`], так что после патча
//! он исполняется заново только у функций, чьи страницы тронуты. Граф —
//! свёртка по `functions` (рулинг R5, как `census`): дешёвый обход мемо.

use std::collections::BTreeMap;

use vect_analysis::direct_call_targets;

use crate::queries::{Function, cfg, disassembler, functions};
use crate::{Db, ImageInput, PageSource};

/// Граф прямых вызовов между найденными функциями.
///
/// `callees[f]` — кого зовёт `f`, `callers[g]` — кто зовёт `g`; вторая
/// карта — инверсия первой, векторы отсортированы и без дублей. Ключи —
/// только адреса из `functions`: у функции без вызовов нет записи в
/// `callees`, у той, которую никто не зовёт, — в `callers`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallGraph {
    pub callees: BTreeMap<u64, Vec<u64>>,
    pub callers: BTreeMap<u64, Vec<u64>>,
}

/// Цели прямых `call` функции `f` — по возрастанию, без дублей.
///
/// Это все цели, какие есть в её CFG, включая те, что не попали в
/// `functions` (цель вне исполняемых секций); [`call_graph`] такие
/// отбрасывает.
#[salsa::tracked(returns(ref))]
pub fn direct_calls<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Vec<u64> {
    let dis = disassembler(img.parsed(db).bits());
    let mut targets = direct_call_targets(&PageSource::new(db, img), &dis, cfg(db, img, f));
    targets.sort_unstable();
    targets.dedup();
    targets
}

/// Граф прямых вызовов образа `img`: свёртка [`direct_calls`] по
/// `functions`.
///
/// Цель, которой нет среди `functions`, в граф не входит: иначе `callers`
/// ссылался бы на адрес, который не функция, и потребитель, идущий по графу,
/// упёрся бы в пустой CFG. Таких целей на пяти образах нет вовсе — у
/// `discover_functions` те же цели и та же проверка `is_executable`, а
/// неисполняемая цель прямого `call` в этих образах не встречается; правило
/// здесь на случай, когда встретится.
#[salsa::tracked(returns(ref))]
pub fn call_graph(db: &dyn Db, img: ImageInput) -> CallGraph {
    let found = functions(db, img);
    let mut g = CallGraph::default();
    for &caller in found {
        let callees: Vec<u64> = direct_calls(db, img, Function::new(db, caller))
            .iter()
            .copied()
            .filter(|t| found.binary_search(t).is_ok())
            .collect();
        if callees.is_empty() {
            continue;
        }
        for &callee in &callees {
            // `found` по возрастанию, значит и `callers[callee]` — тоже.
            g.callers.entry(callee).or_default().push(caller);
        }
        g.callees.insert(caller, callees);
    }
    g
}
