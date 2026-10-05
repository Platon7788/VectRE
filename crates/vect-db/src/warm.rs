//! Прогрев сигнатур снизу вверх (MEM-1a, дизайн 2026-10-05 §2.7 d).
//!
//! [`signature`] спрашивает сигнатуры вызываемых — рекурсией запросов salsa.
//! Спроси её у функции на вершине цепочки в 200 000 вызовов — и стек потока
//! кончится раньше, чем ответ (аварийное завершение, как OOM). Прогрев
//! разводит «нужна рекурсия» и «нельзя глубокий стек» во времени: драйвер
//! идёт по компонентам конденсации графа вызовов в порядке «вызываемые
//! раньше» ([`call_sccs`]), и каждая `signature` находит вызываемых уже в
//! мемо — глубина рекурсии не больше одной компоненты.
//!
//! **Значения не зависят от прогрева.** Драйвер только решает, *в каком
//! порядке* считать; `signature(f)` — функция входов (бюджеты — от графа,
//! `call_budget`), и посчитанная по требованию даёт то же.
//!
//! - [`warm_signatures`] — весь образ (фоновое задание после автоанализа,
//!   прогресс по компонентам, отмена — как у любого запроса);
//! - [`warm_closure`] — замыкание вызываемых одной функции перед кликом
//!   (`high`, `decompile`, `signature`), до [`CLOSURE_MAX`] функций; больше —
//!   прогрева нет, рекурсию держит полоса глубины (`DEPTH_BAND`) и стек
//!   потоков анализа ([`ANALYSIS_STACK`]).

use std::collections::VecDeque;

use vect_ir::ImageHashSet;

use crate::call_budget::{CLOSURE_MAX, call_sccs};
use crate::calls_query::call_graph;
use crate::queries::Function;
use crate::{Db, ImageInput, signature};

/// Стек потока, на котором считаются запросы анализа (пул UI, рабочие
/// потоки MCP, поток CLI): рекурсия `signature` без прогрева — до
/// `DEPTH_BAND` + `SCC_MAX` уровней, ~2,8 КиБ на уровень в release (замер
/// `tests/stack_probe.rs`). Это адресное пространство, а не память:
/// страницы выделяются по мере роста стека.
pub const ANALYSIS_STACK: usize = 256 << 20;

/// Прогреть сигнатуры всех функций образа снизу вверх. `each` зовётся после
/// каждой компоненты с её членами (входы по возрастанию) и числом уже
/// прогретых функций; `false` — остановиться. Возвращает, сколько функций
/// прогрето. Отмена задания (`QueryStop`) раскручивает, как любой запрос.
pub fn warm_signatures(
    db: &dyn Db,
    img: ImageInput,
    mut each: impl FnMut(&[u64], usize) -> bool,
) -> usize {
    let _prof = prof_core::profile_scope!("db::warm_signatures", category = "db");
    let sccs = call_sccs(db, img);
    let mut done = 0;
    let mut members = Vec::new();
    for id in 0..sccs.len() as u32 {
        members.clear();
        members.extend(sccs.members(id));
        for &m in &members {
            let _ = signature(db, img, Function::new(db, m));
        }
        done += members.len();
        if !each(&members, done) {
            break;
        }
    }
    done
}

/// Порция прогрева ([`warm_step`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmStep {
    /// Входы функций, прогретых этой порцией (компонентами целиком).
    pub warmed: Vec<u64>,
    /// С какой компоненты продолжать; `None` — образ прогрет.
    pub next: Option<u32>,
    /// Сколько функций прогрето с начала (вместе с этой порцией).
    pub done: usize,
    /// Сколько функций в образе.
    pub total: usize,
}

/// Порция прогрева: компоненты с номера `from` (порядок [`call_sccs`],
/// вызываемые раньше), пока прогрето меньше `at_least` функций, — целыми
/// компонентами. Хост (пул UI) зовёт порциями, чтобы между ними обслуживать
/// слот и брать задания выше по приоритету.
pub fn warm_step(db: &dyn Db, img: ImageInput, from: u32, at_least: usize) -> WarmStep {
    let _prof = prof_core::profile_scope!("db::warm_step", "{from}");
    let sccs = call_sccs(db, img);
    let total = sccs.functions();
    let mut warmed = Vec::new();
    let mut id = from;
    while (id as usize) < sccs.len() && warmed.len() < at_least.max(1) {
        for m in sccs.members(id) {
            let _ = signature(db, img, Function::new(db, m));
            warmed.push(m);
        }
        id += 1;
    }
    let next = ((id as usize) < sccs.len()).then_some(id);
    let done = if next.is_some() { sccs.functions_before(id) } else { total };
    WarmStep { warmed, next, done, total }
}

/// Прогреть сигнатуры замыкания вызываемых функции `entry` (сама она —
/// последней) снизу вверх, если в замыкании не больше [`CLOSURE_MAX`]
/// функций. `false` — замыкание больше: ничего не прогрето, запрос посчитает
/// его рекурсией. Значение `signature` от этого не меняется.
pub fn warm_closure(db: &dyn Db, img: ImageInput, entry: u64) -> bool {
    let _prof = prof_core::profile_scope!("db::warm_closure", "{entry:#x}");
    let graph = call_graph(db, img);
    let sccs = call_sccs(db, img);
    if sccs.scc_of(entry).is_none() {
        return true;
    }
    let mut seen: ImageHashSet<u64> = ImageHashSet::default();
    let mut queue = VecDeque::from([entry]);
    seen.insert(entry);
    while let Some(f) = queue.pop_front() {
        for &c in graph.callees.get(&f).map_or(&[][..], Vec::as_slice) {
            if seen.insert(c) {
                if seen.len() > CLOSURE_MAX {
                    return false;
                }
                queue.push_back(c);
            }
        }
    }
    let mut order: Vec<(u32, u64)> =
        seen.into_iter().filter_map(|f| sccs.scc_of(f).map(|s| (s.id, f))).collect();
    order.sort_unstable();
    for (_, f) in order {
        let _ = signature(db, img, Function::new(db, f));
    }
    true
}
