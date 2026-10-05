//! Бюджеты межпроцедурного анализа (MEM-1a, дизайн 2026-10-05 §2.7 b, d).
//!
//! [`signature`](crate::signature) — цикличный запрос по графу вызовов, и
//! на обфусцированном образе (L2Reborn `L2.exe`: компонента сильной
//! связности в 16 569 функций) неподвижная точка по всей компоненте держит
//! в одном исполнении работу и память всей компоненты. Бюджеты здесь —
//! **функции графа** ([`call_sccs`] от [`call_graph`]), а не порядка
//! вызовов, часов или памяти: значение запроса остаётся функцией входов
//! (инвариант I1), на каждом прогоне одно и то же.
//!
//! - [`SCC_MAX`]: компонента больше — внутри неё без fixpoint: вызываемые
//!   той же компоненты берутся по локальной сигнатуре
//!   ([`crate::local_signature`]), диагностика `BudgetExhausted`;
//! - [`CALLERS_MAX`]: свидетельства вызывающих — первые по адресу;
//! - [`DEPTH_BAND`]: рекурсия запросов по конденсации ограничена полосой
//!   высот — вызываемый из другой полосы берётся локально (правило от
//!   графа, детерминировано);
//! - [`CLOSURE_MAX`]: сколько вызываемых прогревает клик до `high`
//!   ([`crate::warm_closure`]); больше — прогрева нет, значение то же.
//!
//! Пороги — `max(64, 4 × максимум)` по корпусу и выборке System32 (замер
//! `cargo xtask measure call_budgets`, журнал — checkpoint MEM-1a);
//! тест `budgets_are_above_every_normal_image` (`signature_gate`) пинует,
//! что на корпусе ни один бюджет не срабатывает.

use vect_analysis::scc::{condensation_heights, sccs_callees_first};

use crate::calls_query::call_graph;
use crate::queries::functions;
use crate::{Db, ImageInput};

/// Компонента больше — внутри неё нет неподвижной точки.
pub const SCC_MAX: u32 = 256;
/// Сколько вызывающих (первых по адресу) дают свидетельство сигнатуре.
pub const CALLERS_MAX: usize = 1024;
/// Ширина полосы высот конденсации, внутри которой сигнатура спрашивает
/// сигнатуры вызываемых: глубина рекурсии запросов — не больше полосы.
pub const DEPTH_BAND: u32 = 512;
/// Сколько функций замыкания вызываемых прогревает клик перед `high`.
pub const CLOSURE_MAX: usize = 4096;

/// Компонента функции в [`SccMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SccOf {
    /// Номер компоненты — её место в порядке «вызываемые раньше».
    pub id: u32,
    /// Сколько в ней функций.
    pub size: u32,
    /// Высота в конденсации: самый длинный путь вниз по вызовам.
    pub height: u32,
}

/// Компоненты сильной связности графа прямых вызовов образа и высоты их
/// конденсации — L1, по образу.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SccMap {
    /// Найденные функции (`functions`) — по возрастанию.
    entries: Vec<u64>,
    /// Номер компоненты функции, по месту в `entries`.
    comp_of: Vec<u32>,
    /// Члены компонент подряд (места в `entries`), компоненты — вызываемые
    /// раньше; `starts[c]..starts[c + 1]` — члены компоненты `c`.
    members: Vec<u32>,
    starts: Vec<u32>,
    height: Vec<u32>,
}

impl SccMap {
    /// Компонента функции с входом `entry`; `None` — не найденная функция.
    #[must_use]
    pub fn scc_of(&self, entry: u64) -> Option<SccOf> {
        let i = self.entries.binary_search(&entry).ok()?;
        let id = self.comp_of[i];
        let c = id as usize;
        Some(SccOf { id, size: self.starts[c + 1] - self.starts[c], height: self.height[c] })
    }

    /// Сколько компонент.
    #[must_use]
    pub fn len(&self) -> usize {
        self.height.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.height.is_empty()
    }

    /// Входы членов компоненты `id` по возрастанию.
    pub fn members(&self, id: u32) -> impl ExactSizeIterator<Item = u64> + '_ {
        let c = id as usize;
        self.members[self.starts[c] as usize..self.starts[c + 1] as usize]
            .iter()
            .map(|&i| self.entries[i as usize])
    }

    /// Самый длинный путь конденсации (наибольшая высота); 0 у пустой.
    #[must_use]
    pub fn longest_path(&self) -> u32 {
        self.height.iter().copied().max().unwrap_or(0)
    }

    /// Размер наибольшей компоненты; 0 у пустой.
    #[must_use]
    pub fn largest(&self) -> u32 {
        self.starts.windows(2).map(|w| w[1] - w[0]).max().unwrap_or(0)
    }
}

/// [`SccMap`] образа: Тарьян по [`call_graph`] (узлы — `functions` по
/// возрастанию, рёбра — в порядке графа), высоты конденсации. Без
/// рекурсии: цепочка в 200 000 вызовов стека не тратит.
#[salsa::tracked(returns(ref))]
pub fn call_sccs(db: &dyn Db, img: ImageInput) -> SccMap {
    let _prof = prof_core::profile_scope!("db::call_sccs", category = "db");
    let entries = functions(db, img).clone();
    let graph = call_graph(db, img);
    // Рёбра по местам в `entries`: вызываемые графа — только найденные.
    let succ: Vec<Vec<u32>> = entries
        .iter()
        .map(|e| {
            graph.callees.get(e).map_or_else(Vec::new, |cs| {
                cs.iter().filter_map(|c| entries.binary_search(c).ok()).map(|i| i as u32).collect()
            })
        })
        .collect();
    let next = |v: usize| succ[v].iter().map(|&w| w as usize);
    let comps = sccs_callees_first(entries.len(), next);
    let mut comp_of = vec![0u32; entries.len()];
    let mut members = Vec::with_capacity(entries.len());
    let mut starts = Vec::with_capacity(comps.len() + 1);
    for (c, m) in comps.iter().enumerate() {
        starts.push(members.len() as u32);
        for &v in m {
            comp_of[v] = c as u32;
            members.push(v as u32);
        }
    }
    starts.push(members.len() as u32);
    let height = condensation_heights(&comps, &comp_of, next);
    SccMap { entries, comp_of, members, starts, height }
}

/// Полоса высот: вызываемый из другой полосы сигнатура берёт локально.
#[must_use]
pub fn depth_band(height: u32) -> u32 {
    height / DEPTH_BAND
}
