//! Бюджеты межпроцедурного анализа (MEM-1a, дизайн 2026-10-05 §2.7 b, d).
//!
//! [`signature`](crate::signature) — цикличный запрос по графу вызовов, и
//! на обфусцированном образе (L2Reborn `L2.exe`: компонента сильной
//! связности в 16 569 функций) неподвижная точка по всей компоненте держит
//! в одном исполнении работу и память всей компоненты. Бюджеты здесь —
//! **функции графа** ([`call_sccs`] от [`call_graph`] и хвостовых
//! переходов), а не порядка
//! вызовов, часов или памяти: значение запроса остаётся функцией входов
//! (инвариант I1), на каждом прогоне одно и то же.
//!
//! - [`SCC_MAX`]: компонента больше — внутри неё без fixpoint: вызываемые
//!   той же компоненты берутся по локальной сигнатуре
//!   ([`crate::local_signature`]), диагностика `BudgetExhausted`;
//! - [`CALLERS_MAX`]: свидетельства вызывающих — первые по адресу;
//! - [`DEPTH_BAND`]: рекурсия запросов по конденсации ограничена полосой
//!   глубин (глубина — вес самого тяжёлого пути вниз, вес компоненты до
//!   `SCC_MAX` — её размер, иначе 1): вызываемый из другой полосы берётся
//!   локально (правило от графа, детерминировано);
//! - [`CLOSURE_MAX`]: сколько вызываемых прогревает клик до `high`
//!   ([`crate::warm_closure`]); больше — прогрева нет, значение то же.
//!
//! Пороги — `max(64, 4 × максимум)` по корпусу и System32 (`SCC_MAX` —
//! ниже, по памяти неподвижной точки; замер
//! `cargo xtask measure call_budgets`, журнал — checkpoint MEM-1a);
//! тест `budgets_are_above_every_normal_image` (`signature_gate`) пинует,
//! что на корпусе ни один бюджет не срабатывает.

use vect_analysis::scc::{condensation_depths, sccs_callees_first};

use crate::calls_query::{call_graph, jump_sites};
use crate::queries::{Function, functions};
use crate::{Db, ImageInput};

// Пороги — `max(64, 4 × максимум)` (кроме `SCC_MAX`, см. у него) по замеру
// `call_budgets` (корпус, 84 образа, и все 3145 нативных x64 DLL System32
// ≤ 32 МиБ, 2026-10-05): компонента — 2492 (mshtml.dll; edgehtml 2375, Chakra 983), вызывающих —
// 31 093 (Windows.UI.Xaml.dll), глубина без бюджета — 2618 (mshtml),
// замыкание — 14 733 (edgehtml). L2Reborn `L2.exe`: 16 569 / 6541 / 16 617 /
// 22 472. Тест `budgets_are_above_every_normal_image` пинует числа замера.

/// Компонента больше — внутри неё нет неподвижной точки.
///
/// **Не `4 × 2492`, а 4096 (×1,64 над наибольшей нормальной) — по памяти.**
/// Неподвижная точка salsa по компоненте из `n` функций держит ~48 байт на
/// пару её членов (`hostile_gate`, компонента-кольцо: 1000 — 62 МиБ, 2500 —
/// 316, 4096 — 816, 6000 — 1722, 10 000 — 4721 МиБ пика; от числа рёбер не
/// зависит): `4 × 2492` стоило бы 4,7 ГиБ на одну компоненту, больше потолка
/// враждебного входа (2 ГиБ) и всего пика L2Reborn (4 ГиБ). 4096 — 0,8 ГиБ;
/// mshtml.dll (2492) и все нормальные образы замера — внутри.
pub const SCC_MAX: u32 = 4_096;
/// Сколько вызывающих (первых по адресу) дают свидетельство сигнатуре
/// (4 × 31 093).
pub const CALLERS_MAX: usize = 125_000;
/// Ширина полосы глубин конденсации, внутри которой сигнатура спрашивает
/// сигнатуры вызываемых (4 × 2618): рекурсия запросов без прогрева — не
/// глубже `DEPTH_BAND + SCC_MAX` уровней, ~2,8 КиБ на уровень в release
/// (`tests/stack_probe.rs`) — 41 МиБ, в стеке потоков анализа
/// ([`crate::ANALYSIS_STACK`], 256 МиБ) с запасом ×6.
pub const DEPTH_BAND: u32 = 10_500;
/// Сколько функций замыкания вызываемых прогревает клик перед `high`
/// (4 × 14 733).
pub const CLOSURE_MAX: usize = 60_000;
/// MEM-1b: операций Low в функции, по которой ещё строится SSA (дизайн
/// §2.6, «ядро ≤ 512 МБ на вызов»); больше — `SsaBuildError::TooLarge`,
/// отказ с числами вместо ядер на гигабайты (вход h3 — 150 000 вызовов,
/// 0,9 млн операций: SSA 573 МиБ, печать 406 МиБ за вызов).
///
/// Порог — **от памяти ядер**, не «4 × максимум»: замер
/// `cargo xtask measure ssa_budget` (2026-10-06, корпус + все 3230 DLL
/// System32 + Engine.dll) нашёл нормальные функции в 1,2 и 2,4 млн
/// операций (`nvcuda.dll`, `NlsData0009.dll` — сгенерированные), на которых
/// одна SSA уже больше 512 МиБ. На краю порога (веер h3 в 95 % его) худшее
/// ядро клика — 320 МиБ (`hostile_gate`, «h3 fan at the SSA budget»).
/// Ниже порога — все функции корпуса (55 012), Engine.dll (128 163) и
/// System32, кроме тех двух (следующая — `sppobjs.dll`, 388 049).
pub const SSA_OPS_MAX: usize = 400_000;

/// Компонента функции в [`SccMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SccOf {
    /// Номер компоненты — её место в порядке «вызываемые раньше».
    pub id: u32,
    /// Сколько в ней функций.
    pub size: u32,
    /// Глубина в конденсации: вес самого тяжёлого пути вниз, включая
    /// саму компоненту ([`DEPTH_BAND`]).
    pub depth: u32,
}

/// Компоненты сильной связности графа прямых вызовов и переходов на входы
/// функций образа и глубины их конденсации — L1, по образу.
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
    depth: Vec<u32>,
}

impl SccMap {
    /// Компонента функции с входом `entry`; `None` — не найденная функция.
    #[must_use]
    pub fn scc_of(&self, entry: u64) -> Option<SccOf> {
        let i = self.entries.binary_search(&entry).ok()?;
        let id = self.comp_of[i];
        let c = id as usize;
        Some(SccOf { id, size: self.starts[c + 1] - self.starts[c], depth: self.depth[c] })
    }

    /// Сколько компонент.
    #[must_use]
    pub fn len(&self) -> usize {
        self.depth.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.depth.is_empty()
    }

    /// Входы членов компоненты `id` по возрастанию.
    pub fn members(&self, id: u32) -> impl ExactSizeIterator<Item = u64> + '_ {
        let c = id as usize;
        self.members[self.starts[c] as usize..self.starts[c + 1] as usize]
            .iter()
            .map(|&i| self.entries[i as usize])
    }

    /// Наибольшая глубина конденсации; 0 у пустой.
    #[must_use]
    pub fn max_depth(&self) -> u32 {
        self.depth.iter().copied().max().unwrap_or(0)
    }

    /// Сколько функций во всех компонентах.
    #[must_use]
    pub fn functions(&self) -> usize {
        self.members.len()
    }

    /// Сколько функций в компонентах с номерами меньше `id`.
    #[must_use]
    pub fn functions_before(&self, id: u32) -> usize {
        self.starts.get(id as usize).map_or(self.members.len(), |&s| s as usize)
    }

    /// Размер наибольшей компоненты; 0 у пустой.
    #[must_use]
    pub fn largest(&self) -> u32 {
        self.starts.windows(2).map(|w| w[1] - w[0]).max().unwrap_or(0)
    }
}

/// [`SccMap`] образа: Тарьян по [`call_graph`] и прямым переходам на входы
/// найденных функций ([`jump_sites`]) — узлы `functions` по возрастанию,
/// рёбра по возрастанию цели, — высоты конденсации. Без рекурсии: цепочка в
/// 200 000 вызовов стека не тратит.
///
/// **Хвосты — тоже рёбра.** `signature` и `summary` спрашивают и цели
/// хвостовых переходов (`jmp f` вместо `call f; ret`), так что цикл, который
/// замыкает хвост — заглушка ILT `/INCREMENTAL` (`t: jmp f`, рекурсия `f`
/// через `call t`), форвардер `g: ...; jmp f`, — такая же неподвижная точка
/// salsa, как цикл вызовов. Без этих рёбер его члены стояли в разных
/// компонентах: член своей компоненты не узнавался
/// (`ReturnHints::recursive`), и ответ зависел от того, кого спросили первым;
/// бюджеты `SCC_MAX` и `DEPTH_BAND` не видели ни цикла, ни глубины рекурсии
/// запросов по хвостам. Переход сюда берётся по байтам CFG (L1, без SSA и
/// кадра): каждый хвост на найденную функцию — такой переход; переход, который
/// кадр хвостом не признал (`jcc` в чужой вход со смещённым SP), лишь
/// укрупняет компоненту — член, которого запрос не спрашивает, читается
/// неподвижной точкой (его неподтверждённая ширина — догадка), что
/// осторожнее, а ответ остаётся функцией графа.
#[salsa::tracked(returns(ref))]
pub fn call_sccs(db: &dyn Db, img: ImageInput) -> SccMap {
    let _prof = prof_core::profile_scope!("db::call_sccs", category = "db");
    let entries = functions(db, img).clone();
    let graph = call_graph(db, img);
    // Рёбра по местам в `entries`: вызываемые графа и цели переходов —
    // только найденные.
    let succ: Vec<Vec<u32>> = entries
        .iter()
        .map(|&e| {
            let calls = graph.callees.get(&e).map_or(&[][..], Vec::as_slice);
            let jumps = jump_sites(db, img, Function::new(db, e));
            let mut out: Vec<u32> = calls
                .iter()
                .copied()
                .chain(jumps.iter().map(|&(_, t)| t))
                .filter_map(|c| entries.binary_search(&c).ok())
                .map(|i| i as u32)
                .collect();
            out.sort_unstable();
            out.dedup();
            out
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
    // Вес компоненты — сколько кадров рекурсии запросов она даёт: до
    // `SCC_MAX` — неподвижная точка по всем членам, сверх — ни одного
    // вызова внутри (вызываемые той же компоненты — локально).
    let weight = |c: usize| match comps[c].len() as u32 {
        n if n <= SCC_MAX => n,
        _ => 1,
    };
    let depth = condensation_depths(&comps, &comp_of, weight, next);
    SccMap { entries, comp_of, members, starts, depth }
}

/// Полоса глубин: вызываемый из другой полосы сигнатура берёт локально.
#[must_use]
pub fn depth_band(depth: u32) -> u32 {
    depth / DEPTH_BAND
}
