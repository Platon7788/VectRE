//! Продукты кэша (дизайн §9.2): тег, версия и форма хранения каждого.
//!
//! **Версия продукта** поднимается, когда при тех же входах меняется ответ
//! запроса (алгоритм, форма значения). Ворота `cache_versions` пинуют
//! дайджест каждого продукта по корпусу (`xtask/cache_digests.txt`):
//! дайджест сменился, версия нет — красная проверка «подними версию».
//! Эпоха включает и отпечаток кода (`ANALYZER_BUILD`), поэтому забытая
//! версия не портит кэш этой сборки — версии нужны CAS-2 (общие сегменты
//! между сборками) и как явная запись «ответ продукта сменился».

use std::sync::atomic::Ordering;

use serde::Serialize;
use serde::de::DeserializeOwned;
use vect_cas::{Tag, tag};
use vect_decomp::signature::Signature;
use vect_decomp::{Decompiled, Partial};
use vect_ir::{Cfg, CfgParts, ImageHashMap};

use super::CasState;
use crate::{CallFacts, FoundString, FunctionFingerprint, LocalFacts, RdexNames};

/// Когда самопроверка пересчитывает попадание.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    /// Тут же, в запросе (продукт по функции — дёшево).
    Now,
    /// В очереди хоста (продукт образа — дорого, `signature` — неподвижная
    /// точка; [`super::run_deferred_checks`]).
    Later,
}

/// Продукт кэша.
pub(crate) trait Product {
    const INDEX: usize;
    const NAME: &'static str;
    const TAG: Tag;
    const VERSION: u32;
    const CHECK: Check;
    /// Предел записей в эпохе (последние [`super::DECOMPILES_KEPT`]).
    const KEEP: bool = false;
    /// Продукт образа (один ключ на образ, дорогой): записать сегмент
    /// сразу после вычисления, не дожидаясь буфера.
    const IMAGE: bool = false;
    type Value: PartialEq;
    fn encode(v: &Self::Value) -> Option<Vec<u8>>;
    fn decode(b: &[u8]) -> Option<Self::Value>;
}

/// Описание продукта (статус, ворота версий).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductInfo {
    pub name: &'static str,
    pub tag: Tag,
    pub version: u32,
}

/// Счёт продукта в процессе: попадания и вычисления.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductStats {
    pub name: &'static str,
    pub hits: u64,
    pub computed: u64,
}

fn postcard_of<T: Serialize>(v: &T) -> Option<Vec<u8>> {
    postcard::to_allocvec(v).ok()
}

/// Значение целиком — хвоста быть не должно (порча длины — промах).
fn from_postcard<T: DeserializeOwned>(b: &[u8]) -> Option<T> {
    match postcard::take_from_bytes::<T>(b) {
        Ok((v, [])) => Some(v),
        _ => None,
    }
}

/// Продукт, чьё значение хранится как есть (serde).
macro_rules! plain {
    ($ty:ident, $index:literal, $name:literal, $tag:literal, $ver:literal, $check:ident, $image:literal, $val:ty) => {
        pub(crate) struct $ty;
        impl Product for $ty {
            const INDEX: usize = $index;
            const NAME: &'static str = $name;
            const TAG: Tag = tag($tag);
            const VERSION: u32 = $ver;
            const CHECK: Check = Check::$check;
            const IMAGE: bool = $image;
            type Value = $val;
            fn encode(v: &Self::Value) -> Option<Vec<u8>> {
                postcard_of(v)
            }
            fn decode(b: &[u8]) -> Option<Self::Value> {
                from_postcard(b)
            }
        }
    };
}

// F24: версия 2 — поздние затравки `hole_prologue` ([`HoleFunctions`]).
plain!(Functions, 0, "functions", "funcs", 2, Later, true, Vec<u64>);
// F30: голая проверка `/GS` больше не обработчик (rdex `frame_facts`) —
// `noreturn` выводится и у таких функций, и CFG/сводки за ним меняются;
// лифтер поднимает `clc`/`stc`/`cmc`.
plain!(NoReturn, 2, "noreturn_functions", "noret", 2, Later, true, Vec<u64>);
plain!(StackPurge, 3, "stack_purge", "purge", 2, Now, false, Option<u32>);
// CS-1: версия 2 — поле `summary` (локальная сводка); CS-2: 3 — зависимости
// регистров и транзитивные входы сводки (`deps`, `passes`); F30: 4.
plain!(Local, 5, "local_facts", "local", 4, Now, false, LocalFacts);
plain!(Calls, 6, "call_facts", "calls", 2, Now, false, CallFacts);
plain!(Sig, 7, "signature", "sig", 2, Later, false, Partial<Signature>);
// STR-2: версия 2 — письменности вне прежней таблицы.
plain!(Strings, 9, "all_strings", "strings", 2, Later, true, Vec<FoundString>);
plain!(Fingerprints, 10, "fingerprints", "fprints", 2, Later, true, Vec<FunctionFingerprint>);
plain!(RefStrings, 11, "referenced_strings", "refstr", 1, Later, true, Vec<FoundString>);
// CAS-1b: что открытие больше не считает само — карта функций rdex (имена),
// штамп индекса функций и отказы читателей семян стоят секунды rdex на
// большом образе (R39), а переоткрытие с кэшем их не ждёт.
plain!(RdexNamesOf, 12, "rdex_names", "rnames", 1, Later, true, RdexNames);
// F24: версия 2 — штамп пишет `FACTS_VERSION` (23 -> 24): ответ меняется с
// каждой версией фактов по построению (индекс функций пересчитается раз).
// F25: версия 3 — то же, 24 -> 25. F30: 4 — 25 -> 30.
plain!(DiscoveryFacts, 13, "discovery_facts", "dfacts", 4, Later, true, String);
plain!(SeedNotes, 14, "seed_diagnostics", "seednote", 1, Later, true, Vec<String>);
// F24: функции, найденные только с затравок `hole_prologue` (подмножество
// `functions`; провенанс без пересчёта обхода на тёплом открытии).
plain!(HoleFunctions, 15, "hole_functions", "holes", 1, Later, true, Vec<u64>);

/// CFG: блоки и вход ([`Cfg::to_parts`]); производные таблицы — заново.
pub(crate) struct CfgOf;
impl Product for CfgOf {
    const INDEX: usize = 1;
    const NAME: &'static str = "cfg";
    const TAG: Tag = tag("cfg");
    // F30: 2 — блоки кончаются у вызовов новых `noreturn` (см. `NoReturn`).
    const VERSION: u32 = 2;
    const CHECK: Check = Check::Now;
    type Value = Cfg;
    fn encode(v: &Cfg) -> Option<Vec<u8>> {
        postcard_of(&v.to_parts())
    }
    fn decode(b: &[u8]) -> Option<Cfg> {
        Cfg::from_parts(from_postcard::<CfgParts>(b)?)
    }
}

/// Снятия по точкам вызова: по возрастанию адреса (порядок таблицы с
/// ключом из образа случаен от запуска к запуску — байты были бы разными).
pub(crate) struct CallPurges;
impl Product for CallPurges {
    const INDEX: usize = 4;
    const NAME: &'static str = "call_purges";
    const TAG: Tag = tag("cpurges");
    const VERSION: u32 = 1;
    const CHECK: Check = Check::Now;
    type Value = ImageHashMap<u64, u32>;
    fn encode(v: &Self::Value) -> Option<Vec<u8>> {
        let mut pairs: Vec<(u64, u32)> = v.iter().map(|(&k, &p)| (k, p)).collect();
        pairs.sort_unstable();
        postcard_of(&pairs)
    }
    fn decode(b: &[u8]) -> Option<Self::Value> {
        let pairs: Vec<(u64, u32)> = from_postcard(b)?;
        let n = pairs.len();
        let map: ImageHashMap<u64, u32> = pairs.into_iter().collect();
        (map.len() == n).then_some(map)
    }
}

/// Декомпиляция функции — с пределом записей в эпохе (LRU).
pub(crate) struct Decompile;
impl Product for Decompile {
    const INDEX: usize = 8;
    const NAME: &'static str = "decompile";
    const TAG: Tag = tag("decomp");
    /// 2 — CS-3: SSA декомпиляции сохраняет сквозь вызов то, что сводка
    /// вызываемого доказанно не трогает.
    const VERSION: u32 = 2;
    const CHECK: Check = Check::Now;
    const KEEP: bool = true;
    type Value = Partial<Decompiled>;
    fn encode(v: &Self::Value) -> Option<Vec<u8>> {
        postcard_of(v)
    }
    fn decode(b: &[u8]) -> Option<Self::Value> {
        from_postcard(b)
    }
}

/// Все продукты — по индексу.
pub const PRODUCTS: [ProductInfo; 16] = [
    info::<Functions>(),
    info::<CfgOf>(),
    info::<NoReturn>(),
    info::<StackPurge>(),
    info::<CallPurges>(),
    info::<Local>(),
    info::<Calls>(),
    info::<Sig>(),
    info::<Decompile>(),
    info::<Strings>(),
    info::<Fingerprints>(),
    info::<RefStrings>(),
    info::<RdexNamesOf>(),
    info::<DiscoveryFacts>(),
    info::<SeedNotes>(),
    info::<HoleFunctions>(),
];

const fn info<P: Product>() -> ProductInfo {
    ProductInfo { name: P::NAME, tag: P::TAG, version: P::VERSION }
}

const _: () = {
    // Индекс продукта — его место в `PRODUCTS`.
    assert!(Functions::INDEX == 0 && CfgOf::INDEX == 1 && NoReturn::INDEX == 2);
    assert!(StackPurge::INDEX == 3 && CallPurges::INDEX == 4 && Local::INDEX == 5);
    assert!(Calls::INDEX == 6 && Sig::INDEX == 7 && Decompile::INDEX == 8);
    assert!(Strings::INDEX == 9 && Fingerprints::INDEX == 10 && RefStrings::INDEX == 11);
    assert!(RdexNamesOf::INDEX == 12 && DiscoveryFacts::INDEX == 13 && SeedNotes::INDEX == 14);
    assert!(HoleFunctions::INDEX == 15);
};

/// Предел записей продуктов с LRU (`vect_cas::Limits::keep`).
pub const KEEP: &[(Tag, usize)] = &[(Decompile::TAG, super::DECOMPILES_KEPT)];

pub(crate) fn stats(cas: &CasState) -> Vec<ProductStats> {
    PRODUCTS
        .iter()
        .enumerate()
        .map(|(i, p)| ProductStats {
            name: p.name,
            hits: cas.hits[i].load(Ordering::Relaxed),
            computed: cas.computed[i].load(Ordering::Relaxed),
        })
        .collect()
}
