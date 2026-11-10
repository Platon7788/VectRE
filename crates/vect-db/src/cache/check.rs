//! Самопроверка кэша (дизайн §9.4): 1 % попаданий, не чаще раза в секунду,
//! пересчитывается без кэша и сравнивается. Продукты по функции — тут же
//! ([`compare_now`]); продукты образа и `signature` — в очередь, которую
//! хост гоняет в простое ([`run_deferred_checks`]). Расхождение — эпоха в
//! карантин, связка воспроизведения, строка в журнале, кэш образа выключен
//! до конца сеанса.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use vect_cas::EpochStore;

use super::products::{
    Check, CrtFactsOf, DiscoveryFacts, Fingerprints, Functions, HoleFunctions, NoReturn, PRODUCTS,
    Product, RdexNamesOf, RefStrings, SeedNotes, Sig, Strings,
};
use super::{CacheState, CasState, served};
use crate::queries::Function;
use crate::{Database, Db, ImageInput};

/// Каждое какое попадание проверять.
const EVERY: u64 = 100;
/// Не чаще.
const GAP: Duration = Duration::from_secs(1);
/// Очередь отложенных проверок не длиннее.
const QUEUE: usize = 64;

#[derive(Default)]
pub(super) struct Checks {
    hits: AtomicU64,
    last: Mutex<Option<Instant>>,
    queue: Mutex<VecDeque<(&'static str, u64)>>,
    /// Принудительно: каждое попадание (тесты и ворота).
    every: std::sync::atomic::AtomicBool,
}

impl Checks {
    pub(super) fn defer(&self, product: &'static str, key: u64) {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if q.len() < QUEUE && !q.contains(&(product, key)) {
            q.push_back((product, key));
        }
    }
}

pub(super) enum Plan {
    Now,
    Later,
    No,
}

/// Проверять ли это попадание и как.
pub(super) fn sampled<P: Product>(cas: &CasState) -> Plan {
    let every = cas.checks.every.load(Ordering::Relaxed);
    if !every {
        let n = cas.checks.hits.fetch_add(1, Ordering::Relaxed) + 1;
        if !n.is_multiple_of(EVERY) {
            return Plan::No;
        }
        let mut last = cas.checks.last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|t| t.elapsed() < GAP) {
            return Plan::No;
        }
        *last = Some(Instant::now());
    }
    match P::CHECK {
        Check::Now => Plan::Now,
        Check::Later => Plan::Later,
    }
}

/// Пересчитать тут же и сравнить с попаданием `cached`. Ответ — пересчёт
/// (при расхождении он верен, а кэш выключается).
pub(super) fn compare_now<P: Product>(
    _db: &dyn Db,
    cas: &CasState,
    store: &EpochStore,
    key: u64,
    cached: P::Value,
    compute: impl FnOnce() -> P::Value,
) -> P::Value {
    let fresh = compute();
    if fresh != cached {
        mismatch(cas, store, P::NAME, key, P::encode(&cached), P::encode(&fresh));
    }
    fresh
}

fn mismatch(
    cas: &CasState,
    store: &EpochStore,
    product: &str,
    key: u64,
    cached: Option<Vec<u8>>,
    fresh: Option<Vec<u8>>,
) {
    let binding = cas.binding.read().unwrap_or_else(PoisonError::into_inner);
    let info = binding.as_ref().map_or_else(String::new, |b| {
        format!(
            "product {product} v{}\nkey {key:#x}\nidentity {}\nepoch dir {}\nanalyzer build {}\nvectre {}\n",
            PRODUCTS.iter().find(|p| p.name == product).map_or(0, |p| p.version),
            hex(&b.identity),
            store.dir().display(),
            super::ANALYZER_BUILD,
            env!("CARGO_PKG_VERSION"),
        )
    });
    let repro = binding.as_ref().and_then(|b| {
        b.cache.write_repro(
            product,
            key,
            &info,
            &cached.unwrap_or_default(),
            &fresh.unwrap_or_default(),
        )
    });
    drop(binding);
    let shown = repro.as_ref().map_or_else(|| "-".to_owned(), |p| p.display().to_string());
    tracing::warn!(target: "vect_cas", product, key, repro = %shown,
        "cache self-check mismatch: the epoch is quarantined and the cache is off for this image");
    store.quarantine_all("self-check mismatch");
    cas.set_state(CacheState::Mismatch(shown));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Итог отложенных проверок.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckReport {
    pub checked: usize,
    pub mismatches: usize,
}

/// Пересчитать без кэша отложенные попадания (продукты образа, `signature`)
/// и сравнить. Хост зовёт в простое; `all` — проверить каждое попадание
/// (ворота: [`force_checks`]).
pub fn run_deferred_checks(db: &Database, img: ImageInput) -> CheckReport {
    let cas: &CasState = &db.cas;
    let mut report = CheckReport::default();
    loop {
        let next = cas.checks.queue.lock().unwrap_or_else(PoisonError::into_inner).pop_front();
        let Some((product, key)) = next else { break };
        let Some(epoch) = img.cache_epoch(db) else { break };
        let Some(store) = cas.store(&epoch) else { break };
        let same = match product {
            "functions" => {
                recheck::<Functions>(db, img, key, || crate::queries::functions_compute(db, img))
            }
            "hole_functions" => recheck::<HoleFunctions>(db, img, key, || {
                crate::queries::hole_functions_compute(db, img)
            }),
            "noreturn_functions" => {
                recheck::<NoReturn>(db, img, key, || crate::queries::noreturn_compute(db, img))
            }
            "all_strings" => recheck::<Strings>(db, img, key, || {
                crate::strings_query::all_strings_compute(db, img)
            }),
            "referenced_strings" => recheck::<RefStrings>(db, img, key, || {
                crate::strings_query::referenced_compute(db, img)
            }),
            "fingerprints" => recheck::<Fingerprints>(db, img, key, || {
                crate::fingerprint_query::fingerprints_compute(db, img)
            }),
            "rdex_names" => recheck::<RdexNamesOf>(db, img, key, || {
                crate::names_query::rdex_names_compute(db, img)
            }),
            "discovery_facts" => recheck::<DiscoveryFacts>(db, img, key, || {
                crate::facts_query::discovery_facts_compute(db, img)
            }),
            "crt_facts" => {
                recheck::<CrtFactsOf>(db, img, key, || crate::crt_query::crt_facts_compute(db, img))
            }
            "seed_diagnostics" => recheck::<SeedNotes>(db, img, key, || {
                crate::layout_query::seed_diagnostics_compute(db, img)
            }),
            "signature" => recheck::<Sig>(db, img, key, || {
                crate::decomp_query::signature_compute(db, img, Function::new(db, key))
            }),
            _ => None,
        };
        let Some((same, cached, fresh)) = same else { continue };
        report.checked += 1;
        if !same {
            report.mismatches += 1;
            mismatch(cas, &store, product, key, cached, fresh);
            break;
        }
    }
    report
}

/// Итог одной перепроверки: равны ли, и при расхождении — обе формы
/// хранения (для связки воспроизведения).
type Rechecked = (bool, Option<Vec<u8>>, Option<Vec<u8>>);

/// `Some(итог)`; `None` — значения в кэше уже нет.
fn recheck<P: Product>(
    db: &Database,
    img: ImageInput,
    key: u64,
    compute: impl FnOnce() -> P::Value,
) -> Option<Rechecked> {
    let cached = served::<P>(db, img, key)?;
    let fresh = compute();
    let same = fresh == cached;
    Some((
        same,
        (!same).then(|| P::encode(&cached)).flatten(),
        (!same).then(|| P::encode(&fresh)).flatten(),
    ))
}

/// Ворота: проверять каждое попадание, а не 1 % (`true`) — для этой базы.
pub fn force_checks(db: &Database, every: bool) {
    db.cas.checks.every.store(every, Ordering::Relaxed);
}

/// Отложенных проверок в очереди (тесты).
#[must_use]
pub fn deferred_checks(db: &Database) -> usize {
    db.cas.checks.queue.lock().unwrap_or_else(PoisonError::into_inner).len()
}
