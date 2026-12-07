//! CAS-1: кэш производного анализа внутри запросов (дизайн 2026-10-05 §9.3,
//! «serve-through»; решения — план «CAS-1 — решения дизайна»).
//!
//! Запрос-продукт (`products`) спрашивает `serve`: эпоха образа
//! ([`ImageInput::cache_epoch`]) есть и значение лежит в сегменте — оно и
//! есть ответ (мемо зависит только от эпохи); нет — обычное вычисление, и
//! ответ уходит в запись. **Кэш никогда не источник истины**: эпоха —
//! хеш всего, от чего ответ зависит (байты образа, семена, области, PDB,
//! факты rdex, версии продуктов, отпечаток кода анализа), её смена — промах.
//! Патч страницы снимает эпоху до конца сеанса.
//!
//! Без [`enable_cache`] эпохи нет, и база ведёт себя как до CAS-1 — так идут
//! все ворота и CLI.

mod check;
mod digest;
pub(crate) mod products;
#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::time::Instant;

use sha2::{Digest as _, Sha256};
use vect_cas::{EpochStore, Lookup};

pub use check::{CheckReport, deferred_checks, force_checks, run_deferred_checks};
pub use digest::{ProductDigest, product_digests, product_digests_with};
pub use products::{KEEP, ProductInfo};
pub use products::{PRODUCTS, ProductStats};

use crate::{Database, Db, ImageInput, RegionPolicy};
use products::Product;

/// Отпечаток кода анализа этой сборки (`build.rs`).
pub const ANALYZER_BUILD: &str = env!("VECTRE_ANALYZER_BUILD");

/// Формат эпохи: меняется — все эпохи другие. 3 (F25): в эпохе
/// `rdex::facts::PRODUCER_DIGEST`, `ANALYZER_BUILD` — без исходников rdex.
/// 4 (N2): в ключе образа — дайджест таблиц экспорта соседей папки дампа.
const EPOCH_FORMAT: &[u8] = b"vectre-cas-epoch/4\n";

/// Сколько последних декомпиляций держит эпоха (спек §9.5).
pub const DECOMPILES_KEPT: usize = 4096;

pub use vect_cas::Cache;
/// Предел кэша по умолчанию для тома размером `total`: min(10 ГБ, 5 %).
pub use vect_cas::space::default_cap as default_cache_cap;

/// Кэш под корнем `root` с пределами продуктов VectRE — один на процесс и
/// корень (вкладки и сессии одного процесса делят счётчики и вытеснение).
/// `cap` — предел размера, `None` — min(10 ГБ, 5 % тома).
///
/// # Errors
/// Каталог не создаётся.
pub fn open_cache(root: &std::path::Path, cap: Option<u64>) -> std::io::Result<Arc<Cache>> {
    static OPEN: Mutex<Vec<(std::path::PathBuf, std::sync::Weak<Cache>)>> = Mutex::new(Vec::new());
    let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
    open.retain(|(_, w)| w.strong_count() > 0);
    if let Some(c) = open.iter().find(|(p, _)| p == root).and_then(|(_, w)| w.upgrade())
        && cap.is_none_or(|cap| cap == c.cap())
    {
        return Ok(c);
    }
    let c = Cache::open(root, vect_cas::Limits { cap, keep: products::KEEP })?;
    open.push((root.to_path_buf(), Arc::downgrade(&c)));
    Ok(c)
}

/// Что кэш знает об образе (после [`enable_cache`]).
struct Binding {
    cache: Arc<Cache>,
    identity: [u8; 32],
    image: [u8; 32],
}

/// Почему кэш образа не служит.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheState {
    /// Не включён ([`enable_cache`] не звали).
    Off,
    /// Служит.
    On,
    /// Выключен до конца сеанса: байты кода пропатчены.
    Patched,
    /// Выключен до конца сеанса: самопроверка разошлась (связка — путь).
    Mismatch(String),
    /// Каталог эпохи не создаётся.
    Unavailable(String),
}

/// Статус кэша образа — для `server_info` и строки состояния GUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheStatus {
    pub state: CacheState,
    /// Корень кэша.
    pub root: Option<std::path::PathBuf>,
    /// Предел размера, байт.
    pub cap: u64,
    /// На томе меньше 2 ГБ свободно: запись не идёт.
    pub low_space: bool,
    pub stats: vect_cas::Stats,
    pub products: Vec<ProductStats>,
}

/// Состояние кэша базы — общее у её клонов.
#[derive(Default)]
pub struct CasState {
    img: OnceLock<ImageInput>,
    binding: RwLock<Option<Binding>>,
    store: RwLock<Option<([u8; 32], Arc<EpochStore>)>>,
    state: Mutex<Option<CacheState>>,
    hits: [AtomicU64; PRODUCTS.len()],
    computed: [AtomicU64; PRODUCTS.len()],
    checks: check::Checks,
    patched: AtomicBool,
}

impl std::fmt::Debug for CasState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CasState").finish_non_exhaustive()
    }
}

impl CasState {
    pub(crate) fn set_image(&self, img: ImageInput) {
        let _ = self.img.set(img);
    }

    /// Каталог эпохи `epoch`, если кэш служит.
    fn store(&self, epoch: &[u8; 32]) -> Option<Arc<EpochStore>> {
        let guard = self.store.read().unwrap_or_else(PoisonError::into_inner);
        let (at, store) = guard.as_ref()?;
        (at == epoch && !store.is_disabled()).then(|| Arc::clone(store))
    }

    fn set_state(&self, s: CacheState) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = Some(s);
    }
}

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// Что анализ видит сверх байтов образца (тождества эпохи): разметка
/// открытия, модули минидампа с диска, затравки паспорта, регион, PDB.
fn image_digest(db: &Database, img: ImageInput) -> [u8; 32] {
    let image = img.parsed(db);
    // CAS-1b: без производных фактов (семена таблиц указателей rdex,
    // `discovery_facts`) — их чтение и есть то, что переоткрытие с кэшем
    // пропускает. Они — функция байтов образца (тождество) и кода rdex
    // (`PRODUCER_DIGEST`, `FACTS_VERSION`); сверх байтов анализ видит только
    // то, что ниже: разметку открытия, какие модули дампа пришли с диска
    // (файл принят rdex по `TimeDateStamp`, `SizeOfImage` и `RSDS` — то же
    // допущение, что у загрузчика), затравки паспорта дампера из его файла
    // рядом с образом, параметры региона и PDB.
    let layout = format!(
        "bits {} base {:#x} entry {:?}\nsections {:?}\nmodules {:?}\nfrom disk {:?}\nregion {:?}\n\
         open seeds {:?}",
        image.bits(),
        image.base(),
        image.entry_point(),
        image.sections(),
        image.modules(),
        image.dump_meta().map(|m| (m.module_files, &m.headerless_modules)),
        image.region(),
        image.open_seeds(),
    );
    let pdb = img.pdb(db).as_ref().map(|b| digest(&[b])).unwrap_or([0; 32]);
    // F24: затравки паспорта PE-файла из папки дампа читаются лениво (их
    // нет в `open_seeds`); их вход — папка, её паспорт — манифест рядом:
    // ключ берёт его байты (килобайты), не открывая папку.
    let passport = image
        .module_passport_manifest()
        .map(|m| std::fs::read(m).map_or([0xFF; 32], |b| digest(&[&b])))
        .unwrap_or([0; 32]);
    // N2: what lies outside the image (`crate::outside`) — the export tables
    // of the dump folder's other modules, by the digest of what was read.
    // Reading them is the price of the key: a changed neighbour must not keep
    // the answers that used its declarations.
    let neighbours = image.neighbours().digest();
    digest(&[layout.as_bytes(), &pdb, &passport, &neighbours])
}

/// Версии продуктов одной строкой (часть эпохи).
fn analyzer_set() -> String {
    PRODUCTS.iter().map(|p| format!("{}={};", p.name, p.version)).collect()
}

fn epoch_of(b: &Binding, seeds: &[u64], policy: &[(u64, RegionPolicy)]) -> [u8; 32] {
    let mut seeds = seeds.to_vec();
    seeds.sort_unstable();
    seeds.dedup();
    let seeds: Vec<u8> = seeds.iter().flat_map(|s| s.to_le_bytes()).collect();
    let policy = format!("{policy:?}");
    digest(&[
        EPOCH_FORMAT,
        &b.identity,
        &b.image,
        &seeds,
        policy.as_bytes(),
        rdex::facts::FACTS_VERSION.to_string().as_bytes(),
        analyzer_set().as_bytes(),
        ANALYZER_BUILD.as_bytes(),
        // F25: код rdex, remu64 и деманглеров, их фичи, rustc и флаги —
        // отпечаток самого rdex (`PRODUCER_DIGEST`); `ANALYZER_BUILD` —
        // только крейты VectRE, `Cargo.lock` и rustc.
        &rdex::facts::PRODUCER_DIGEST,
    ])
}

/// Включить кэш образа: `identity` — тождество образца (ключ хранилища
/// образца, `vect_project::hash_file`). Зовётся сразу после открытия, пока
/// клонов базы нет. Ответ — состояние ([`CacheState::On`] или почему нет).
pub fn enable_cache(
    db: &mut Database,
    img: ImageInput,
    cache: Arc<Cache>,
    identity: [u8; 32],
) -> CacheState {
    if db.cas.patched.load(Ordering::Relaxed) {
        return CacheState::Patched;
    }
    // Ответы кэша — ответы потолка неподвижной точки по умолчанию
    // (`open_with_fixpoint_cap`).
    if db.fixpoint_cap != crate::default_fixpoint_cap() {
        let state = CacheState::Unavailable(format!(
            "fixpoint cap {} is not the default {}",
            db.fixpoint_cap,
            crate::default_fixpoint_cap()
        ));
        db.cas.set_state(state.clone());
        return state;
    }
    let binding = Binding { cache, identity, image: image_digest(db, img) };
    *db.cas.binding.write().unwrap_or_else(PoisonError::into_inner) = Some(binding);
    refresh_epoch(db, img)
}

/// Эпоха по текущим семенам и областям — во вход базы (то же значение —
/// ничего не пишет). Каталог эпохи открывается здесь.
pub(crate) fn refresh_epoch(db: &mut Database, img: ImageInput) -> CacheState {
    use salsa::Setter as _;
    if db.cas.patched.load(Ordering::Relaxed) {
        return CacheState::Patched;
    }
    let opened = {
        let guard = db.cas.binding.read().unwrap_or_else(PoisonError::into_inner);
        let Some(b) = guard.as_ref() else { return CacheState::Off };
        let epoch = epoch_of(b, img.user_seeds(db), img.region_policy(db));
        b.cache.epoch(&b.identity, &epoch).map(|s| (epoch, s))
    };
    let state = match opened {
        Ok((epoch, store)) => {
            *db.cas.store.write().unwrap_or_else(PoisonError::into_inner) = Some((epoch, store));
            if img.cache_epoch(db) != Some(epoch) {
                img.set_cache_epoch(db).to(Some(epoch));
            }
            CacheState::On
        }
        Err(e) => {
            *db.cas.store.write().unwrap_or_else(PoisonError::into_inner) = None;
            if img.cache_epoch(db).is_some() {
                img.set_cache_epoch(db).to(None);
            }
            CacheState::Unavailable(e.to_string())
        }
    };
    db.cas.set_state(state.clone());
    state
}

/// Патч байтов кода: эпохи больше нет до конца сеанса (байты образа уже не
/// те, что в тождестве).
pub(crate) fn on_patch(db: &mut Database) {
    use salsa::Setter as _;
    db.cas.patched.store(true, Ordering::Relaxed);
    let Some(img) = db.cas.img.get().copied() else { return };
    if !img.code_patched(db) {
        img.set_code_patched(db).to(true);
    }
    if img.cache_epoch(db).is_some() {
        img.set_cache_epoch(db).to(None);
        db.cas.set_state(CacheState::Patched);
    }
}

/// Записать отданное в запись (простой, закрытие вкладки, выход) и, если
/// пора, вытеснить старые эпохи.
pub fn flush_cache(db: &Database) {
    let store = db.cas.store.read().unwrap_or_else(PoisonError::into_inner).clone();
    if let Some((_, store)) = store
        && let Err(e) = store.flush()
    {
        tracing::warn!(target: "vect_cas", %e, "cache flush failed");
    }
    let cache = db
        .cas
        .binding
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|b| Arc::clone(&b.cache));
    if let Some(cache) = cache
        && let Some(r) = cache.evict_if_due()
        && r.epochs > 0
    {
        tracing::info!(target: "vect_cas", epochs = r.epochs, freed = r.freed, "cache evicted");
    }
}

/// Статус кэша образа.
#[must_use]
pub fn cache_status(db: &Database) -> CacheStatus {
    let state = db.cas.state.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let guard = db.cas.binding.read().unwrap_or_else(PoisonError::into_inner);
    let cache = guard.as_ref().map(|b| &b.cache);
    CacheStatus {
        state: state.unwrap_or(CacheState::Off),
        root: cache.map(|c| c.root().to_path_buf()),
        cap: cache.map_or(0, |c| c.cap()),
        low_space: cache.is_some_and(|c| !c.has_room()),
        stats: cache.map(|c| c.stats()).unwrap_or_default(),
        products: products::stats(&db.cas),
    }
}

/// Значение продукта `P` по ключу `key` из кэша эпохи образа или
/// вычислением `compute` (тогда — в запись). Самопроверка — [`check`].
pub(crate) fn serve<P: Product>(
    db: &dyn Db,
    img: ImageInput,
    key: u64,
    compute: impl FnOnce() -> P::Value,
) -> P::Value {
    let Some(epoch) = img.cache_epoch(db) else { return compute() };
    let cas = db.cas();
    let Some(store) = cas.store(&epoch) else { return compute() };
    if let Some(v) = hit::<P>(cas, &store, key) {
        if P::KEEP {
            store.touch(P::TAG, P::VERSION, key);
        }
        return match check::sampled::<P>(cas) {
            check::Plan::Now => check::compare_now::<P>(db, cas, &store, key, v, compute),
            check::Plan::Later => {
                cas.checks.defer(P::NAME, key);
                v
            }
            check::Plan::No => v,
        };
    }
    let t = Instant::now();
    let v = compute();
    cas.computed[P::INDEX].fetch_add(1, Ordering::Relaxed);
    if let Some(bytes) = P::encode(&v) {
        store.put(P::TAG, P::VERSION, key, &bytes, t.elapsed());
        // Продукт образа — секунды работы: в сегмент сразу (хост, убитый
        // без закрытия образа, его не теряет).
        if P::IMAGE
            && let Err(e) = store.flush()
        {
            tracing::warn!(target: "vect_cas", %e, "cache flush failed");
        }
    }
    v
}

/// Только чтение (мемо `signature` внутри неподвижной точки: пишет обёртка
/// вне цикла, [`remember`]).
pub(crate) fn served<P: Product>(db: &dyn Db, img: ImageInput, key: u64) -> Option<P::Value> {
    let epoch = img.cache_epoch(db)?;
    let cas = db.cas();
    let store = cas.store(&epoch)?;
    hit::<P>(cas, &store, key)
}

/// [`served`] с самопроверкой попадания: проверка всегда отложенная (мемо
/// внутри неподвижной точки пересчитывать нельзя).
pub(crate) fn served_checked<P: Product>(
    db: &dyn Db,
    img: ImageInput,
    key: u64,
) -> Option<P::Value> {
    let v = served::<P>(db, img, key)?;
    let cas = db.cas();
    if !matches!(check::sampled::<P>(cas), check::Plan::No) {
        cas.checks.defer(P::NAME, key);
    }
    Some(v)
}

/// Продукт `P` посчитан, а не взят из кэша (счёт для статуса и ворот —
/// только когда кэш служит).
pub(crate) fn computed<P: Product>(db: &dyn Db, img: ImageInput) {
    if img.cache_epoch(db).is_some() {
        db.cas().computed[P::INDEX].fetch_add(1, Ordering::Relaxed);
    }
}

/// Записать окончательное значение, посчитанное вне кэша (обёртка
/// `signature`, прогрев по компонентам).
pub(crate) fn remember<P: Product>(db: &dyn Db, img: ImageInput, key: u64, v: &P::Value) {
    let Some(epoch) = img.cache_epoch(db) else { return };
    let cas = db.cas();
    let Some(store) = cas.store(&epoch) else { return };
    if store.contains(P::TAG, P::VERSION, key) {
        return;
    }
    if let Some(bytes) = P::encode(v) {
        store.put(P::TAG, P::VERSION, key, &bytes, std::time::Duration::ZERO);
    }
}

fn hit<P: Product>(cas: &CasState, store: &EpochStore, key: u64) -> Option<P::Value> {
    match store.get(P::TAG, P::VERSION, key) {
        Lookup::Hit(bytes) => {
            let v = P::decode(&bytes);
            if v.is_some() {
                cas.hits[P::INDEX].fetch_add(1, Ordering::Relaxed);
            } else {
                tracing::warn!(target: "vect_cas", product = P::NAME, key, "cached value does not decode");
            }
            v
        }
        Lookup::Miss | Lookup::Corrupt => None,
    }
}
