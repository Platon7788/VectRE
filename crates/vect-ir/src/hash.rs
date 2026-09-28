//! Хеш-таблицы с ключом из образа (HASH-1).
//!
//! VectRE открывает чужие, возможно враждебные образы. `FxHash`
//! (`rustc-hash`) — умножение и поворот без секрета: ключи, которые дают
//! одну корзину и один тег SwissTable, строятся за микросекунды (см. тест
//! ниже), и таблица на таких ключах вырождается в список — квадрат по числу
//! вставок на машине аналитика. Поэтому правило воркспейса:
//!
//! - ключ **из образа** (адреса, RVA/VA, константы, смещения стека,
//!   [`crate::Varnode`], отпечатки байтов, имена и строки образа, пути
//!   пользователя) — [`ImageHashMap`] / [`ImageHashSet`]: `foldhash` со случайным
//!   сидом процесса и таблицы;
//! - плотные внутренние id (`BlockId`, `ValueId`, `VarId`, `ExprId`,
//!   индексы, `u32`-номера, малые перечисления) — `FxHashMap`: их значения
//!   выдаёт наш код, а не образ, и Fx на них самый быстрый.
//!
//! Порядок обхода [`ImageHashMap`] случаен от запуска к запуску (и от таблицы к
//! таблице): всё, что уходит наружу — C, листинг, ответы MCP, хеши ворот,
//! файлы, — не должно зависеть от него. Обход, чей порядок виден,
//! сортируется у выхода или идёт по упорядоченной структуре.
//!
//! Вариант `fast`, не `quality`: SwissTable берёт и младшие биты (корзина),
//! и старшие семь (тег), а `fast` даёт на них полное перемешивание сложенным
//! умножением с сидом; `quality` добавляет ещё одно умножение для
//! алгоритмов, которым нужна статистика всех битов (HyperLogLog, MinHash), —
//! таблицам это не нужно. Стойкость к подбору у обоих одна: она от сида
//! (глобального случайного на процесс + своего на каждую таблицу), не от
//! финального перемешивания.

use std::collections::{HashMap, HashSet};

/// Строитель хеша таблиц с ключом из образа: `foldhash::fast` со случайным
/// сидом процесса и своим сидом на каждую таблицу.
pub type ImageHashState = foldhash::fast::RandomState;

/// Таблица с ключом из образа — см. модуль.
pub type ImageHashMap<K, V> = HashMap<K, V, ImageHashState>;

/// Множество ключей из образа — см. модуль.
pub type ImageHashSet<K> = HashSet<K, ImageHashState>;

#[cfg(test)]
mod tests {
    use std::hash::BuildHasher;

    use rustc_hash::FxBuildHasher;

    use super::*;

    /// Число вставок, как в задаче HASH-1.
    const N: u64 = 200_000;
    /// Корзин у таблицы на `N` ключей: SwissTable держит загрузку ≤ 7/8,
    /// ближайшая степень двойки — 2^18.
    const BUCKET_BITS: u32 = 18;

    /// Обратный к нечётному `k` по модулю 2^64 (Ньютон: каждый шаг удваивает
    /// число верных младших битов, 3 → 6 → … → 96).
    fn inverse(k: u64) -> u64 {
        let mut x = k;
        for _ in 0..5 {
            x = x.wrapping_mul(2u64.wrapping_sub(k.wrapping_mul(x)));
        }
        assert_eq!(k.wrapping_mul(x), 1);
        x
    }

    /// `N` различных `u64`, которые под `FxHash` (rustc-hash 2: `k·K`,
    /// поворот влево на 26) дают хеши вида `i << 20`: младшие 20 бит (номер
    /// корзины любой таблицы до 2^20 корзин) и старшие 7 (тег SwissTable)
    /// — нули у всех. Так выглядел бы образ с подобранными адресами.
    fn fx_colliding_keys() -> Vec<u64> {
        const K: u64 = 0xf135_7aea_2e62_a9c5;
        let k_inv = inverse(K);
        (1..=N).map(|i| (i << 20).rotate_right(26).wrapping_mul(k_inv)).collect()
    }

    /// Худшая цепочка пробирования, которую увидела бы SwissTable с 2^18
    /// корзинами: сколько ключей начинают поиск с одной корзины. Число проб
    /// зависит только от хешей, поэтому счёт детерминирован для данного
    /// строителя и не мерит часы.
    fn worst_bucket_load(state: &impl BuildHasher, keys: &[u64]) -> usize {
        let mask = (1u64 << BUCKET_BITS) - 1;
        let mut load: HashMap<u64, usize> = HashMap::new();
        for &k in keys {
            *load.entry(state.hash_one(k) & mask).or_default() += 1;
        }
        load.into_values().max().unwrap_or(0)
    }

    #[test]
    fn constructed_keys_collide_under_fx() {
        let keys = fx_colliding_keys();
        let distinct: ImageHashSet<u64> = keys.iter().copied().collect();
        assert_eq!(distinct.len(), keys.len(), "the constructed keys are distinct");
        // Все 200k ключей — одна корзина, и тег (старшие 7 бит) у всех один:
        // вставка в `FxHashMap` пробирует и сравнивает всех предыдущих,
        // N²/2 ≈ 2·10^10 сравнений.
        assert_eq!(worst_bucket_load(&FxBuildHasher, &keys), keys.len());
        assert!(keys.iter().all(|&k| FxBuildHasher.hash_one(k) >> 57 == 0));
    }

    #[test]
    fn image_map_spreads_fx_colliding_keys() {
        let keys = fx_colliding_keys();
        // 200k ключей на 2^18 корзин (Пуассон, λ ≈ 0,76): ожидаемый максимум
        // — 8–9 ключей на корзину; 32 не будет ни при каком сиде на практике
        // (вероятность ниже 10^-20).
        let state = ImageHashState::default();
        let worst = worst_bucket_load(&state, &keys);
        assert!(worst <= 32, "foldhash put {worst} of the colliding keys in one bucket");
        // И сама таблица: 200k вставок и поисков — линейная работа.
        let mut map: ImageHashMap<u64, u64> = ImageHashMap::default();
        for (i, &k) in keys.iter().enumerate() {
            map.insert(k, i as u64);
        }
        assert_eq!(map.len(), keys.len());
        assert!(keys.iter().enumerate().all(|(i, k)| map.get(k) == Some(&(i as u64))));
    }

    #[test]
    fn every_table_draws_its_own_seed() {
        // Перенос ключей из одной таблицы в другую в порядке обхода первой
        // не должен собирать их в кластер второй (ловушка общего сида):
        // сиды разных таблиц разные.
        let a = ImageHashState::default();
        let b = ImageHashState::default();
        let differ = (0..64u64).filter(|&k| a.hash_one(k) != b.hash_one(k)).count();
        assert!(differ > 60, "two tables hash alike ({differ}/64 differ)");
    }
}
