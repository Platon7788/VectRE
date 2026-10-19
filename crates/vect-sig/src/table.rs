//! Таблицы внутри сегмента `.vsig`: старший байт ключа `VSEG` — номер
//! таблицы, младшие 56 бит — ключ внутри неё.
//!
//! | таблица | ключ | значение |
//! |---|---|---|
//! | [`T_RECORDS`] | номер блока | [`RECORDS_PER_BLOCK`] записей подряд |
//! | [`T_FID_FULL`], [`T_FID_SPECIFIC`], [`T_NAME`] | старшие 56 бит первого хэша блока | пары (хэш, номер записи) по возрастанию |
//! | [`T_REL_SUPERIOR`], [`T_REL_INFERIOR`] | то же | ключи связей FID по возрастанию |
//! | [`T_META`] | 0 — сегмент, 1 + i — пакет i | [`SegmentMeta`], [`PackInfo`] |
//!
//! Блок индекса не делит серию хэшей с одинаковыми старшими 56 битами:
//! все пары хэша `h` — в одном блоке, найденном «полом» по `h >> 8`.
//! Таблица, которой читатель не знает, ему не мешает (SIG-1 добавит
//! `native`-хэш и дерево шаблонов своими номерами).

use crate::codec::{Reader, Truncated, Writer};
use crate::record::Family;

pub const T_RECORDS: u8 = 1;
pub const T_FID_FULL: u8 = 2;
pub const T_FID_SPECIFIC: u8 = 3;
pub const T_NAME: u8 = 4;
pub const T_REL_SUPERIOR: u8 = 5;
pub const T_REL_INFERIOR: u8 = 6;
pub const T_META: u8 = 0xff;

/// Записей в блоке записей.
pub const RECORDS_PER_BLOCK: u32 = 256;
/// Пар в блоке индекса (без учёта продления серии).
pub const PAIRS_PER_BLOCK: usize = 1024;

/// Версия вида записей и таблиц (поле версии заголовка `VSEG`).
pub const RECORD_FORMAT: u32 = 1;

#[must_use]
pub const fn key(table: u8, low: u64) -> u64 {
    ((table as u64) << 56) | (low & 0x00ff_ffff_ffff_ffff)
}

/// Ключ блока индекса для хэша `h`.
#[must_use]
pub const fn fence(table: u8, h: u64) -> u64 {
    key(table, h >> 8)
}

/// Что сегмент знает о себе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentMeta {
    pub family: Family,
    pub arch: String,
    pub endian: String,
    pub bits: u32,
    pub records: u32,
    pub packs: u32,
    /// Версия нормализации `native` (0 — индекса нет, SIG-0).
    pub norm_ver: u32,
}

impl SegmentMeta {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.family.write(&mut w);
        w.str(&self.arch);
        w.str(&self.endian);
        w.var(u64::from(self.bits));
        w.var(u64::from(self.records));
        w.var(u64::from(self.packs));
        w.var(u64::from(self.norm_ver));
        w.buf
    }

    pub(crate) fn decode(b: &[u8]) -> Result<Self, Truncated> {
        let mut r = Reader::new(b);
        Ok(Self {
            family: Family::from_code(r.u8()?)?,
            arch: r.str()?,
            endian: r.str()?,
            bits: r.var32()?,
            records: r.var32()?,
            packs: r.var32()?,
            norm_ver: r.var32()?,
        })
    }
}

/// Пакет, из которого пришли записи (провенанс совпадения).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackInfo {
    pub id: String,
    pub family: Family,
    pub arch: String,
    pub bits: u32,
    pub endian: String,
    pub os: String,
    pub binfmt: String,
    pub library: String,
    pub library_version: Option<String>,
    /// SPDX-выражение лицензии.
    pub license: String,
    pub redistributable: bool,
    /// `built` / `extracted` / `imported` (`user` — SIG-1).
    pub provenance: String,
    pub priority: u32,
    pub records: u64,
    /// sha256 распакованного JSONL записей (как в манифесте пакета).
    pub sha256: String,
}

impl PackInfo {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.str(&self.id);
        self.family.write(&mut w);
        w.str(&self.arch);
        w.var(u64::from(self.bits));
        w.str(&self.endian);
        w.str(&self.os);
        w.str(&self.binfmt);
        w.str(&self.library);
        w.opt_str(self.library_version.as_deref());
        w.str(&self.license);
        w.u8(u8::from(self.redistributable));
        w.str(&self.provenance);
        w.var(u64::from(self.priority));
        w.var(self.records);
        w.str(&self.sha256);
        w.buf
    }

    pub(crate) fn decode(b: &[u8]) -> Result<Self, Truncated> {
        let mut r = Reader::new(b);
        Ok(Self {
            id: r.str()?,
            family: Family::from_code(r.u8()?)?,
            arch: r.str()?,
            bits: r.var32()?,
            endian: r.str()?,
            os: r.str()?,
            binfmt: r.str()?,
            library: r.str()?,
            library_version: r.opt_str()?,
            license: r.str()?,
            redistributable: r.bool()?,
            provenance: r.str()?,
            priority: r.var32()?,
            records: r.var()?,
            sha256: r.str()?,
        })
    }
}

/// Блок записей: число `n`, `n` начал записей (u32 от начала тел) и тела —
/// одна запись читается без разбора соседних.
pub(crate) fn encode_block(starts: &[u32], bodies: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + starts.len() * 4 + bodies.len());
    out.extend_from_slice(&(starts.len() as u32).to_le_bytes());
    for s in starts {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out.extend_from_slice(bodies);
    out
}

/// Блок записей, разобранный до начал.
pub(crate) struct Block<'a> {
    starts: Vec<usize>,
    bodies: &'a [u8],
}

impl<'a> Block<'a> {
    pub(crate) fn parse(b: &'a [u8]) -> Result<Self, Truncated> {
        let (n, rest) = b.split_first_chunk::<4>().ok_or(Truncated)?;
        let n = u32::from_le_bytes(*n) as usize;
        if n == 0 || n > RECORDS_PER_BLOCK as usize || rest.len() < n * 4 {
            return Err(Truncated);
        }
        let (head, bodies) = rest.split_at(n * 4);
        let starts: Vec<usize> =
            head.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c) as usize).collect();
        if starts[0] != 0
            || starts.windows(2).any(|w| w[0] >= w[1])
            || starts[n - 1] >= bodies.len()
        {
            return Err(Truncated);
        }
        Ok(Self { starts, bodies })
    }

    pub(crate) fn len(&self) -> usize {
        self.starts.len()
    }

    /// Байты записи `i` (до начала следующей).
    pub(crate) fn get(&self, i: usize) -> Option<&'a [u8]> {
        let from = *self.starts.get(i)?;
        let to = self.starts.get(i + 1).copied().unwrap_or(self.bodies.len());
        Some(&self.bodies[from..to])
    }
}

/// Блок пар индекса: число и пары по 12 байт.
pub(crate) fn encode_pairs(pairs: &[(u64, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + pairs.len() * 12);
    out.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
    for &(h, o) in pairs {
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(&o.to_le_bytes());
    }
    out
}

/// Пары блока с хэшем `h` (блок отсортирован).
pub(crate) fn pairs_of(block: &[u8], h: u64) -> Result<Vec<u32>, Truncated> {
    let (n, rest) = block.split_first_chunk::<4>().ok_or(Truncated)?;
    let n = u32::from_le_bytes(*n) as usize;
    if rest.len() != n.checked_mul(12).ok_or(Truncated)? {
        return Err(Truncated);
    }
    let at = |i: usize| {
        let b = &rest[i * 12..i * 12 + 12];
        let (hash, ord) = b.split_at(8);
        (
            u64::from_le_bytes(hash.try_into().expect("8 bytes")),
            u32::from_le_bytes(ord.try_into().expect("4 bytes")),
        )
    };
    let first = {
        let (mut lo, mut hi) = (0, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if at(mid).0 < h { lo = mid + 1 } else { hi = mid }
        }
        lo
    };
    Ok((first..n).map(at).take_while(|p| p.0 == h).map(|p| p.1).collect())
}

/// Блок множества ключей: ключи по 8 байт.
pub(crate) fn encode_set(keys: &[u64]) -> Vec<u8> {
    keys.iter().flat_map(|k| k.to_le_bytes()).collect()
}

pub(crate) fn set_has(block: &[u8], k: u64) -> Result<bool, Truncated> {
    let (keys, rest) = block.as_chunks::<8>();
    if !rest.is_empty() {
        return Err(Truncated);
    }
    Ok(keys.binary_search_by_key(&k, |b| u64::from_le_bytes(*b)).is_ok())
}

/// Все пары блока (проверка базы).
pub(crate) fn all_pairs(block: &[u8]) -> Result<Vec<(u64, u32)>, Truncated> {
    let (n, rest) = block.split_first_chunk::<4>().ok_or(Truncated)?;
    let (pairs, tail) = rest.as_chunks::<12>();
    if !tail.is_empty() || pairs.len() != u32::from_le_bytes(*n) as usize {
        return Err(Truncated);
    }
    Ok(pairs
        .iter()
        .map(|p| {
            let (h, o) = p.split_at(8);
            (
                u64::from_le_bytes(h.try_into().expect("8 bytes")),
                u32::from_le_bytes(o.try_into().expect("4 bytes")),
            )
        })
        .collect())
}

/// Ключи всего множества (уплотнение).
pub(crate) fn set_keys(block: &[u8]) -> Result<Vec<u64>, Truncated> {
    let (keys, rest) = block.as_chunks::<8>();
    if !rest.is_empty() {
        return Err(Truncated);
    }
    Ok(keys.iter().map(|b| u64::from_le_bytes(*b)).collect())
}

/// Разрезать отсортированное на блоки по `per`, не деля серию с
/// одинаковыми старшими 56 битами.
pub(crate) fn blocks<T>(sorted: &[T], per: usize, hash: impl Fn(&T) -> u64) -> Vec<&[T]> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < sorted.len() {
        let mut end = (start + per).min(sorted.len());
        while end < sorted.len() && hash(&sorted[end]) >> 8 == hash(&sorted[end - 1]) >> 8 {
            end += 1;
        }
        out.push(&sorted[start..end]);
        start = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_of_equal_fences_stays_in_one_block() {
        let v: Vec<u64> =
            (0..10).map(|i| if (3..7).contains(&i) { 0x500 + i } else { i << 9 }).collect();
        let mut v = v;
        v.sort_unstable();
        let b = blocks(&v, 2, |&h| h);
        for w in b.windows(2) {
            assert!(w[0].last().unwrap() >> 8 < w[1][0] >> 8);
        }
        assert_eq!(b.iter().map(|x| x.len()).sum::<usize>(), 10);
    }

    #[test]
    fn pairs_answer_every_ordinal_of_a_hash() {
        let p = [(1, 9), (5, 1), (5, 2), (7, 3)];
        let b = encode_pairs(&p);
        assert_eq!(pairs_of(&b, 5), Ok(vec![1, 2]));
        assert_eq!(pairs_of(&b, 6), Ok(vec![]));
        assert_eq!(pairs_of(&b, 1), Ok(vec![9]));
        assert!(pairs_of(&b[..b.len() - 1], 5).is_err());
        let s = encode_set(&[2, 4, 8]);
        assert_eq!((set_has(&s, 4), set_has(&s, 5)), (Ok(true), Ok(false)));
    }
}
