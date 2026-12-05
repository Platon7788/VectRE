//! Сегмент — неизменяемый файл значений одного продукта одной эпохи.
//!
//! Раскладка (little endian), 80 байт заголовка:
//!
//! | смещение | поле |
//! |---|---|
//! | 0 | `"VSEG"` |
//! | 4 | формат `u16` = [`FORMAT`] |
//! | 6 | флаги `u16` (0) |
//! | 8 | тег продукта `[u8; 8]` |
//! | 16 | версия продукта `u32` |
//! | 20 | записей `u32` |
//! | 24 | эпоха `[u8; 32]` |
//! | 56 | цена пересчёта значений сегмента, мс `u64` |
//! | 64 | xxh3-64 индекса |
//! | 72 | xxh3-64 байт 0..72 |
//!
//! Индекс — записи по 32 байта `{ключ u64, смещение u64, длина u32, длина
//! до сжатия u32 (0 — не сжато), xxh3-64 хранимых байт}`, ключи строго по
//! возрастанию; за ним — значения. Сумма заголовка с индексом и сумма
//! каждого значения вместе покрывают весь файл: порча любого байта — отказ
//! чтения (промах), не ложный ответ.
//!
//! Файл пишется во временный рядом, `sync_all`, затем `rename` — читатель
//! недописанного не видит. После `rename` файл не меняется никогда.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::Path;

use twox_hash::XxHash3_64;
use vect_perf::recorded_path::open_own;

mod stream;
pub use stream::{SegmentError, SegmentFile, SegmentWriter};

/// Тег продукта: ASCII, дополненный нулями.
pub type Tag = [u8; 8];

/// Версия формата сегмента.
pub const FORMAT: u16 = 1;
const MAGIC: &[u8; 4] = b"VSEG";
pub(crate) const HEADER: usize = 80;
const ENTRY: usize = 32;
/// Записей в сегменте не больше: индекс в 512 МиБ — уже не кэш, а порча.
const MAX_ENTRIES: usize = 1 << 24;
/// Значение до сжатия не больше 256 МиБ (порча длины не выделит больше).
pub const MAX_VALUE: usize = 256 << 20;
/// Значения короче не сжимаются: lz4 на них только тратит время.
const COMPRESS_FROM: usize = 64;

/// Тег из строки: до 8 байт ASCII.
#[must_use]
pub const fn tag(name: &str) -> Tag {
    let b = name.as_bytes();
    assert!(b.len() <= 8 && !b.is_empty(), "a tag is 1..=8 ASCII bytes");
    let mut t = [0u8; 8];
    let mut i = 0;
    while i < b.len() {
        assert!(b[i].is_ascii_alphanumeric() || b[i] == b'_', "a tag is [A-Za-z0-9_]");
        t[i] = b[i];
        i += 1;
    }
    t
}

/// Тег строкой (имя файла сегмента, журнал).
#[must_use]
pub fn tag_name(t: &Tag) -> String {
    t.iter().take_while(|&&b| b != 0).map(|&b| char::from(b)).collect()
}

fn xxh(bytes: &[u8]) -> u64 {
    XxHash3_64::oneshot(bytes)
}

/// Значение, готовое к записи: хранимые байты (сжатые или нет) и длина до
/// сжатия (0 — не сжато).
#[derive(Debug, Clone)]
pub(crate) struct Stored {
    pub(crate) bytes: Vec<u8>,
    pub(crate) raw_len: u32,
}

impl Stored {
    /// Сжать `raw`, если выгодно. `None` — значение длиннее [`MAX_VALUE`].
    pub(crate) fn of(raw: &[u8]) -> Option<Self> {
        if raw.len() > MAX_VALUE || raw.is_empty() {
            return None;
        }
        if raw.len() >= COMPRESS_FROM {
            let packed = lz4_flex::block::compress(raw);
            if packed.len() < raw.len() {
                return Some(Self { bytes: packed, raw_len: u32::try_from(raw.len()).ok()? });
            }
        }
        Some(Self { bytes: raw.to_vec(), raw_len: 0 })
    }

    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }
}

/// Что сегмент о себе говорит (заголовок).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub tag: Tag,
    pub version: u32,
    pub count: u32,
    pub epoch: [u8; 32],
    pub cost_ms: u64,
}

/// Запись индекса.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) key: u64,
    offset: u64,
    len: u32,
    raw_len: u32,
    sum: u64,
}

/// Записать сегмент `path` атомарно: значения `values` (ключи без повторов,
/// любой порядок — сортируются здесь; при повторе берётся первое).
pub(crate) fn write(path: &Path, head: Header, values: &mut Vec<(u64, Stored)>) -> io::Result<u64> {
    values.sort_by_key(|(k, _)| *k);
    values.dedup_by_key(|(k, _)| *k);
    let count = values.len();
    if count > MAX_ENTRIES {
        return Err(io::Error::other("too many entries for one segment"));
    }
    let mut index = Vec::with_capacity(count * ENTRY);
    let mut offset = (HEADER + count * ENTRY) as u64;
    for (key, v) in values.iter() {
        index.extend_from_slice(&key.to_le_bytes());
        index.extend_from_slice(&offset.to_le_bytes());
        index.extend_from_slice(&(v.len() as u32).to_le_bytes());
        index.extend_from_slice(&v.raw_len.to_le_bytes());
        index.extend_from_slice(&xxh(&v.bytes).to_le_bytes());
        offset += v.len() as u64;
    }
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&FORMAT.to_le_bytes());
    header.extend_from_slice(&0u16.to_le_bytes());
    header.extend_from_slice(&head.tag);
    header.extend_from_slice(&head.version.to_le_bytes());
    header.extend_from_slice(&(count as u32).to_le_bytes());
    header.extend_from_slice(&head.epoch);
    header.extend_from_slice(&head.cost_ms.to_le_bytes());
    header.extend_from_slice(&xxh(&index).to_le_bytes());
    let sum = xxh(&header);
    header.extend_from_slice(&sum.to_le_bytes());
    debug_assert_eq!(header.len(), HEADER);

    let tmp = path.with_extension("tmp");
    let written = (|| -> io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let mut w = io::BufWriter::with_capacity(1 << 20, &mut f);
        w.write_all(&header)?;
        w.write_all(&index)?;
        for (_, v) in values.iter() {
            w.write_all(&v.bytes)?;
        }
        w.flush()?;
        drop(w);
        f.sync_all()
    })();
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(offset)
}

/// Открытый сегмент: заголовок и индекс в памяти, файл — для значений.
#[derive(Debug)]
pub(crate) struct Segment {
    file: File,
    pub(crate) path: std::path::PathBuf,
    pub(crate) header: Header,
    entries: Vec<Entry>,
}

/// Почему сегмент не открылся.
#[derive(Debug)]
pub(crate) enum OpenFailure {
    Io(io::Error),
    /// Заголовок или индекс не сходится — файл в карантин.
    Corrupt(&'static str),
}

impl From<io::Error> for OpenFailure {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

#[cfg(windows)]
fn read_exact_at(f: &File, mut buf: &mut [u8], mut at: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt as _;
    while !buf.is_empty() {
        match f.seek_read(buf, at) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = &mut buf[n..];
                at += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_exact_at(f: &File, buf: &mut [u8], at: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    f.read_exact_at(buf, at)
}

/// Только заголовок (вытеснение суммирует цену и размер эпох).
pub(crate) fn read_header(path: &Path) -> Result<(Header, u64), OpenFailure> {
    let f = open_own(path, std::fs::OpenOptions::new().read(true))?;
    let len = f.metadata()?.len();
    let (h, _) = parse_header(&f, len)?;
    Ok((h, len))
}

fn parse_header(f: &File, len: u64) -> Result<(Header, u64), OpenFailure> {
    if len < HEADER as u64 {
        return Err(OpenFailure::Corrupt("shorter than a header"));
    }
    let mut b = [0u8; HEADER];
    read_exact_at(f, &mut b, 0)?;
    if &b[0..4] != MAGIC {
        return Err(OpenFailure::Corrupt("no VSEG magic"));
    }
    if u64_at(&b, 72) != xxh(&b[..72]) {
        return Err(OpenFailure::Corrupt("header sum"));
    }
    if u16_at(&b, 4) != FORMAT {
        return Err(OpenFailure::Corrupt("another format"));
    }
    let header = Header {
        tag: b[8..16].try_into().expect("8 bytes"),
        version: u32_at(&b, 16),
        count: u32_at(&b, 20),
        epoch: b[24..56].try_into().expect("32 bytes"),
        cost_ms: u64_at(&b, 56),
    };
    Ok((header, u64_at(&b, 64)))
}

impl Segment {
    /// Открыть и проверить заголовок и индекс (значения — при чтении).
    pub(crate) fn open(path: &Path) -> Result<Self, OpenFailure> {
        let file = open_own(path, std::fs::OpenOptions::new().read(true))?;
        let len = file.metadata()?.len();
        let (header, index_sum) = parse_header(&file, len)?;
        let count = header.count as usize;
        if count > MAX_ENTRIES {
            return Err(OpenFailure::Corrupt("entry count"));
        }
        let index_len = count * ENTRY;
        let values_from = (HEADER + index_len) as u64;
        if values_from > len {
            return Err(OpenFailure::Corrupt("index past the end"));
        }
        let mut index = vec![0u8; index_len];
        read_exact_at(&file, &mut index, HEADER as u64)?;
        if xxh(&index) != index_sum {
            return Err(OpenFailure::Corrupt("index sum"));
        }
        let mut entries = Vec::with_capacity(count);
        let mut last: Option<u64> = None;
        for e in index.as_chunks::<ENTRY>().0 {
            let entry = Entry {
                key: u64_at(e, 0),
                offset: u64_at(e, 8),
                len: u32_at(e, 16),
                raw_len: u32_at(e, 20),
                sum: u64_at(e, 24),
            };
            let end = entry.offset.checked_add(u64::from(entry.len));
            if last.is_some_and(|k| k >= entry.key)
                || entry.offset < values_from
                || end.is_none_or(|end| end > len)
                || entry.len == 0
                || entry.raw_len as usize > MAX_VALUE
            {
                return Err(OpenFailure::Corrupt("index entry"));
            }
            last = Some(entry.key);
            entries.push(entry);
        }
        Ok(Self { file, path: path.to_path_buf(), header, entries })
    }

    pub(crate) fn find(&self, key: u64) -> Option<&Entry> {
        self.entries.binary_search_by_key(&key, |e| e.key).ok().map(|i| &self.entries[i])
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = u64> + '_ {
        self.entries.iter().map(|e| e.key)
    }

    /// Значение записи `e`, распакованное. `Err(None)` — порча (сумма,
    /// распаковка); `Err(Some)` — ввод-вывод.
    pub(crate) fn value(&self, e: &Entry) -> Result<Vec<u8>, Option<io::Error>> {
        let stored = self.stored(e)?;
        if e.raw_len == 0 {
            return Ok(stored.bytes);
        }
        lz4_flex::block::decompress(&stored.bytes, e.raw_len as usize)
            .ok()
            .filter(|v| v.len() == e.raw_len as usize)
            .ok_or(None)
    }

    /// Хранимые байты записи `e` как есть (уплотнение переносит их, не
    /// распаковывая) — после сверки суммы.
    pub(crate) fn stored(&self, e: &Entry) -> Result<Stored, Option<io::Error>> {
        let mut bytes = vec![0u8; e.len as usize];
        read_exact_at(&self.file, &mut bytes, e.offset).map_err(Some)?;
        if xxh(&bytes) != e.sum {
            return Err(None);
        }
        Ok(Stored { bytes, raw_len: e.raw_len })
    }
}

#[cfg(test)]
mod tests;
