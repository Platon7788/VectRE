//! Сегмент наружу (SIG-0): потоковая запись большого сегмента и чтение с
//! поиском «пол» — для `.vsig` базы сигнатур, тот же формат `VSEG`.
//!
//! [`SegmentWriter`] не держит значения в памяти: они уходят во временный
//! файл значений по мере [`SegmentWriter::push`], в памяти — 32 байта
//! индекса на запись; [`SegmentWriter::finish`] пишет заголовок и индекс,
//! дописывает значения, `sync_all`, `rename`. Ключи — строго по
//! возрастанию (иначе ошибка), поэтому сортировать нечего.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use super::{ENTRY, Entry, HEADER, Header, MAGIC, MAX_ENTRIES, OpenFailure, Segment, Stored, Tag};
use super::{FORMAT, xxh};

/// Почему сегмент не открылся или значение не прочиталось.
#[derive(Debug, thiserror::Error)]
pub enum SegmentError {
    #[error("segment i/o: {0}")]
    Io(#[from] io::Error),
    /// Заголовок, индекс или значение не сходятся с суммой.
    #[error("corrupt segment: {0}")]
    Corrupt(&'static str),
}

impl From<OpenFailure> for SegmentError {
    fn from(e: OpenFailure) -> Self {
        match e {
            OpenFailure::Io(e) => Self::Io(e),
            OpenFailure::Corrupt(why) => Self::Corrupt(why),
        }
    }
}

/// Открытый сегмент: заголовок и индекс в памяти, значения — чтением.
#[derive(Debug)]
pub struct SegmentFile(Segment);

impl SegmentFile {
    /// Открыть и проверить заголовок и индекс.
    ///
    /// # Errors
    /// Ввод-вывод или порча заголовка/индекса.
    pub fn open(path: &Path) -> Result<Self, SegmentError> {
        Ok(Self(Segment::open(path)?))
    }

    #[must_use]
    pub fn header(&self) -> Header {
        self.0.header
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// Записей в индексе.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.entries.is_empty()
    }

    /// Значение по точному ключу.
    ///
    /// # Errors
    /// Ввод-вывод или порча значения.
    pub fn get(&self, key: u64) -> Result<Option<Vec<u8>>, SegmentError> {
        self.0.find(key).map(|e| self.read(e)).transpose()
    }

    /// Наибольший ключ ≤ `key` в пределах `lo..=key` и его значение.
    ///
    /// # Errors
    /// Ввод-вывод или порча значения.
    pub fn floor(&self, lo: u64, key: u64) -> Result<Option<(u64, Vec<u8>)>, SegmentError> {
        let i = self.0.entries.partition_point(|e| e.key <= key);
        let Some(e) = i.checked_sub(1).map(|i| &self.0.entries[i]) else { return Ok(None) };
        if e.key < lo {
            return Ok(None);
        }
        Ok(Some((e.key, self.read(e)?)))
    }

    /// Ключи в `range` по возрастанию.
    pub fn keys_in(&self, range: std::ops::RangeInclusive<u64>) -> impl Iterator<Item = u64> + '_ {
        let from = self.0.entries.partition_point(|e| e.key < *range.start());
        self.0.entries[from..].iter().map(|e| e.key).take_while(move |k| *k <= *range.end())
    }

    fn read(&self, e: &Entry) -> Result<Vec<u8>, SegmentError> {
        self.0.value(e).map_err(|e| match e {
            Some(io) => SegmentError::Io(io),
            None => SegmentError::Corrupt("value sum"),
        })
    }
}

/// Потоковая запись сегмента.
#[derive(Debug)]
pub struct SegmentWriter {
    path: PathBuf,
    values_path: PathBuf,
    values: io::BufWriter<File>,
    tag: Tag,
    version: u32,
    entries: Vec<Entry>,
    rel: u64,
}

impl SegmentWriter {
    /// Начать сегмент `path` (временные файлы — рядом, `create_new`).
    ///
    /// # Errors
    /// Временный файл не создаётся (в том числе уже есть).
    pub fn new(path: &Path, tag: Tag, version: u32) -> io::Result<Self> {
        let values_path = path.with_extension("values.tmp");
        let f = std::fs::OpenOptions::new().write(true).create_new(true).open(&values_path)?;
        Ok(Self {
            path: path.to_path_buf(),
            values_path,
            values: io::BufWriter::with_capacity(1 << 20, f),
            tag,
            version,
            entries: Vec::new(),
            rel: 0,
        })
    }

    /// Последний записанный ключ.
    #[must_use]
    pub fn last_key(&self) -> Option<u64> {
        self.entries.last().map(|e| e.key)
    }

    /// Добавить значение `raw` под ключом `key` (строго больше прежних).
    ///
    /// # Errors
    /// Ключ не по возрастанию, значение пустое или длиннее предела,
    /// записей больше предела, ввод-вывод.
    pub fn push(&mut self, key: u64, raw: &[u8]) -> io::Result<()> {
        if self.last_key().is_some_and(|k| k >= key) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "segment keys must ascend"));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(io::Error::other("too many entries for one segment"));
        }
        let Some(v) = Stored::of(raw) else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty or oversized value"));
        };
        self.values.write_all(&v.bytes)?;
        let len = u32::try_from(v.len()).map_err(io::Error::other)?;
        self.entries.push(Entry {
            key,
            offset: self.rel,
            len,
            raw_len: v.raw_len,
            sum: xxh(&v.bytes),
        });
        self.rel += u64::from(len);
        Ok(())
    }

    /// Дописать и опубликовать сегмент с эпохой `epoch`; ответ — размер
    /// файла.
    ///
    /// # Errors
    /// Ввод-вывод (временные файлы удаляются).
    pub fn finish(self, epoch: [u8; 32]) -> io::Result<u64> {
        let Self { path, values_path, values, tag, version, entries, rel } = self;
        let out = (|| -> io::Result<u64> {
            values.into_inner().map_err(io::IntoInnerError::into_error)?.sync_all()?;
            let count = entries.len();
            let base = (HEADER + count * ENTRY) as u64;
            let mut index = Vec::with_capacity(count * ENTRY);
            for e in &entries {
                index.extend_from_slice(&e.key.to_le_bytes());
                index.extend_from_slice(&(base + e.offset).to_le_bytes());
                index.extend_from_slice(&e.len.to_le_bytes());
                index.extend_from_slice(&e.raw_len.to_le_bytes());
                index.extend_from_slice(&e.sum.to_le_bytes());
            }
            let mut header = Vec::with_capacity(HEADER);
            header.extend_from_slice(MAGIC);
            header.extend_from_slice(&FORMAT.to_le_bytes());
            header.extend_from_slice(&0u16.to_le_bytes());
            header.extend_from_slice(&tag);
            header.extend_from_slice(&version.to_le_bytes());
            header.extend_from_slice(&(count as u32).to_le_bytes());
            header.extend_from_slice(&epoch);
            header.extend_from_slice(&0u64.to_le_bytes());
            header.extend_from_slice(&xxh(&index).to_le_bytes());
            let sum = xxh(&header);
            header.extend_from_slice(&sum.to_le_bytes());
            let tmp = path.with_extension("tmp");
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            let written = (|| -> io::Result<()> {
                f.write_all(&header)?;
                f.write_all(&index)?;
                io::copy(&mut File::open(&values_path)?, &mut f)?;
                f.sync_all()
            })();
            drop(f);
            if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, &path)) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
            Ok(base + rel)
        })();
        let _ = std::fs::remove_file(&values_path);
        out
    }

    /// Бросить запись (временные файлы удаляются).
    pub fn abandon(self) {
        drop(self.values);
        let _ = std::fs::remove_file(&self.values_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segment::tests::scratch;
    use crate::tag;

    #[test]
    fn a_streamed_segment_reads_back_and_answers_floor() {
        let dir = scratch("stream");
        let path = dir.join("x.vsig");
        let mut w = SegmentWriter::new(&path, tag("VSIG"), 2).unwrap();
        for k in [5u64, 10, 20] {
            w.push(k, &vec![k as u8; 100 + k as usize]).unwrap();
        }
        assert!(w.push(20, b"again").is_err());
        let size = w.finish([3; 32]).unwrap();
        assert_eq!(size, std::fs::metadata(&path).unwrap().len());
        assert!(!path.with_extension("values.tmp").exists());
        let s = SegmentFile::open(&path).unwrap();
        assert_eq!((s.header().version, s.header().epoch, s.len()), (2, [3; 32], 3));
        assert_eq!(s.get(10).unwrap(), Some(vec![10u8; 110]));
        assert_eq!(s.get(11).unwrap(), None);
        assert_eq!(s.floor(0, 19).unwrap().map(|(k, _)| k), Some(10));
        assert_eq!(s.floor(11, 19).unwrap(), None);
        assert_eq!(s.floor(0, 4).unwrap(), None);
        assert_eq!(s.floor(0, u64::MAX).unwrap().map(|(k, _)| k), Some(20));
        assert_eq!(s.keys_in(6..=20).collect::<Vec<_>>(), [10, 20]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_flipped_value_byte_is_corrupt_not_a_value() {
        let dir = scratch("stream-flip");
        let path = dir.join("x.vsig");
        let mut w = SegmentWriter::new(&path, tag("VSIG"), 1).unwrap();
        w.push(1, b"value one").unwrap();
        w.finish([0; 32]).unwrap();
        let mut b = std::fs::read(&path).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        std::fs::write(&path, &b).unwrap();
        let s = SegmentFile::open(&path).unwrap();
        assert!(matches!(s.get(1), Err(SegmentError::Corrupt(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
