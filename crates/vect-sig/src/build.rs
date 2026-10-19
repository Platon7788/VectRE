//! Сборка одного сегмента `.vsig` (одна цель и семейство): пакеты, записи
//! потоком в блоки, индексы — в памяти (12 байт на пару) до
//! [`Builder::finish`], где ложатся по таблицам в порядке ключей.

use std::io;
use std::path::Path;

use sha2::{Digest as _, Sha256};
use twox_hash::XxHash3_64;
use vect_cas::SegmentWriter;

use crate::codec::Writer;
use crate::pack::PackRelations;
use crate::record::{Body, Family, Record};
use crate::table::{
    self, PAIRS_PER_BLOCK, PackInfo, RECORD_FORMAT, RECORDS_PER_BLOCK, SegmentMeta, T_FID_FULL,
    T_FID_SPECIFIC, T_META, T_NAME, T_RECORDS, T_REL_INFERIOR, T_REL_SUPERIOR,
};

/// Тег сегмента базы сигнатур в заголовке `VSEG`.
pub const TAG: vect_cas::Tag = vect_cas::tag("VSIG");

/// Хэш имени для индекса имени: xxh3-64 байт mangled имени.
#[must_use]
pub fn name_hash(name: &str) -> u64 {
    XxHash3_64::oneshot(name.as_bytes())
}

/// Сегмент в сборке.
#[derive(Debug)]
pub(crate) struct Builder {
    family: Family,
    arch: String,
    endian: String,
    bits: u32,
    out: SegmentWriter,
    packs: Vec<PackInfo>,
    block: Writer,
    /// Начало каждой записи блока в `block`.
    starts: Vec<u32>,
    in_block: u32,
    records: u32,
    full: Vec<(u64, u32)>,
    specific: Vec<(u64, u32)>,
    names: Vec<(u64, u32)>,
    superior: Vec<u64>,
    inferior: Vec<u64>,
}

/// Готовый сегмент.
#[derive(Debug, Clone)]
pub(crate) struct Built {
    pub(crate) meta: SegmentMeta,
    pub(crate) packs: Vec<PackInfo>,
    pub(crate) epoch: [u8; 32],
    pub(crate) bytes: u64,
}

impl Builder {
    pub(crate) fn new(
        path: &Path,
        family: Family,
        arch: &str,
        endian: &str,
        bits: u32,
    ) -> io::Result<Self> {
        Ok(Self {
            family,
            arch: arch.to_owned(),
            endian: endian.to_owned(),
            bits,
            out: SegmentWriter::new(path, TAG, RECORD_FORMAT)?,
            packs: Vec::new(),
            block: Writer::default(),
            starts: Vec::new(),
            in_block: 0,
            records: 0,
            full: Vec::new(),
            specific: Vec::new(),
            names: Vec::new(),
            superior: Vec::new(),
            inferior: Vec::new(),
        })
    }

    /// Номер, под которым записи пакета `info` войдут в сегмент.
    pub(crate) fn add_pack(&mut self, info: PackInfo) -> u32 {
        self.packs.push(info);
        (self.packs.len() - 1) as u32
    }

    /// Добавить запись (её `pack` — номер из [`Builder::add_pack`]).
    pub(crate) fn push(&mut self, rec: &Record) -> io::Result<()> {
        if rec.body.family() != self.family || rec.pack as usize >= self.packs.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "record of another segment"));
        }
        let ord = self.records;
        self.records = ord.checked_add(1).ok_or_else(|| io::Error::other("too many records"))?;
        self.starts.push(u32::try_from(self.block.buf.len()).map_err(io::Error::other)?);
        rec.write(&mut self.block);
        for n in rec.names() {
            self.names.push((name_hash(n), ord));
        }
        if let Body::GhidraFid { full_hash, specific_hash, .. } = &rec.body {
            self.full.push((*full_hash, ord));
            self.specific.push((*specific_hash, ord));
        }
        self.in_block += 1;
        if self.in_block == RECORDS_PER_BLOCK {
            self.flush_block()?;
        }
        Ok(())
    }

    pub(crate) fn add_relations(&mut self, r: &PackRelations) {
        self.superior.extend_from_slice(&r.superior);
        self.inferior.extend_from_slice(&r.inferior);
    }

    fn flush_block(&mut self) -> io::Result<()> {
        if self.in_block == 0 {
            return Ok(());
        }
        let n = u64::from((self.records - 1) / RECORDS_PER_BLOCK);
        let value = table::encode_block(&self.starts, &self.block.buf);
        self.out.push(table::key(T_RECORDS, n), &value)?;
        self.block.buf.clear();
        self.starts.clear();
        self.in_block = 0;
        Ok(())
    }

    fn pairs(out: &mut SegmentWriter, t: u8, mut v: Vec<(u64, u32)>) -> io::Result<()> {
        v.sort_unstable();
        v.dedup();
        for b in table::blocks(&v, PAIRS_PER_BLOCK, |p| p.0) {
            out.push(table::fence(t, b[0].0), &table::encode_pairs(b))?;
        }
        Ok(())
    }

    fn set(out: &mut SegmentWriter, t: u8, mut v: Vec<u64>) -> io::Result<()> {
        v.sort_unstable();
        v.dedup();
        for b in table::blocks(&v, PAIRS_PER_BLOCK, |&k| k) {
            out.push(table::fence(t, b[0]), &table::encode_set(b))?;
        }
        Ok(())
    }

    /// Дописать таблицы и опубликовать сегмент. Пустой — не пишется
    /// (`None`, временные файлы удалены).
    pub(crate) fn finish(mut self) -> io::Result<Option<Built>> {
        if self.records == 0 {
            self.out.abandon();
            return Ok(None);
        }
        self.flush_block()?;
        let mut out = self.out;
        Self::pairs(&mut out, T_FID_FULL, std::mem::take(&mut self.full))?;
        Self::pairs(&mut out, T_FID_SPECIFIC, std::mem::take(&mut self.specific))?;
        Self::pairs(&mut out, T_NAME, std::mem::take(&mut self.names))?;
        Self::set(&mut out, T_REL_SUPERIOR, std::mem::take(&mut self.superior))?;
        Self::set(&mut out, T_REL_INFERIOR, std::mem::take(&mut self.inferior))?;
        let meta = SegmentMeta {
            family: self.family,
            arch: self.arch,
            endian: self.endian,
            bits: self.bits,
            records: self.records,
            packs: self.packs.len() as u32,
            norm_ver: 0,
        };
        out.push(table::key(T_META, 0), &meta.encode())?;
        let mut sha = Sha256::new();
        sha.update(b"vsig-epoch/1\0");
        sha.update(meta.encode());
        for (i, p) in self.packs.iter().enumerate() {
            out.push(table::key(T_META, 1 + i as u64), &p.encode())?;
            sha.update(p.id.as_bytes());
            sha.update([0]);
            sha.update(p.sha256.as_bytes());
            sha.update([0]);
        }
        let epoch: [u8; 32] = sha.finalize().into();
        let bytes = out.finish(epoch)?;
        Ok(Some(Built { meta, packs: self.packs, epoch, bytes }))
    }
}
