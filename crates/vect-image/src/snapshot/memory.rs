//! Адресное пространство папки дампа: куски файлов по адресам, байты
//! читаются по требованию, окнами [`CHUNK`] байт.
//!
//! Это шов до двери rdex (просьба R37 — `docs/handoff/2026-09-23-remu64-requests.md`):
//! rdex отображает минидамп в память (mmap), а `vect-image` без `unsafe` так
//! не может. Здесь — то же «по требованию» без отображения: окно файла
//! читается при первом обращении к нему и живёт, пока жив образ. Открытие
//! не читает ничего, кроме заголовков модулей; память растёт с тем, что
//! прочитал анализ (замер — `tests/snapshot_measure.rs`).
//!
//! Кусок — непрерывный диапазон одного файла с одними правами; между
//! кусками ничего нет (`Stretch::Absent`): регион, которого дампер не
//! записал, дыра v2 и хвост короткого файла не выдумываются нулями.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use rdex::facts::{MemoryRegionRef, MemoryTrait, Permission, Stretch};
use remu64::memory::MemoryRegionMut;
use remu64::{AccessKind, EmulatorError};

/// Окно чтения: 256 КиБ (64 страницы). Меньше — больше открытий файла на
/// анализ модуля; больше — больше лишних байт на чтение заголовка или IAT.
pub(crate) const CHUNK: u64 = 256 << 10;

/// Окно куска: прочитанные байты, `None` — не прочиталось.
type Window = OnceLock<Option<Box<[u8]>>>;

/// Непрерывный кусок одного файла по адресу.
#[derive(Debug)]
pub(crate) struct Piece {
    pub start: u64,
    pub len: u64,
    pub file: PathBuf,
    /// Смещение первого байта куска в файле.
    pub offset: u64,
    pub perms: Permission,
    /// Окна по [`CHUNK`]; `None` внутри — окно не прочиталось (файл
    /// исчез или укоротился после открытия): его байтов нет.
    chunks: Box<[Window]>,
}

impl Piece {
    pub(crate) fn new(start: u64, len: u64, file: PathBuf, offset: u64, perms: Permission) -> Self {
        let n = usize::try_from(len.div_ceil(CHUNK)).unwrap_or(0);
        Self { start, len, file, offset, perms, chunks: (0..n).map(|_| OnceLock::new()).collect() }
    }

    pub(crate) fn end(&self) -> u64 {
        self.start + self.len
    }

    /// Окно `i` куска: прочитать при первом обращении.
    fn chunk(&self, i: usize, read: &AtomicU64) -> Option<&[u8]> {
        self.chunks
            .get(i)?
            .get_or_init(|| {
                let at = (i as u64) * CHUNK;
                let n = usize::try_from(CHUNK.min(self.len - at)).ok()?;
                let mut buf = vec![0u8; n];
                let mut f = File::open(&self.file).ok()?;
                f.seek(SeekFrom::Start(self.offset + at)).ok()?;
                f.read_exact(&mut buf).ok()?;
                read.fetch_add(n as u64, Ordering::Relaxed);
                Some(buf.into_boxed_slice())
            })
            .as_deref()
    }
}

/// Память папки: куски по возрастанию, не пересекаются (это обеспечивает
/// [`super::plan`]).
#[derive(Debug)]
pub(crate) struct SnapshotMemory {
    pieces: Vec<Piece>,
    starts: Vec<u64>,
    /// Сколько байт прочитано в окна — замер и `Image::snapshot_bytes_read`.
    read: AtomicU64,
}

impl SnapshotMemory {
    pub(crate) fn new(mut pieces: Vec<Piece>) -> Self {
        pieces.sort_by_key(|p| p.start);
        let starts = pieces.iter().map(|p| p.start).collect();
        Self { pieces, starts, read: AtomicU64::new(0) }
    }

    pub(crate) fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    pub(crate) fn bytes_read(&self) -> u64 {
        self.read.load(Ordering::Relaxed)
    }

    /// `[addr, addr + len)` — внутри одного окна одного куска (заём без
    /// копии), без чтения.
    pub(crate) fn one_window(&self, addr: u64, len: u64) -> bool {
        let Some(p) = self.piece_at(addr) else { return false };
        let Some(last) = addr.checked_add(len.max(1) - 1) else { return false };
        last < p.end() && (addr - p.start) / CHUNK == (last - p.start) / CHUNK
    }

    fn piece_at(&self, addr: u64) -> Option<&Piece> {
        let i = self.starts.partition_point(|&s| s <= addr).checked_sub(1)?;
        let p = &self.pieces[i];
        (addr < p.end()).then_some(p)
    }

    fn unmapped(addr: u64, size: usize) -> EmulatorError {
        EmulatorError::UnmappedMemory { address: addr, size, kind: AccessKind::Read }
    }

    fn read_only(what: &str) -> EmulatorError {
        EmulatorError::InvalidArgument(format!(
            "Cannot {what} a dump folder's memory: it is read-only"
        ))
    }
}

impl MemoryTrait for SnapshotMemory {
    /// Окно, в котором лежит `addr` (не весь кусок: кусок читается окнами).
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let p = self.piece_at(addr)?;
        let i = usize::try_from((addr - p.start) / CHUNK).ok()?;
        let data = p.chunk(i, &self.read)?;
        Some(MemoryRegionRef { address: p.start + (i as u64) * CHUNK, data, permissions: p.perms })
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    /// Кусок держит байты до своего конца; между кусками — ничего до
    /// следующего. Без чтения.
    fn stretch_at(&self, addr: u64) -> Stretch {
        let i = self.starts.partition_point(|&s| s <= addr);
        if let Some(p) = i.checked_sub(1).map(|i| &self.pieces[i])
            && addr < p.end()
        {
            return Stretch::Held { end: p.end() };
        }
        Stretch::Absent { end: self.starts.get(i).copied().unwrap_or(u64::MAX) }
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.piece_at(addr).map(|p| p.perms).ok_or_else(|| Self::unmapped(addr, 1))
    }

    fn is_mapped(&self, addr: u64) -> bool {
        self.piece_at(addr).is_some()
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(Self::read_only("map"))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(Self::read_only("unmap"))
    }

    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(Self::read_only("protect"))
    }
}
