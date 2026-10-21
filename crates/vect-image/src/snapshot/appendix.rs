//! Память для чтения импортов модулей папки v1: дампер перестраивает
//! таблицу импорта в `.idata2` за исходным `SizeOfImage` и переписывает
//! `SizeOfImage` заголовка так, чтобы она его покрывала. rdex держит хвост
//! вне адресного пространства (приложение дампера,
//! `SnapshotModule::producer_appendix`) и отдаёт исходный `SizeOfImage`
//! (`Origin::Restored`; HANDOFF §1.6) — читатель импортов rdex по памяти
//! тогда упирается в `SizeOfImage` до дескрипторов.
//!
//! Здесь — вид только для импортов (анализ этих байтов не видит): память
//! образа, приложения модулей по их RVA и `SizeOfImage` в том виде, как его
//! записал дампер, — из заголовка файла дампера (`FolderModule::analysis_file`,
//! у v1 — сам файл модуля); файла нет или поле не покрывает приложение —
//! для модуля ничего не меняется.

use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use rdex::facts::{
    FolderPassport, MemoryRegionRef, MemoryTrait, Permission, ProcessSnapshot, SnapshotModule,
    Stretch, TebWidth, VmMemory,
};
use remu64::memory::MemoryRegionMut;
use remu64::{AccessKind, EmulatorError};

/// Память образа с наложенными кусками `(адрес, байты)` — по возрастанию,
/// не пересекаются.
struct Overlaid {
    inner: rdex::facts::SnapshotMemory,
    extras: Vec<(u64, Arc<[u8]>)>,
}

impl Overlaid {
    fn extra(&self, addr: u64) -> Option<(u64, &[u8])> {
        let i = self.extras.partition_point(|(a, _)| *a <= addr).checked_sub(1)?;
        let (at, bytes) = &self.extras[i];
        (addr - at < bytes.len() as u64).then_some((*at, &bytes[..]))
    }

    /// Начало следующего наложенного куска после `addr`.
    fn next_extra(&self, addr: u64) -> u64 {
        let i = self.extras.partition_point(|(a, _)| *a <= addr);
        self.extras.get(i).map_or(u64::MAX, |(a, _)| *a)
    }
}

impl MemoryTrait for Overlaid {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        if let Some((at, bytes)) = self.extra(addr) {
            return Some(MemoryRegionRef {
                address: at,
                data: bytes,
                permissions: Permission::READ,
            });
        }
        // Регион образа — до следующего наложенного куска.
        let r = self.inner.find_region(addr)?;
        let stop = self.next_extra(addr);
        let len = (r.data.len() as u64).min(stop.saturating_sub(r.address));
        Some(MemoryRegionRef {
            address: r.address,
            data: &r.data[..usize::try_from(len).ok()?],
            permissions: r.permissions,
        })
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        match self.extra(addr) {
            Some(_) => Ok(Permission::READ),
            None => self.inner.permissions(addr),
        }
    }

    fn stretch_at(&self, addr: u64) -> Stretch {
        if let Some((at, bytes)) = self.extra(addr) {
            return Stretch::Held { end: at + bytes.len() as u64 };
        }
        let stop = self.next_extra(addr);
        match self.inner.stretch_at(addr) {
            Stretch::Held { end } => Stretch::Held { end: end.min(stop) },
            Stretch::Absent { end } => Stretch::Absent { end: end.min(stop) },
            Stretch::Zero { end } => Stretch::Zero { end: end.min(stop) },
            other => other,
        }
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let at = addr.wrapping_add(done as u64);
            let rest = &mut buf[done..];
            match self.extra(at) {
                Some((start, bytes)) => {
                    let off = usize::try_from(at - start).unwrap_or(0);
                    let n = rest.len().min(bytes.len() - off);
                    rest[..n].copy_from_slice(&bytes[off..off + n]);
                    done += n;
                }
                None => {
                    let room = self.next_extra(at).saturating_sub(at);
                    let n = usize::try_from(room).map_or(rest.len(), |r| rest.len().min(r));
                    self.inner.read(at, &mut rest[..n])?;
                    done += n;
                }
            }
        }
        Ok(())
    }

    fn map(&mut self, addr: u64, size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::UnmappedMemory { address: addr, size, kind: AccessKind::Write })
    }

    fn unmap(&mut self, addr: u64, size: usize) -> remu64::Result<()> {
        Err(EmulatorError::UnmappedMemory { address: addr, size, kind: AccessKind::Write })
    }

    fn protect(&mut self, addr: u64, size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::UnmappedMemory { address: addr, size, kind: AccessKind::Write })
    }
}

/// Смещение поля `SizeOfImage` в заголовке и его значение — из первой
/// страницы файла `path` (`e_lfanew` + подпись + `IMAGE_FILE_HEADER` + 56).
fn size_of_image_in(path: &Path) -> Option<(u64, u32)> {
    let mut head = [0u8; 4096];
    let n = std::fs::File::open(path).ok()?.read(&mut head).ok()?;
    let head = &head[..n];
    let dword = |at: usize| Some(u32::from_le_bytes(head.get(at..at + 4)?.try_into().ok()?));
    let lfanew = usize::try_from(dword(0x3c)?).ok()?;
    if head.get(lfanew..lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let at = lfanew + 4 + 20 + 56;
    Some((at as u64, dword(at)?))
}

/// Модуль, чьи импорты — перестройка дампера: база, имя файла, легло ли
/// приложение на базу соседа, куски вида (`SizeOfImage` дампера,
/// приложение).
type Rebuilt<'a> = (u64, &'a str, bool, Vec<(u64, Arc<[u8]>)>);

/// Модули с приложением дампера, чьи импорты читаются по виду: имя и
/// куски вида (приложение, `SizeOfImage` дампера).
fn rebuilt<'a>(
    passport: &FolderPassport,
    modules: &[&'a SnapshotModule],
) -> Vec<Rebuilt<'a>> {
    let mut out = Vec::new();
    for m in modules {
        let Some((rva, bytes)) = m.producer_appendix() else { continue };
        let end = u64::from(rva) + bytes.len() as u64;
        let file = passport
            .modules
            .iter()
            .find(|f| f.base == m.base)
            .and_then(|f| f.analysis_file.as_deref().or(f.captured_file.as_deref()));
        let Some((field, written)) = file.and_then(size_of_image_in) else { continue };
        if u64::from(written) < end {
            continue;
        }
        let Some(at) = m.base.checked_add(u64::from(rva)) else { continue };
        // Вид — свой у каждого модуля: приложение, легшее на базу соседа
        // (дампер отображал модули встык), заслоняет соседа только в виде
        // этого модуля, и импорты читаются у обоих (до F24 хвост обрезался
        // по базе соседа, и импорты такого модуля терялись).
        let next = modules.iter().map(|o| o.base).filter(|&b| b > m.base).min();
        let over = next.is_some_and(|n| at.saturating_add(bytes.len() as u64) > n);
        let pieces =
            vec![(m.base + field, Arc::from(&written.to_le_bytes()[..])), (at, Arc::from(bytes))];
        out.push((m.base, crate::minidump::file_name_of(&m.name), over, pieces));
    }
    out
}

/// Виды для импортов модулей `modules` — по базе модуля, у кого импорты —
/// перестройка дампера, — и строка о них; нет таких — `None` (импорты
/// читаются по памяти образа).
pub(super) fn import_views(
    snap: &ProcessSnapshot,
    passport: &FolderPassport,
    modules: &[&SnapshotModule],
    world: Option<TebWidth>,
) -> Option<(Vec<(u64, VmMemory)>, String)> {
    let found = rebuilt(passport, modules);
    if found.is_empty() {
        return None;
    }
    let names: Vec<&str> = found.iter().map(|f| f.1).collect();
    let over = found.iter().filter(|f| f.2).count();
    let views = found
        .into_iter()
        .map(|(base, _, _, mut extras)| {
            extras.sort_by_key(|(a, _)| *a);
            let inner = match world {
                Some(w) => snap.memory_in(w, super::ANALYSED),
                None => snap.memory(super::ANALYSED),
            };
            (base, Arc::new(Overlaid { inner, extras }) as VmMemory)
        })
        .collect();
    let mut list = names.iter().take(8).copied().collect::<Vec<_>>().join(", ");
    if names.len() > 8 {
        list.push_str(&format!(", …and {} more", names.len() - 8));
    }
    let mut line = format!(
        "imports of {} module(s) read from the dumper's rebuilt import table (.idata2 past the          original SizeOfImage: the dumper's appendix, not process memory): {list}",
        names.len()
    );
    if over > 0 {
        line.push_str(&format!(
            "; in {over} of them the appendix lies over the next module's base (the dumper              mapped the modules back to back): read for that module's imports only"
        ));
    }
    Some((views, line))
}
