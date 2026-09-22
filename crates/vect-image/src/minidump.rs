//! Minidump как read-only [`Image`](crate::Image) через публичный загрузчик rdex.
//!
//! `MinidumpLoader::load(path)` отображает файл (mmap) и отдаёт `VmMemory` —
//! `Arc<dyn MemoryTrait + Send + Sync + 'static>`, — которая держит отображение
//! живым дольше загрузчика. Байты не копируются: каждый диапазон — срез в
//! файл. Страницы, которых в дампе нет, в диапазонах отсутствуют:
//! [`bytes_at`](crate::Image::bytes_at) возвращает `None`, не выдумывает
//! нули и не виснет. Пересечение диапазонов отвергает сам загрузчик.

use std::path::Path;

use rdex::minidump_loader::MinidumpLoader;
use rdex::minidump_streams::MiscInfo;
use rdex::process_trait::{HandleEntry, ProcessArchitecture, ProcessTrait, VmMemory};
use rdex::{CrashSummary, ExceptionRecord, Frame};
use remu64::Permission;
use remu64::memory::MemoryTrait;

use crate::pe::{ImageError, Module, Section};

/// Метаданные писателя дампа: потоки `Comment*`/`MiscInfo`, exception
/// (для crash-dump'ов), потоки нитей и хендлов, unloaded modules.
/// Пустые опционы — писатель не включал соответствующий поток; вектор
/// — writer включал поток, но он пуст, парсер отверг, или ничего не
/// содержится. UI показывает счётчики в баннере и отдельные подпанели
/// (Debug context — WIP).
#[derive(Debug, Clone, Default)]
pub struct DumpMeta {
    /// `CommentStreamA` (10) — ASCII-комментарий, обычно от `procdump -c`
    /// или собственного writer'а.
    pub comment_a: Option<String>,
    /// `CommentStreamW` (11) — UTF-16 comment.
    pub comment_w: Option<String>,
    /// `MiscInfoStream` (15) — PID, времена процесса, CPU. Флаги внутри
    /// `MiscInfo` говорят, какие поля валидны.
    pub misc_info: Option<MiscInfo>,
    /// `ExceptionStream` (6) — что упало и на какой нити. `None` — дамп
    /// снят без exception-param (running process, не crash).
    pub exception: Option<ExceptionRecord>,
    /// `ThreadNamesStream` (16) — `(tid, name)` для нитей, у которых
    /// writer записал имя. Не все нити обязаны быть здесь.
    pub thread_names: Vec<(u32, String)>,
    /// Все TID из `ThreadListStream` (у него нет имён — только контексты
    /// и TEB). Отдельно от `thread_names`, чтобы Debug-панель показала
    /// строку на каждую нить, а имя проставила если writer его знает.
    pub thread_ids: Vec<u32>,
    /// `HandleDataStream` (12) — kernel handles процесса на момент дампа.
    /// Требует флаг `MiniDumpWithHandleData`; иначе пусто.
    pub handles: Vec<HandleEntry>,
    /// `UnloadedModuleListStream` (14) — модули, которые процесс
    /// выгрузил ко времени дампа; ring из последних N unloads
    /// (ntdll держит несколько десятков), с зависимостями.
    pub unloaded_modules: Vec<Module>,
    /// Раскрученные стеки нитей — `Vec<(tid, Vec<Frame>)>`. Ограничены
    /// `STACK_FRAMES_CAP` кадрами на нить (типичный WinDbg-показ 16-32
    /// уже хватает аналитику; полные стеки тянут через `rdex::call_stack`
    /// API отдельным вызовом). Ключи те же, что у `thread_ids`. Если
    /// раскрутка отказалась для конкретной нити — записи для неё нет
    /// (writer мог не включить thread context, у ARM64 отказ и т.п.);
    /// UI знает по отсутствию `Vec<Frame>` что данных нет.
    pub call_stacks: Vec<(u32, Vec<Frame>)>,
    /// "Где упало" за один запрос: exception record, faulting thread,
    /// её call stack, модуль и функция faulting address. `None` для
    /// дампа без exception stream (running-process snapshot).
    /// Отдельно от `exception` и `call_stacks`, чтобы UI мог отрисовать
    /// summary-плашку без пересчёта.
    pub crash_summary: Option<CrashSummary>,
}

/// Сколько кадров тянуть на нить в `thread_stacks_all`. WinDbg по
/// умолчанию печатает 16 (после этого просит `k 100`), 32 покрывает
/// глубокие C++/Rust panic и Windows dispatch без хвоста.
const STACK_FRAMES_CAP: usize = 32;

/// Память дампа как её отдал rdex, плюс то, что образу нужно знать о ней.
pub(crate) struct DumpImage {
    memory: VmMemory,
    bits: u32,
    base: u64,
    end: u64,
    entry_point: Option<u64>,
    /// Сумма длин захваченных диапазонов — потолок для reader'а экспортов
    /// модулей (`PeView::cap`).
    captured_len: usize,
}

impl DumpImage {
    pub(crate) fn bits(&self) -> u32 {
        self.bits
    }

    pub(crate) fn base(&self) -> u64 {
        self.base
    }

    pub(crate) fn end(&self) -> u64 {
        self.end
    }

    pub(crate) fn entry_point(&self) -> Option<u64> {
        self.entry_point
    }

    pub(crate) fn captured_len(&self) -> usize {
        self.captured_len
    }

    /// Память для читателей rdex по адресу (`.pdata` модуля).
    pub(crate) fn memory(&self) -> &dyn MemoryTrait {
        &*self.memory
    }

    /// `len` байт по `addr`, если `[addr, addr + len)` лежит внутри **одного**
    /// захваченного диапазона. Регион `MinidumpMemory` — это один диапазон
    /// дампа, так что дырка между страницами — `None`.
    pub(crate) fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let end = addr.checked_add(len as u64)?;
        let region = self.memory.find_region(addr)?;
        let region_end = region.address.checked_add(region.data.len() as u64)?;
        if end > region_end {
            return None;
        }
        let off = usize::try_from(addr - region.address).ok()?;
        region.data.get(off..off.checked_add(len)?)
    }
}

/// Открыть дамп по пути через [`MinidumpLoader`]. Возвращает и метаданные
/// потоков `Comment*` / `MiscInfo` (нет потоков — [`DumpMeta::default`]).
pub(crate) fn open_path(
    path: &Path,
) -> Result<(DumpImage, Vec<Section>, Vec<Module>, DumpMeta), ImageError> {
    let loader = MinidumpLoader::load(path)
        .map_err(|e| ImageError::NotAMinidump(format!("{}: {e:#}", path.display())))?;
    let (dump, sections, modules) = from_loader(&loader)?;
    let meta = meta_from_loader(&loader);
    Ok((dump, sections, modules, meta))
}

/// Прочитать три инфо-потока писателя дампа. Битые/усечённые тексты
/// молча выбрасываются (dump не perverted тем, что кто-то прислал
/// корявый UTF-16), MiscInfo — то, что rdex смог разобрать.
fn meta_from_loader(loader: &MinidumpLoader<'static>) -> DumpMeta {
    let (a, w) = loader.comments();
    let unloaded_modules = loader
        .unloaded_modules()
        .into_iter()
        .map(|(name, base, size)| Module { name, base, size })
        .collect();
    // Раскрутка стеков — одна тяжёлая операция за открытие: rdex
    // читает каждую RUNTIME_FUNCTION участвующих модулей и по кадру
    // ходит от текущего RIP до `EndOfStack` / `MaxFrames`. Для дампа
    // с 4-10 нитями это 50-200 мс; ARM64-дампы отсечены выше
    // (`from_loader` возвращает ошибку до `meta_from_loader`).
    let call_stacks = loader.thread_stacks_all(STACK_FRAMES_CAP);
    let crash_summary = loader.crash_summary();
    DumpMeta {
        comment_a: a.and_then(|r| r.ok()),
        comment_w: w.and_then(|r| r.ok()),
        misc_info: loader.misc_info(),
        exception: loader.exception(),
        thread_names: loader.thread_names(),
        thread_ids: loader.thread_ids(),
        handles: loader.handles(),
        unloaded_modules,
        call_stacks,
        crash_summary,
    }
}

fn from_loader(
    loader: &MinidumpLoader<'static>,
) -> Result<(DumpImage, Vec<Section>, Vec<Module>), ImageError> {
    let bits = match loader.get_architecture() {
        ProcessArchitecture::X86 => 32,
        ProcessArchitecture::X64 => 64,
        ProcessArchitecture::Arm64 => {
            return Err(ImageError::NotAMinidump("ARM64 minidump is not an x86 image".into()));
        }
    };

    // `list_modules`, не `find_module_for_address`: у последнего третий
    // элемент — offset, не size (handoff §1.1).
    let modules: Vec<Module> = loader
        .list_modules()
        .into_iter()
        .map(|(name, base, size)| Module { name, base, size })
        .collect();

    let memory: VmMemory = loader
        .create_memory()
        .map_err(|e| ImageError::NotAMinidump(format!("mapping the dump's memory: {e:#}")))?;

    let mut ranges = loader.captured_ranges();
    ranges.sort_unstable();
    let mut named: Vec<Section> = Vec::with_capacity(modules.len() * 4);
    let mut anon: Vec<Section> = Vec::with_capacity(ranges.len());
    let mut captured_len = 0usize;
    for &(start, end) in &ranges {
        if end <= start {
            continue;
        }
        let executable =
            memory.permissions(start).map(|p| p.contains(Permission::EXEC)).unwrap_or(false);
        let name = modules
            .iter()
            .find(|m| m.size != 0 && start >= m.base && start < m.base.saturating_add(m.size))
            .map(|m| file_name_of(&m.name).to_string())
            .unwrap_or_default();
        let bucket = if name.is_empty() { &mut anon } else { &mut named };
        bucket.push(Section { name, start, end, executable });
        captured_len =
            captured_len.saturating_add(usize::try_from(end - start).unwrap_or(usize::MAX));
    }
    // Module-backed ranges first: `.dump /ma` interleaves stack/heap on
    // low VAs with module images on high VAs, and callers that clip the
    // list (`sample_probe::probe_minidump.take(32)`, the segments grid)
    // otherwise show `[unnamed, unnamed, ...]` and hide every loaded
    // module. Sort stays by VA within each bucket — the listing is
    // still address-monotonic within a module's own ranges.
    let mut sections = named;
    sections.append(&mut anon);

    let base = modules.first().map(|m| m.base).or_else(|| ranges.first().map(|r| r.0)).unwrap_or(0);
    let end = ranges.iter().map(|r| r.1).max().unwrap_or(base);

    let mut dump = DumpImage { memory, bits, base, end, entry_point: None, captured_len };
    dump.entry_point = modules.first().and_then(|m| dump.mapped_entry_point(m.base));
    Ok((dump, sections, modules))
}

fn file_name_of(path: &str) -> &str {
    path.rsplit_once(['/', '\\']).map(|(_, name)| name).unwrap_or(path)
}

impl DumpImage {
    fn mapped_entry_point(&self, base: u64) -> Option<u64> {
        let headers = self.mapped_headers(base)?;
        (headers.entry_rva != 0).then(|| base.checked_add(u64::from(headers.entry_rva)))?
    }

    pub(crate) fn mapped_data_directory(&self, base: u64, index: usize) -> Option<(u32, u32)> {
        let headers = self.mapped_headers(base)?;
        if index >= headers.n_dirs as usize {
            return None;
        }
        let at = headers.dir_at.checked_add((index as u64).checked_mul(8)?)?;
        let raw = self.bytes_at(at, 8)?;
        let rva = u32::from_le_bytes(raw.get(0..4)?.try_into().ok()?);
        let size = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?);
        (rva != 0 || size != 0).then_some((rva, size))
    }

    /// Временно — до `mapped_data_directory` в rdex (spec §7).
    fn mapped_headers(&self, base: u64) -> Option<MappedHeaders> {
        let dos = self.bytes_at(base, 0x40)?;
        if dos[0] != b'M' || dos[1] != b'Z' {
            return None;
        }
        let e_lfanew = u32::from_le_bytes(dos[0x3C..0x40].try_into().ok()?);
        let nt_at = base.checked_add(u64::from(e_lfanew))?;
        let sig = self.bytes_at(nt_at, 4)?;
        if sig != b"PE\0\0" {
            return None;
        }
        let opt_at = nt_at.checked_add(24)?;
        let magic_raw = self.bytes_at(opt_at, 2)?;
        let magic = u16::from_le_bytes(magic_raw.try_into().ok()?);
        let (n_dirs_off, dirs_off) = match magic {
            0x010B => (0x5C, 0x60),
            0x020B => (0x6C, 0x70),
            _ => return None,
        };
        let entry_raw = self.bytes_at(opt_at.checked_add(0x10)?, 4)?;
        let entry_rva = u32::from_le_bytes(entry_raw.try_into().ok()?);
        let n_raw = self.bytes_at(opt_at.checked_add(n_dirs_off)?, 4)?;
        let n_dirs = u32::from_le_bytes(n_raw.try_into().ok()?);
        let dir_at = opt_at.checked_add(dirs_off)?;
        Some(MappedHeaders { entry_rva, n_dirs, dir_at })
    }
}

struct MappedHeaders {
    entry_rva: u32,
    n_dirs: u32,
    dir_at: u64,
}
