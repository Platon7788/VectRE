//! Minidump как read-only [`Image`](crate::Image) через публичный загрузчик rdex.
//!
//! `MinidumpLoader::load(path)` отображает файл (mmap) и отдаёт `VmMemory` —
//! `Arc<dyn MemoryTrait + Send + Sync + 'static>`, — которая держит отображение
//! живым дольше загрузчика. Байты не копируются: каждый диапазон — срез в
//! файл. Страницы, которых в дампе нет, в диапазонах отсутствуют:
//! [`bytes_at`](crate::Image::bytes_at) возвращает `None`, не выдумывает
//! нули и не виснет. Пересечение диапазонов отвергает сам загрузчик.

use std::path::Path;

use rdex::facts::{
    CapturedRegion, CrashSummary, ExceptionRecord, Frame, HandleEntry,
    HiddenEvidence as RdexHiddenEvidence, HiddenModule, LdrList as RdexLdrList, MemoryTrait,
    MinidumpLoader, MiscInfo, Permission, ProcessArchitecture, ProcessTrait, ProtectionSource,
    VmMemory, is_cancelled, mapped_headers,
};

use crate::cancel::{Cancel, Cancelled};
use crate::pe::{ImageError, Module, Section};

/// Один из трёх списков модулей в `PEB_LDR_DATA`. Копия
/// `RdexLdrList`, не завязанная на non-exhaustive: если rdex добавит
/// четвёртый список — VectRE не сломается, а покажет как `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LdrList {
    InLoadOrder,
    InMemoryOrder,
    InInitializationOrder,
}

/// Откуда rdex взял «hidden module»-сигнал — evidence, не verdict:
/// анти-дампу тот же паттерн, что и процессу в момент unload. VectRE
/// показывает всех, аналитик решает.
///
/// Копия [`rdex::HiddenEvidence`] в закрытом enum: rdex-варианты помечены
/// `#[non_exhaustive]` и легко получают новые кейсы; наш `Other` держит
/// UI совместимым до апгрейда.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HiddenEvidence {
    /// В `PEB.Ldr` есть, в module-list дампа — нет: writer снял модуль
    /// из loader'а или взял список откуда-то ещё.
    InLdrNotInList,
    /// В module-list есть, ни в одном из трёх `Ldr`-списков — нет:
    /// unlinked (writer нашёл модуль через image-list менеджера памяти).
    InListNotInLdr,
    /// В части `Ldr`-списков есть, в `which` — нет: анти-дампный unlink
    /// из одного списка (обычно `InLoadOrder`, тот что читают
    /// `EnumProcessModules` / `dbghelp`).
    UnlinkedFromLdrList { which: LdrList },
    /// Page-aligned `MZ`-заголовок с валидным `PE\0\0` в execute-регионе,
    /// не покрытом ни одним листовым модулем — manual-map-паттерн
    /// (`VirtualAlloc` и копия байтов, без `LoadLibrary`).
    /// `section_count` — `NumberOfSections` найденного заголовка.
    PeHeaderInRegionNotInList { section_count: u16 },
    /// `MEM_IMAGE`-регион, не покрытый листовым модулем — memory manager
    /// маппил секцию образа, но loader-запись пропала. `section_count`
    /// — `NumberOfSections`, когда header-страница захвачена в дампе.
    ImageRegionNotInList { section_count: Option<u16> },
    /// Новый вариант rdex, о котором мы ещё не знаем. Держит UI живым
    /// на форвард-обновлениях: rdex-`HiddenEvidence` помечена
    /// `#[non_exhaustive]`, и наш `match` иначе перестал бы компилироваться.
    Other,
}

/// Один «hidden module» из [`MinidumpLoader::hidden_modules_with_diagnostics`]:
/// база в адресном пространстве процесса, размер (по `SizeOfImage` или
/// экстенту региона), имя (когда evidence его знает) и сам evidence.
///
/// UI собирает список в `DumpMeta.hidden_modules` — таблица в Debug
/// context'е рядом с unloaded modules. Клик по строке — пока просто
/// hover-tooltip с деталями (raw-варианта evidence и `section_count`
/// / `region`); в будущем — экстракт байтов из региона и открытие как
/// самостоятельный PE-образец в проекте.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenModuleInfo {
    pub base: u64,
    pub size: u64,
    pub name: Option<String>,
    pub evidence: HiddenEvidence,
}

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
    /// T8: модули, которых нет в стандартном списке дампа (`lm v` в
    /// WinDbg). Пять источников сигнала (см. [`HiddenEvidence`]);
    /// пусто, если дамп не даёт `PEB.Ldr` (типичный `MiniDumpNormal`
    /// без private memory) или rdex отказал целиком — тогда UI
    /// покажет пустую секцию без ошибки, ошибка пойдёт в лог.
    pub hidden_modules: Vec<HiddenModuleInfo>,
    /// R4: сколько захваченных регионов получили права догадкой (нет
    /// записи `MemoryInfoListStream` с защитой — `ProtectionSource::is_guess`)
    /// и сколько из них мы считаем исполняемыми. Не диагностика: у дампа без
    /// memory-info stream (синтетика тестов, часть писателей) догадка — все
    /// регионы; баннер UI решает, как это показать.
    pub guessed_protection: GuessedProtection,
}

/// Права регионов дампа, взятые догадкой, а не из `MemoryInfoListStream`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuessedProtection {
    /// Регионов с угаданными правами.
    pub regions: usize,
    /// Из них исполняемых (по угаданным правам).
    pub executable: usize,
    /// В дампе нет `MemoryInfoListStream` вовсе: угаданы права всех регионов.
    pub no_info_stream: bool,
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
/// R8: проба `cancel` — между шагами и в поиске скрытых модулей
/// (`hidden_modules_with`, обход каждой захваченной страницы).
pub(crate) fn open_path(
    path: &Path,
    cancel: &Cancel,
) -> Result<(DumpImage, Vec<Section>, Vec<Module>, DumpMeta), ImageError> {
    let loader = MinidumpLoader::load(path)
        .map_err(|e| ImageError::NotAMinidump(format!("{}: {e:#}", path.display())))?;
    cancel.check()?;
    let (dump, sections, modules, guessed) = from_loader(&loader)?;
    cancel.check()?;
    let mut meta = meta_from_loader(&loader, cancel)?;
    meta.guessed_protection = guessed;
    Ok((dump, sections, modules, meta))
}

/// Прочитать три инфо-потока писателя дампа. Битые/усечённые тексты
/// молча выбрасываются (dump не perverted тем, что кто-то прислал
/// корявый UTF-16), MiscInfo — то, что rdex смог разобрать.
fn meta_from_loader(
    loader: &MinidumpLoader<'static>,
    cancel: &Cancel,
) -> Result<DumpMeta, Cancelled> {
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
    cancel.check()?;
    let crash_summary = loader.crash_summary();
    // T8: hidden modules идут через `_with_diagnostics`-вариант —
    // дамп без `PEB.Ldr` (частый `MiniDumpNormal`) или без
    // memory-info list не должен рушить всю секцию, `PE0074`/`75`/`80`
    // — просто «ничего не проверили, не могу сказать». Пуст result
    // — normal case; Err — жёсткий отказ (не по evidence, а по
    // MAX_HIDDEN_MODULE_CANDIDATES / MAX_HIDDEN_MODULES); туда пишем
    // trace-warn и оставляем пустой список — UI покажет 0.
    // Err от rdex — жёсткий отказ (`MAX_HIDDEN_MODULE_CANDIDATES` /
    // `MAX_HIDDEN_MODULES`, редкий кейс); Diagnostics — soft-degrade
    // (`PE0074` / `75` / `80`), эти сигнальные строки уже уходят в
    // общий баннер `Image::diagnostics()`. Тихо кладём пустой список
    // — UI покажет «Hidden modules · 0», а не сломается.
    // R8: отмена — не «пустой список», а отказ всего открытия.
    let hidden_modules = match loader.hidden_modules_with(&cancel.read_options()) {
        Ok((mods, _diag)) => mods.into_iter().map(hidden_module_from_rdex).collect(),
        Err(e) if is_cancelled(&e) => return Err(Cancelled),
        Err(_) => Vec::new(),
    };
    Ok(DumpMeta {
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
        hidden_modules,
        // Заполняет `open_path` из того же прохода, что строит секции.
        guessed_protection: GuessedProtection::default(),
    })
}

/// rdex `HiddenModule` → наш `HiddenModuleInfo`. Имя вытаскивается из
/// подварианта evidence, где оно есть; для memory-shape evidence'ов
/// (PeHeader / ImageRegion) имени нет — писатель дампа тогда сам не
/// знает, что это за модуль, только memory-shape.
fn hidden_module_from_rdex(m: HiddenModule) -> HiddenModuleInfo {
    let (name, evidence) = match m.evidence {
        RdexHiddenEvidence::InLdrNotInList { name } => (Some(name), HiddenEvidence::InLdrNotInList),
        RdexHiddenEvidence::InListNotInLdr { name } => (Some(name), HiddenEvidence::InListNotInLdr),
        RdexHiddenEvidence::UnlinkedFromLdrList { which, name } => {
            (Some(name), HiddenEvidence::UnlinkedFromLdrList { which: ldr_list_from_rdex(which) })
        }
        RdexHiddenEvidence::PeHeaderInRegionNotInList { section_count } => {
            (None, HiddenEvidence::PeHeaderInRegionNotInList { section_count })
        }
        RdexHiddenEvidence::ImageRegionNotInList { section_count, .. } => {
            (None, HiddenEvidence::ImageRegionNotInList { section_count })
        }
        // rdex-enum помечен `#[non_exhaustive]` — новый вариант в rdex
        // не должен ронять UI; мы честно пометим `Other` и оставим
        // base/size, что уже есть у самой записи.
        _ => (None, HiddenEvidence::Other),
    };
    HiddenModuleInfo { base: m.base, size: m.size, name, evidence }
}

fn ldr_list_from_rdex(which: RdexLdrList) -> LdrList {
    match which {
        RdexLdrList::InLoadOrder => LdrList::InLoadOrder,
        RdexLdrList::InMemoryOrder => LdrList::InMemoryOrder,
        RdexLdrList::InInitializationOrder => LdrList::InInitializationOrder,
    }
}

fn from_loader(
    loader: &MinidumpLoader<'static>,
) -> Result<(DumpImage, Vec<Section>, Vec<Module>, GuessedProtection), ImageError> {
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

    // R4: регион на каждый непустой дескриптор памяти — не слитые и не
    // разрезанные, по возрастанию, не пересекаются; каждый — ровно один
    // регион `create_memory()` с теми же концами, байтами и правами. Наша
    // секция дампа == один регион: сортировка, пропуск пустых и второй
    // поиск региона ради прав больше не нужны. Вид строится заново на
    // каждый вызов — зовём один раз.
    let regions: Vec<CapturedRegion<'_>> = loader.captured_regions().collect();
    // IMG-10: модуль диапазона — двоичным поиском по базам, а не обходом
    // всех модулей на каждый диапазон (у полного дампа — десятки тысяч
    // диапазонов на сотни модулей).
    let by_base = modules_by_base(&modules);
    let mut named: Vec<Section> = Vec::with_capacity(modules.len() * 4);
    let mut anon: Vec<Section> = Vec::with_capacity(regions.len());
    let mut guessed = GuessedProtection::default();
    for region in &regions {
        let (start, end) = (region.start(), region.end());
        let executable = region.permissions().contains(Permission::EXEC);
        let source = region.protection_source();
        if source.is_guess() {
            guessed.regions += 1;
            guessed.executable += usize::from(executable);
        }
        guessed.no_info_stream |= matches!(source, ProtectionSource::NoInfoStream);
        let name = module_at(&by_base, start)
            .map(|m| file_name_of(&m.name).to_string())
            .unwrap_or_default();
        let bucket = if name.is_empty() { &mut anon } else { &mut named };
        bucket.push(Section { name, start, end, executable });
    }
    // Module-backed ranges first: `.dump /ma` interleaves stack/heap on
    // low VAs with module images on high VAs, and callers that clip the
    // list (`sample_probe::probe_minidump.take(32)`, the segments grid)
    // otherwise show `[unnamed, unnamed, ...]` and hide every loaded
    // module. Sort stays by VA within each bucket — the listing is
    // still address-monotonic within a module's own ranges.
    let mut sections = named;
    sections.append(&mut anon);

    let base =
        modules.first().map(|m| m.base).or_else(|| regions.first().map(|r| r.start())).unwrap_or(0);
    // По возрастанию и без пересечений: конец последнего — конец образа.
    let end = regions.last().map_or(base, |r| r.end());
    drop(regions);

    let mut dump = DumpImage { memory, bits, base, end, entry_point: None };
    dump.entry_point = modules.first().and_then(|m| dump.mapped_entry_point(m.base));
    Ok((dump, sections, modules, guessed))
}

/// Модули ненулевого размера по возрастанию базы; при равных базах — в
/// порядке списка дампа.
fn modules_by_base(modules: &[Module]) -> Vec<&Module> {
    let mut by_base: Vec<&Module> = modules.iter().filter(|m| m.size != 0).collect();
    by_base.sort_by_key(|m| m.base);
    by_base
}

/// Модуль, чей `[base, base + size)` содержит `addr`: ближайший снизу по
/// базе. Модули дампа не пересекаются; у пересекающихся (битый список)
/// выигрывает тот, чья база ближе.
fn module_at<'a>(by_base: &[&'a Module], addr: u64) -> Option<&'a Module> {
    let i = by_base.partition_point(|m| m.base <= addr).checked_sub(1)?;
    // Среди модулей с одной и той же базой — первый по списку дампа.
    let base = by_base[i].base;
    let first = by_base[..=i].partition_point(|m| m.base < base);
    by_base[first..=i].iter().copied().find(|m| addr < m.base.saturating_add(m.size))
}

pub(crate) fn file_name_of(path: &str) -> &str {
    path.rsplit_once(['/', '\\']).map(|(_, name)| name).unwrap_or(path)
}

impl DumpImage {
    /// Точка входа модуля по его отображённым заголовкам — через
    /// `rdex::pe_image::mapped_headers` (handoff §1.4, item 2): своего
    /// обхода заголовков здесь больше нет.
    fn mapped_entry_point(&self, base: u64) -> Option<u64> {
        let headers = mapped_headers(self.memory(), base).ok()?;
        (headers.entry_rva != 0).then(|| base.checked_add(u64::from(headers.entry_rva)))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(name: &str, base: u64, size: u64) -> Module {
        Module { name: name.into(), base, size }
    }

    /// IMG-10: поиск модуля по адресу двоичным поиском отвечает так же, как
    /// прежний линейный `find` по списку.
    #[test]
    fn module_at_matches_a_linear_search() {
        let modules = vec![
            m("c", 0x3000, 0x1000),
            m("zero", 0x1800, 0),
            m("a", 0x1000, 0x1000),
            m("b", 0x2000, 0x800),
        ];
        let by_base = modules_by_base(&modules);
        for addr in (0..0x5000u64).step_by(0x100) {
            let linear = modules
                .iter()
                .find(|m| m.size != 0 && addr >= m.base && addr < m.base.saturating_add(m.size))
                .map(|m| m.name.as_str());
            assert_eq!(module_at(&by_base, addr).map(|m| m.name.as_str()), linear, "{addr:#x}");
        }
    }
}
