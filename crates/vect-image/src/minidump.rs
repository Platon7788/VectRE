//! Minidump как read-only [`Image`](crate::Image) через публичный загрузчик rdex.
//!
//! `MinidumpLoader::load(path)` отображает файл (mmap) и отдаёт `VmMemory` —
//! `Arc<dyn MemoryTrait + Send + Sync + 'static>`, — которая держит отображение
//! живым дольше загрузчика. Байты не копируются: каждый диапазон — срез в
//! файл. Страницы, которых в дампе нет, в диапазонах отсутствуют:
//! [`bytes_at`](crate::Image::bytes_at) возвращает `None`, не выдумывает
//! нули и не виснет. Пересечение диапазонов отвергает сам загрузчик.
//!
//! **Модули без страниц в дампе** (`MiniDumpNormal`, EXT-1): такой дамп не
//! пишет страниц модулей вовсе — ни заголовков, ни `.pdata`, ни кода (кроме
//! окна вокруг `rip` потоков). Если хоть у одного модуля из списка дампа нет
//! захваченной страницы заголовков, память образа — снимок процесса rdex
//! (`MinidumpLoader::snapshot`, RGN-2) с набором происхождений
//! `OriginSet::IMAGE_STATIC`: байты дампа, а где их нет — внутри модуля, в
//! его заголовках и секциях без права записи — байты файла модуля с диска
//! (путь, записанный в дампе, если он drive-absolute, затем локальные
//! хранилища `_NT_SYMBOL_PATH`; файл принимается, только если его
//! `TimeDateStamp`, `SizeOfImage` и `RSDS` совпадают с записью дампа, а
//! захваченная таблица секций — с файлом; проверяет rdex). Диапазоны,
//! которые пишет загрузчик (IAT, слоты `.00cfg`, cookie, DVRT, …), из файла
//! **не** берутся: значение файла там — не значение процесса (до RGN-2
//! старый вид отдавал их как байты файла, кроме IAT). Такие куски становятся
//! секциями модуля; какие модули пришли с диска, а каким образа не нашлось,
//! — в [`DumpMeta::headerless_modules`] и строкой диагностики образа.

use std::borrow::Cow;
use std::path::Path;

use rdex::facts::{
    CapturedRegion, CrashSummary, DiskImageOptions, DiskImageOutcome, DiskImageRefusal,
    ExceptionRecord, Frame, HandleEntry, HiddenEvidence as RdexHiddenEvidence, HiddenModule,
    LdrList as RdexLdrList, MemoryTrait, MinidumpLoader, MiscInfo, OriginSet, Permission,
    ProcessArchitecture, ProcessSnapshot, ProcessTrait, ProtectionSource,
    SnapshotMemory as ProcessView, Stretch, VmMemory, is_cancelled, mapped_headers,
};

use crate::cancel::{Cancel, Cancelled};
use crate::module_index::ModuleIndex;
use crate::pe::{ByteStretch, ImageError, Module, Section};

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
    /// EXT-1: модули списка дампа, у которых дамп не захватил страницу
    /// заголовков (`MiniDumpNormal` — все), по возрастанию базы: пришёл ли
    /// образ модуля с диска. Пусто у полного дампа.
    pub headerless_modules: Vec<HeaderlessModule>,
    /// RGN-1: образ — папка дампа регионов, а не минидамп: паспорт папки
    /// (процесс, модули, регионы с подсказками дампера). У минидампа `None`.
    pub snapshot: Option<Box<crate::SnapshotInfo>>,
    /// RGN-3: образ — один файл сырого региона: его паспорт (файл, база,
    /// разрядность, откуда они). У прочих `None`.
    pub region: Option<Box<crate::RegionInfo>>,
}

/// Модуль дампа без захваченной страницы заголовков (см. модуль).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderlessModule {
    pub base: u64,
    pub size: u64,
    /// Путь, как его записал дамп.
    pub name: String,
    /// Байты модуля (заголовки и секции без права записи, кроме IAT) — из
    /// его файла на диске, принятого rdex по `TimeDateStamp`, `SizeOfImage`
    /// и `RSDS`. `false` — файла на этой машине нет или он не тот: модуль
    /// не читается, как и раньше.
    pub from_disk: bool,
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
    /// Только захваченные страницы (`create_memory`).
    memory: VmMemory,
    /// Они же и образы модулей с диска там, где страниц нет (см. модуль):
    /// снимок процесса rdex под `IMAGE_STATIC`, он же хранит ответ своего
    /// единственного поиска по модулю; `None` — у всех модулей заголовки
    /// захвачены.
    with_disk: Option<ProcessView>,
    /// Загрузчик rdex минидампа (у папки дампа — `None`): обходу куч
    /// (`walk_dump_heaps`, F17) нужен загрузчик, а не память.
    loader: Option<MinidumpLoader<'static>>,
    bits: u32,
    base: u64,
    end: u64,
    entry_point: Option<u64>,
    /// Регионы без права записи, чьи права известны (не угаданы), по
    /// возрастанию: [`crate::Image::is_read_only`].
    pub(crate) read_only: Vec<(u64, u64)>,
    /// Почему у модуля без страницы заголовков нет образа с диска — по
    /// строке на модуль, по возрастанию (F26, R26.3): в диагностику образа.
    pub(crate) no_disk_image: Vec<String>,
    /// RGN-1 / RGN-3: образ — куски файлов (папка дампа, сырой регион), а
    /// не минидамп: сколько байт прочитало открытие (манифесты, страницы
    /// заголовков модулей — дверь rdex; у региона — 0). Диапазон через
    /// границу кусков образ собирает копией (`Image::bytes_at`).
    pieced: Option<u64>,
    /// F24: виды для импортов модулей папки v1, по базе модуля — память с
    /// приложением дампера этого модуля (`.idata2` за `SizeOfImage`,
    /// `snapshot/appendix.rs`); модуля нет — память образа.
    import_views: Vec<(u64, VmMemory)>,
}

impl DumpImage {
    /// Образ из кусков файлов (папка дампа — снимок rdex, сырой регион —
    /// `PieceMemory`), без загрузчика минидампа (кучи, потоки — его двери).
    /// `bytes_read` — сколько байт прочитало открытие.
    pub(crate) fn from_pieces(
        memory: VmMemory,
        bits: u32,
        base: u64,
        end: u64,
        entry_point: Option<u64>,
        read_only: Vec<(u64, u64)>,
        bytes_read: u64,
    ) -> Self {
        Self {
            memory,
            with_disk: None,
            loader: None,
            bits,
            base,
            end,
            entry_point,
            read_only,
            no_disk_image: Vec::new(),
            pieced: Some(bytes_read),
            import_views: Vec::new(),
        }
    }

    /// F24: виды для импортов модулей (см. поле), по базе модуля.
    pub(crate) fn with_import_views(mut self, mut views: Vec<(u64, VmMemory)>) -> Self {
        views.sort_by_key(|(base, _)| *base);
        self.import_views = views;
        self
    }

    /// Память, по которой читаются импорты модуля с базой `base`: у модуля
    /// папки v1 — с его таблицей импорта дампера в `.idata2` за `SizeOfImage`
    /// (rdex держит её вне адресного пространства, HANDOFF §1.6), иначе —
    /// [`Self::memory`].
    pub(crate) fn import_memory(&self, base: u64) -> &dyn MemoryTrait {
        match self.import_views.binary_search_by_key(&base, |(b, _)| *b) {
            Ok(i) => &*self.import_views[i].1,
            Err(_) => self.memory(),
        }
    }

    /// Сколько байт прочитало открытие, если образ — куски файлов.
    pub(crate) fn pieced(&self) -> Option<u64> {
        self.pieced
    }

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

    /// Память для читателей rdex по адресу (`.pdata` модуля): байты дампа,
    /// а у дампа с модулями без страниц — и образы этих модулей с диска.
    /// Загрузчик rdex этого дампа (сам или владелец вида с диска).
    pub(crate) fn loader(&self) -> Option<&MinidumpLoader<'static>> {
        self.loader.as_ref()
    }

    pub(crate) fn memory(&self) -> &dyn MemoryTrait {
        match &self.with_disk {
            Some(view) => view,
            None => &*self.memory,
        }
    }

    /// Байты захваченного диапазона с `addr` до его конца; `None` — `addr`
    /// не захвачен.
    pub(crate) fn bytes_from(&self, addr: u64) -> Option<&[u8]> {
        let region = self.memory().find_region(addr)?;
        let off = usize::try_from(addr.checked_sub(region.address)?).ok()?;
        region.data.get(off..)
    }

    /// `len` байт по `addr`, если `[addr, addr + len)` лежит внутри **одного**
    /// захваченного диапазона. Регион `MinidumpMemory` — это один диапазон
    /// дампа, так что дырка между страницами — `None`.
    pub(crate) fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let end = addr.checked_add(len as u64)?;
        let region = self.memory().find_region(addr)?;
        let region_end = region.address.checked_add(region.data.len() as u64)?;
        if end > region_end {
            return None;
        }
        let off = usize::try_from(addr - region.address).ok()?;
        region.data.get(off..off.checked_add(len)?)
    }

    /// [`Self::bytes_at`] для `Image::bytes_at`: у образа из кусков файлов
    /// (RGN-1, RGN-3) диапазон через границу соседних кусков — копией, если
    /// все его байты есть; у минидампа — только заём, как прежде.
    pub(crate) fn bytes_cow(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        if let Some(b) = self.bytes_at(addr, len) {
            return Some(Cow::Borrowed(b));
        }
        self.pieced?;
        if addr.checked_add(len as u64)? > self.end {
            return None;
        }
        let mut buf = vec![0u8; len];
        self.memory().read(addr, &mut buf).ok()?;
        Some(Cow::Owned(buf))
    }

    /// Сколько байт подряд с `addr` читает `bytes_cow` (не больше `max`):
    /// у минидампа — до конца захваченного диапазона, у кусков файлов — до
    /// конца куска и дальше по кускам встык.
    pub(crate) fn readable_len(&self, addr: u64, max: u64) -> u64 {
        if self.pieced.is_none() {
            return self.bytes_from(addr).map_or(0, |run| (run.len() as u64).min(max));
        }
        let mut at = addr;
        while at - addr < max {
            match self.memory().stretch_at(at) {
                Stretch::Held { end } if end > at => at = end,
                _ => break,
            }
        }
        (at - addr).min(max)
    }

    /// Отрезки байт `[addr, addr + len)` (`Image::stretches` дампа): заём
    /// внутри захваченного диапазона или куска файла, куски встык — одним
    /// отрезком; дырки пропускаются без чтения.
    pub(crate) fn stretches<'a>(&'a self, addr: u64, len: u64, out: &mut Vec<ByteStretch<'a>>) {
        let d = self;
        let end = addr.saturating_add(len);
        let mut at = addr;
        while at < end {
            let Some(run) = d.bytes_from(at) else {
                // Кусок файла, который rdex не одалживает (файл на
                // сетевом томе читается окнами), — копией, по
                // мегабайту.
                if d.pieced().is_some()
                    && let Stretch::Held { end: held } = d.memory().stretch_at(at)
                    && held > at
                {
                    let n = (held.min(end) - at).min(1 << 20);
                    if let Some(bytes) = d.bytes_cow(at, n as usize) {
                        match out.last_mut() {
                            Some(last) if last.addr + last.bytes.len() as u64 == at => {
                                last.bytes.to_mut().extend_from_slice(&bytes);
                            }
                            _ => out.push(ByteStretch {
                                addr: at,
                                bytes: Cow::Owned(bytes.into_owned()),
                                zero_after: 0,
                            }),
                        }
                        at += n;
                        continue;
                    }
                }
                // Дырка: докуда в ней нечего читать, память дампа
                // знает без чтения (`stretch_at`). С R26.3 и вид с
                // образами с диска отвечает `Absent { end }` до
                // следующего захваченного диапазона, куска с диска
                // или границы модуля — не `Unknown` (F12b обходил
                // это своим `next_held_after`, F26 его убрал).
                // `Held` без байт у `bytes_from` — не байты этого
                // обхода, шаг за него; `Unknown` — конец.
                match d.memory().stretch_at(at) {
                    Stretch::Absent { end } | Stretch::Zero { end } | Stretch::Held { end }
                        if end > at =>
                    {
                        at = end;
                        continue;
                    }
                    _ => break,
                }
            };
            let take = run.len().min(usize::try_from(end - at).unwrap_or(usize::MAX));
            // Куски файлов (RGN-1, RGN-3) встык —
            // один отрезок, как куски PE встык.
            match out.last_mut() {
                Some(last) if d.pieced().is_some() && last.addr + last.bytes.len() as u64 == at => {
                    last.bytes.to_mut().extend_from_slice(&run[..take]);
                }
                _ => out.push(ByteStretch {
                    addr: at,
                    bytes: Cow::Borrowed(&run[..take]),
                    zero_after: 0,
                }),
            }
            at = at.saturating_add(take as u64);
        }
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
    let (mut dump, mut sections, modules, guessed) = from_loader(&loader)?;
    cancel.check()?;
    let mut meta = meta_from_loader(&loader, cancel)?;
    meta.guessed_protection = guessed;
    meta.headerless_modules =
        with_disk_images(&mut dump, &mut sections, &modules, &loader, cancel)?;
    dump.loader = Some(loader);
    Ok((dump, sections, modules, meta))
}

/// EXT-1: модули без захваченной страницы заголовков получают образ с диска
/// (см. модуль). Снимок rdex ставится, только если такой модуль есть;
/// каждый такой модуль — куски, которые снимок отдаёт с диска, секциями
/// модуля (по правам своей секции файла, без права записи — «только
/// чтение»: под `IMAGE_STATIC` это байты файла вне диапазонов загрузчика).
/// Проба `cancel` — между модулями (загрузка образа с диска — чтение
/// файла). Снимок, от которого rdex отказался (модули перекрываются, …),
/// образов с диска не даёт: у каждого такого модуля — строка с отказом,
/// старого вида в запасе нет.
fn with_disk_images(
    dump: &mut DumpImage,
    sections: &mut Vec<Section>,
    modules: &[Module],
    loader: &MinidumpLoader<'static>,
    cancel: &Cancel,
) -> Result<Vec<HeaderlessModule>, Cancelled> {
    let mut headerless: Vec<&Module> =
        modules.iter().filter(|m| mapped_headers(&*dump.memory, m.base).is_err()).collect();
    if headerless.is_empty() {
        return Ok(Vec::new());
    }
    // Враждебный список модулей может поставить два модуля на одну базу.
    // Снимок rdex держит на базу один модуль — первый в порядке списка (R27,
    // fix round 1) — и ищет файл только для него; так и здесь: устойчивая
    // сортировка по базе, первый остаётся, о каждом следующем — строка, а не
    // чужой ответ поиска под его именем и не второй набор секций.
    headerless.sort_by_key(|m| m.base);
    let mut kept: Vec<&Module> = Vec::with_capacity(headerless.len());
    for m in headerless {
        match kept.last() {
            Some(first) if first.base == m.base => dump.no_disk_image.push(format!(
                "module image of {} at {:#x} not read from disk: the dump lists {} at the same \
                 base first, and only that module's file was searched",
                file_name_of(&m.name),
                m.base,
                first.name
            )),
            _ => kept.push(m),
        }
    }
    let headerless = kept;
    let snapshot = match loader.snapshot(&DiskImageOptions::default()) {
        Ok(snapshot) => snapshot,
        Err(refusal) => {
            for m in &headerless {
                dump.no_disk_image.push(format!(
                    "module image of {} at {:#x} not read from disk: rdex refused the dump's \
                     process snapshot ({refusal})",
                    file_name_of(&m.name),
                    m.base
                ));
            }
            dump.no_disk_image.sort();
            return Ok(headerless
                .into_iter()
                .map(|m| HeaderlessModule {
                    base: m.base,
                    size: m.size,
                    name: m.name.clone(),
                    from_disk: false,
                })
                .collect());
        }
    };
    let view = snapshot.memory(OriginSet::IMAGE_STATIC);
    let mut captured: Vec<(u64, u64)> = sections.iter().map(|s| (s.start, s.end)).collect();
    captured.sort_unstable();
    let mut out = Vec::with_capacity(headerless.len());
    for m in headerless {
        cancel.check()?;
        let memory = &view;
        let from_disk = mapped_headers(memory, m.base).is_ok();
        if from_disk {
            let name = file_name_of(&m.name);
            for (start, end, permissions) in disk_pieces(memory, &captured, m.base, m.size) {
                sections.push(Section {
                    name: name.to_string(),
                    start,
                    end,
                    executable: permissions.contains(Permission::EXEC),
                });
                if !permissions.contains(Permission::WRITE) {
                    dump.read_only.push((start, end));
                }
                dump.end = dump.end.max(end);
            }
        }
        if !from_disk {
            dump.no_disk_image.push(no_disk_image_line(&snapshot, m));
        }
        out.push(HeaderlessModule { base: m.base, size: m.size, name: m.name.clone(), from_disk });
    }
    dump.no_disk_image.sort();
    out.sort_by_key(|m| m.base);
    // Секции модулей — по адресу внутри своей группы (см. `from_loader`):
    // куски с диска встают среди захваченных диапазонов своих модулей.
    let (mut named, anon): (Vec<Section>, Vec<Section>) =
        std::mem::take(sections).into_iter().partition(|s| !s.name.is_empty());
    named.sort_by_key(|s| s.start);
    named.extend(anon);
    *sections = named;
    dump.read_only.sort_unstable();
    dump.with_disk = Some(view);
    if dump.entry_point.is_none() {
        dump.entry_point = modules.first().and_then(|m| dump.mapped_entry_point(m.base));
    }
    Ok(out)
}

/// Сколько путей поиска назвать в строке о модуле без образа; остальные —
/// числом. Поиск rdex пробует не больше `1 + 2 × MAX_SYMBOL_STORES` путей.
const SEARCHED_SHOWN: usize = 4;

/// Строка диагностики о модуле без страницы заголовков, которому снимок
/// образа с диска не дал: ответ **того же** поиска, которым снимок искал
/// файл модуля (F15, R27; снимок ищет модуль один раз за жизнь, и чтение
/// заголовков в `with_disk_images` его уже сделало). Второго поиска нет.
/// `NoFileMatches` — где искал (`PE0070`); `Refused` — отказ rdex его
/// текстом и кодом, где у отказа есть код (`PE0077` — путь дампа не
/// открыт по форме, `PE0071` — файл другой сборки), иначе текстом;
/// `SetAsideByLayout` — файл той сборки, но таблица секций, которую
/// захватил дамп, другая (`PE0262`); `NoIdentity` — модулю не к чему
/// привязать файл. `Found` при непрочитанных заголовках и `NotSearchedYet`
/// после чтения не ожидаются — но если будут, строка говорит это прямо.
fn no_disk_image_line(snapshot: &ProcessSnapshot, m: &Module) -> String {
    let outcome = snapshot.module_at(m.base).map(|module| module.file_outcome_if_searched());
    let why = match outcome {
        Some(DiskImageOutcome::NoFileMatches { searched, stores_not_searched }) => {
            let mut list = searched
                .iter()
                .take(SEARCHED_SHOWN)
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            if searched.len() > SEARCHED_SHOWN {
                list.push_str(&format!(", …and {} more", searched.len() - SEARCHED_SHOWN));
            }
            if list.is_empty() {
                list.push_str("nothing");
            }
            let mut line = format!(
                "no file on this machine matches the dump's record of {} (PE0070; searched: \
                 {list}",
                m.name
            );
            if *stores_not_searched > 0 {
                line.push_str(&format!(
                    "; {stores_not_searched} symbol store(s) past the limit not searched"
                ));
            }
            line.push(')');
            line
        }
        Some(DiskImageOutcome::Refused(refusal)) => match refusal_code(refusal) {
            Some(code) => format!("{refusal} ({code})"),
            None => refusal.to_string(),
        },
        Some(DiskImageOutcome::Found { path, .. }) => format!(
            "rdex matched {} to the dump's record, but the dump's snapshot served no headers \
             from it",
            path.display()
        ),
        Some(DiskImageOutcome::SetAsideByLayout { path, difference, .. }) => format!(
            "{} has the module's identity, but the section table the dump captured differs \
             from the file's (PE0262: {difference})",
            path.display()
        ),
        Some(DiskImageOutcome::NoIdentity) => "the dump holds no identity of the module to hold \
                                               a file to (PE0278)"
            .to_owned(),
        Some(DiskImageOutcome::NotSearchedYet) => {
            "the dump's snapshot has not searched for its file (rdex answered NotSearchedYet)"
                .to_owned()
        }
        Some(other) => format!("rdex answered an outcome VectRE does not know yet: {other:?}"),
        None => "the dump's snapshot lists no module at this base".to_owned(),
    };
    format!("module image of {} at {:#x} not read from disk: {why}", file_name_of(&m.name), m.base)
}

/// Код заметки rdex для отказа, у которого он есть (`docs` rdex,
/// `diagnostics.rs`): путь дампа не открыт по форме — `PE0077`, файл не та
/// сборка — `PE0071`. Константы кодов не в фасаде, поэтому строками.
fn refusal_code(refusal: &DiskImageRefusal) -> Option<&'static str> {
    match refusal {
        DiskImageRefusal::RecordedPathRefused { .. } => Some("PE0077"),
        DiskImageRefusal::IdentityMismatch { .. } => Some("PE0071"),
        _ => None,
    }
}

/// Строки диагностики образа о модулях без страницы заголовков: сколько
/// пришло с диска и скольким образа не нашлось — по строке, до восьми имён
/// в каждой. Пусто у полного дампа.
pub(crate) fn headerless_lines(modules: &[HeaderlessModule]) -> Vec<String> {
    let names = |from_disk: bool| -> (usize, String) {
        let all: Vec<&str> = modules
            .iter()
            .filter(|m| m.from_disk == from_disk)
            .map(|m| file_name_of(&m.name))
            .collect();
        let mut list = all.iter().take(8).copied().collect::<Vec<_>>().join(", ");
        if all.len() > 8 {
            list.push_str(&format!(", …and {} more", all.len() - 8));
        }
        (all.len(), list)
    };
    let mut out = Vec::new();
    let (n, list) = names(true);
    if n > 0 {
        out.push(format!(
            "{n} module(s) read from their image on disk — the dump holds no page of their \
             headers; rdex matched the file's TimeDateStamp, SizeOfImage and RSDS to the dump's \
             record and its section table to the captured one; writable sections and the \
             ranges the loader writes (the IAT, load-config slots, the cookie, …) stay \
             unmapped: {list}"
        ));
    }
    let (n, list) = names(false);
    if n > 0 {
        out.push(format!(
            "{n} module(s) have no page of their headers in the dump and no matching image on \
             this machine (the recorded path, then _NT_SYMBOL_PATH's local stores) — not read: \
             {list}"
        ));
    }
    out
}

/// Куски `[base, base + size)`, которые `memory` отдаёт **не** из дампа
/// (`captured` — захваченные диапазоны, по возрастанию): образ модуля с
/// диска, с правами своей секции. Где снимок молчит (секция с правом
/// записи, диапазоны загрузчика, зазоры), он сам говорит без чтения, докуда
/// (`Stretch::Absent`); иначе — шаг к следующей странице.
fn disk_pieces(
    memory: &dyn MemoryTrait,
    captured: &[(u64, u64)],
    base: u64,
    size: u64,
) -> Vec<(u64, u64, Permission)> {
    let end = base.saturating_add(size);
    let mut out: Vec<(u64, u64, Permission)> = Vec::new();
    let mut at = base;
    while at < end {
        let i = captured.partition_point(|&(s, _)| s <= at);
        if let Some(&(_, e)) = i.checked_sub(1).map(|i| &captured[i]).filter(|r| at < r.1) {
            at = e;
            continue;
        }
        if let Some(region) = memory.find_region(at) {
            let stop = region
                .address
                .saturating_add(region.data.len() as u64)
                .min(end)
                .min(captured.get(i).map_or(u64::MAX, |r| r.0));
            if stop <= at {
                break;
            }
            match out.last_mut() {
                Some(last) if last.1 == at && last.2.bits() == region.permissions.bits() => {
                    last.1 = stop;
                }
                _ => out.push((at, stop, region.permissions)),
            }
            at = stop;
            continue;
        }
        // R26.3: снимок знает без чтения, докуда не отдаёт ничего (`Absent`
        // — и `.data`, и IAT, и зазор) — шаг сразу туда, не по странице.
        at = match memory.stretch_at(at) {
            Stretch::Absent { end } | Stretch::Zero { end } if end > at => end,
            _ => (at | 0xFFF).saturating_add(1),
        };
    }
    out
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
    // F30 (rdex FACTS 27, R8 повтор): раскрутка отменяется изнутри.
    let call_stacks = loader.thread_stacks_all_with(STACK_FRAMES_CAP, &cancel.read_options())?;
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
        // Заполняет `open_path` (`with_disk_images`).
        headerless_modules: Vec::new(),
        snapshot: None,
        region: None,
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
    // диапазонов на сотни модулей); RV-B (20): верно и при вложенных.
    let by_base = ModuleIndex::new(&modules);
    let mut named: Vec<Section> = Vec::with_capacity(modules.len() * 4);
    let mut anon: Vec<Section> = Vec::with_capacity(regions.len());
    let mut guessed = GuessedProtection::default();
    let mut read_only: Vec<(u64, u64)> = Vec::new();
    for region in &regions {
        let (start, end) = (region.start(), region.end());
        let executable = region.permissions().contains(Permission::EXEC);
        let source = region.protection_source();
        if source.is_guess() {
            guessed.regions += 1;
            guessed.executable += usize::from(executable);
        }
        guessed.no_info_stream |= matches!(source, ProtectionSource::NoInfoStream);
        if !source.is_guess() && !region.permissions().contains(Permission::WRITE) {
            read_only.push((start, end));
        }
        let name = by_base
            .find(&modules, start)
            .map(|i| file_name_of(&modules[i].name).to_string())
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

    let mut dump = DumpImage {
        memory,
        with_disk: None,
        loader: None,
        bits,
        base,
        end,
        entry_point: None,
        read_only,
        no_disk_image: Vec::new(),
        pieced: None,
        import_views: Vec::new(),
    };
    dump.entry_point = modules.first().and_then(|m| dump.mapped_entry_point(m.base));
    Ok((dump, sections, modules, guessed))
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
