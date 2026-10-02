use std::borrow::Cow;
use std::path::Path;

use rdex::facts::{
    ByteSource as _, Chunk, FunctionMap, GapKind, LoadNote, MAX_IMAGE_SIZE, ModuleInfo,
    ParsedImage, PeImage, PeLoadError, PeRttiError, Stretch, TypeInfo, is_cancelled,
    read_pe_exports_from_memory, recover_types_from_memory_with, recover_types_with,
};

use crate::cancel::{Cancel, Cancelled};
use crate::directories::{self, ExportedSymbol, FunctionBounds};
use crate::minidump::{self, DumpImage};
use crate::module_index::ModuleIndex;
use crate::seeds::{self, SeedEntry};

/// Почему открытие образа может не состояться.
///
/// Один вариант, а не десять: вызывающему нужно знать, что файл не разобран,
/// а подробность живёт в тексте. Разбирать причину программно некому.
#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("not a usable PE image: {0}")]
    NotAPe(String),
    #[error("not a usable minidump: {0}")]
    NotAMinidump(String),
    /// Открытие остановила проба [`Cancel`] (R8: вкладку закрыли, пул
    /// остановлен) — не отказ образа: тот же файл без пробы откроется.
    #[error("opening was cancelled")]
    Cancelled,
}

impl From<Cancelled> for ImageError {
    fn from(_: Cancelled) -> Self {
        ImageError::Cancelled
    }
}

/// Одна секция образа в адресах, а не в RVA.
#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub executable: bool,
}

impl Section {
    pub fn contains(&self, addr: u64) -> bool {
        (self.start..self.end).contains(&addr)
    }
}

/// Модуль: сам PE или запись из списка модулей minidump.
#[derive(Debug, Clone)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub size: u64,
}

/// Отрезок байт, которые образ держит ([`Image::stretches`]).
#[derive(Debug, Clone)]
pub struct ByteStretch<'a> {
    /// Адрес первого байта.
    pub addr: u64,
    /// Байты: заём, если отрезок — один кусок образа.
    pub bytes: Cow<'a, [u8]>,
    /// Сколько байт заполнения нулями идёт сразу за отрезком (PE: хвост
    /// секции за её сырыми данными). Скан, которому нужен байт за концом
    /// (пара UTF-16, слот указателя), читает их как нули.
    pub zero_after: u64,
}

/// Разрыв `slice`, за которым байты всё же читаются (`read_into`): нули,
/// соседний кусок встык, слово, записанное загрузчиком, байты без заёма.
fn gap_is_readable(kind: GapKind) -> bool {
    matches!(kind, GapKind::Zero | GapKind::Split | GapKind::Relocated | GapKind::Unlent)
}

pub(crate) enum Inner {
    Pe(Box<PeImage>),
    Dump(DumpImage),
}

/// Статический read-only вид образа.
pub struct Image {
    pub(crate) inner: Inner,
    sections: Vec<Section>,
    /// Исполняемые диапазоны по возрастанию, слитые встык (IMG-2):
    /// `is_executable` зовут на каждую инструкцию, а секций у дампа — тысячи.
    exec: Vec<(u64, u64)>,
    /// Память, которую программа писать не может, по возрастанию, слитая:
    /// секции PE без `IMAGE_SCN_MEM_WRITE`, регионы дампа без права записи
    /// с известными правами ([`Self::is_read_only`]).
    read_only: Vec<(u64, u64)>,
    modules: Vec<Module>,
    /// Модуль по адресу (RV-B, находки 20 и 22): двоичный поиск, верный и
    /// при вложенных модулях битого дампа.
    module_index: ModuleIndex,
    /// Прочитано при открытии: экспорты (PE — rdex; дамп — reader по
    /// mapped-заголовкам, см. `exports.rs`), границы `.pdata`, и что
    /// пришлось обойти или что rdex отказался читать — по строке на причину,
    /// текст загрузчика как есть. `Arc<Image>` в salsa — неизменяемые данные.
    exports: Vec<ExportedSymbol>,
    bounds: Vec<FunctionBounds>,
    /// Семена функций из таблиц загрузчика (TLS/CFG/SEH/EH/scope): их
    /// адреса `queries::functions` добавляет в начальный список семян
    /// `discover_functions`, помимо `entry_point()` и `exports()`.
    /// PE — заполняется в `open_pe` через [`crate::seeds::seeds_of_pe`];
    /// дамп — пусто.
    seeds: Vec<SeedEntry>,
    /// Импорты (обычные и отложенные), по возрастанию `iat_addr`. PE —
    /// прочитаны один раз в `open_pe` (IMG-5); дамп — каждого модуля с
    /// захваченными заголовками, с `importer` (R2).
    imports: Vec<crate::imports::Import>,
    diagnostics: Vec<String>,
    /// Метаданные писателя дампа (`CommentStreamA/W`, `MiscInfoStream`).
    /// Заполняется в [`open_minidump_path`]; для PE — [`None`], и UI
    /// пропускает соответствующие строки баннера.
    dump_meta: Option<crate::minidump::DumpMeta>,
    /// Директории PE, прочитанные в `open_pe` один раз (IMG-5, R1), — как
    /// их отдал rdex, с отказами. Держатся ради [`Image::parsed`]: карта
    /// функций rdex (`FunctionMap::of_parsed`, R7) строится из них, не
    /// читая файл второй раз. У дампа `None`.
    pe_directories: Option<Box<directories::PeDirectories>>,
}

/// Что читается по модулям дампа: экспорты, `.pdata`, импорты, диагностика.
type DumpDirectories =
    (Vec<ExportedSymbol>, Vec<FunctionBounds>, Vec<crate::imports::Import>, Vec<String>);

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Самый большой PE-файл, который [`Image::open_path`] читает в память:
/// дважды `rdex::limits::MAX_IMAGE_SIZE` (1 GiB) — образ больше этого rdex
/// всё равно отвергнет, а запас сверху — на оверлей и сертификаты, которые
/// лежат в файле за секциями.
pub const MAX_PE_FILE_SIZE: u64 = 2 * MAX_IMAGE_SIZE;

/// Отказ по имени для файла больше [`MAX_PE_FILE_SIZE`] — до чтения.
fn check_pe_file_size(len: u64) -> Result<(), ImageError> {
    if len > MAX_PE_FILE_SIZE {
        return Err(ImageError::NotAPe(format!(
            "file is {len} bytes, more than the {MAX_PE_FILE_SIZE}-byte cap for a PE file (twice rdex's MAX_IMAGE_SIZE)"
        )));
    }
    Ok(())
}

/// Слить семена таблиц загрузчика (`seeds`, по возрастанию адреса, без
/// дублей) с семенами таблиц указателей (`pointer`, так же). Адрес, который
/// есть в обоих, остаётся за `seeds`: GuardCf / TlsCallback / SeHandler
/// специфичнее, чем «просто слот таблицы».
///
/// IMG-4: раньше дубль искался `binary_search` по вектору, в который тут же
/// дописывались элементы — отсортированным он уже не был, и поиск мог и
/// пропустить дубль, и потерять слот. Теперь поиск — по исходному срезу.
fn merge_seeds(seeds: Vec<SeedEntry>, pointer: Vec<SeedEntry>) -> Vec<SeedEntry> {
    let extra: Vec<SeedEntry> = pointer
        .into_iter()
        .filter(|p| seeds.binary_search_by_key(&p.addr, |s| s.addr).is_err())
        .collect();
    let mut merged = seeds;
    merged.extend(extra);
    merged.sort_by_key(|s| s.addr);
    merged.dedup_by_key(|s| s.addr);
    merged
}

/// Исполняемые секции как отсортированные непересекающиеся диапазоны:
/// соседние и пересекающиеся слиты (у PE секции не пересекаются, у дампа
/// пересечение отвергает загрузчик, но множество адресов от слияния не
/// меняется в любом случае).
fn exec_ranges(sections: &[Section]) -> Vec<(u64, u64)> {
    merged_ranges(sections.iter().filter(|s| s.executable).map(|s| (s.start, s.end)).collect())
}

/// Полуинтервалы `[start, end)` по возрастанию, соседние и пересекающиеся
/// слиты, пустые выброшены: вход [`in_ranges`].
fn merged_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|&(start, end)| start < end);
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

/// `addr` внутри одного из [`merged_ranges`]: последний диапазон,
/// начинающийся не позже `addr`, — единственный кандидат.
/// `a` без `b` (оба слиты и по возрастанию, [`merged_ranges`]).
fn ranges_minus(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::with_capacity(a.len());
    for &(start, end) in a {
        let mut at = start;
        for &(bs, be) in b {
            if be <= at || bs >= end {
                continue;
            }
            if bs > at {
                out.push((at, bs));
            }
            at = at.max(be);
            if at >= end {
                break;
            }
        }
        if at < end {
            out.push((at, end));
        }
    }
    out
}

/// `[addr, addr + len)` целиком внутри одного диапазона `ranges` (слитых).
fn span_in_ranges(ranges: &[(u64, u64)], addr: u64, len: u64) -> bool {
    let Some(last) = addr.checked_add(len.max(1) - 1) else {
        return false;
    };
    let i = ranges.partition_point(|&(start, _)| start <= addr);
    i.checked_sub(1).is_some_and(|i| last < ranges[i].1)
}

fn in_ranges(ranges: &[(u64, u64)], addr: u64) -> bool {
    let i = ranges.partition_point(|&(start, _)| start <= addr);
    i.checked_sub(1).is_some_and(|i| addr < ranges[i].1)
}

/// Секция модуля дампа: `(начало, конец, исполняемая)`.
type SectionSpan = (u64, u64, bool);

/// Секции модуля дампа с базой `base` по его таблице секций в захваченной
/// памяти: `(начало, конец, исполняемая)`. Заголовки проверяет rdex
/// (`mapped_headers`); таблица — `SizeOfOptionalHeader` байт за
/// опциональным заголовком, по 40 байт на секцию. `None` — заголовков нет
/// или таблица не захвачена.
fn module_section_spans(image: &Image, d: &DumpImage, base: u64) -> Option<Vec<SectionSpan>> {
    let h = rdex::facts::mapped_headers(d.memory(), base).ok()?;
    let opt = base.checked_add(u64::from(h.optional_header_rva))?;
    let opt_size = image.bytes_at(opt.checked_sub(4)?, 2)?;
    let opt_size = u64::from(u16::from_le_bytes([opt_size[0], opt_size[1]]));
    let n = usize::from(h.section_count);
    let table = image.bytes_at(opt.checked_add(opt_size)?, n.checked_mul(40)?)?;
    let rd = |e: &[u8], i: usize| u32::from_le_bytes([e[i], e[i + 1], e[i + 2], e[i + 3]]);
    let spans: Vec<SectionSpan> = table
        .as_chunks::<40>()
        .0
        .iter()
        .filter_map(|e| {
            let size = rd(e, 8).max(rd(e, 16));
            let start = base.checked_add(u64::from(rd(e, 12)))?;
            let end = start.checked_add(u64::from(size).next_multiple_of(0x1000))?;
            (size != 0).then_some((start, end, rd(e, 36) & IMAGE_SCN_MEM_EXECUTE != 0))
        })
        .collect();
    Some(disjoint_spans(spans))
}

/// Секции модуля как непересекающиеся куски по возрастанию начала: каждый
/// адрес — за первой (по `(начало, конец, исполняемая)`) секцией, которая
/// его содержит, как отвечал прежний линейный `find`. Таблица из файла:
/// у враждебной секции пересекаются и вкладываются, а `NumberOfSections` —
/// до 65535, и поиск по кускам — двоичный (RV-B, находка 12).
fn disjoint_spans(mut spans: Vec<SectionSpan>) -> Vec<SectionSpan> {
    spans.sort_unstable();
    let mut out: Vec<SectionSpan> = Vec::with_capacity(spans.len());
    let mut floor = 0u64;
    for (start, end, exec) in spans {
        let start = start.max(floor);
        if start < end {
            out.push((start, end, exec));
            floor = end;
        }
    }
    out
}

/// Кусок `[at, …)` региона `s` модуля с концом `module_end` по его
/// [`disjoint_spans`]: конец куска и исполняемость. Внутри секции — до её
/// конца, с её правами; в зазоре или в заголовках — данные до следующей
/// секции; за концом модуля — остаток региона как есть.
fn region_piece(s: &Section, module_end: u64, spans: &[SectionSpan], at: u64) -> (u64, bool) {
    if at >= module_end {
        return (s.end, s.executable);
    }
    let i = spans.partition_point(|x| x.0 <= at);
    match i.checked_sub(1).map(|i| spans[i]).filter(|x| at < x.1) {
        Some((_, end, exec)) => (end.min(s.end), exec),
        None => {
            let next = spans.get(i).map_or(module_end, |x| x.0);
            (next.min(module_end).min(s.end), false)
        }
    }
}

/// Сигнатура minidump: little-endian `MDMP`.
const MINIDUMP_MAGIC: &[u8; 4] = b"MDMP";

impl Image {
    /// Разобрать `file` и отобразить его по предпочитаемой базе.
    ///
    /// Предпочитаемая база — намеренно: аналитик смотрит на адреса из образа, и
    /// молча переехавший образ печатал бы адреса, не совпадающие ни с чем.
    ///
    /// Байты, не путь: PE, включая `.sys` (подсистема Native). Сигнатура
    /// `MDMP` — отказ по имени: дамп открывается через
    /// [`open_path`](Self::open_path).
    pub fn open(file: &[u8]) -> Result<Self, ImageError> {
        Self::open_bytes(file)
    }

    /// Основной вход. `MDMP` → rdex `MinidumpLoader::load(path)`: файл
    /// отображается, не копируется. Иначе — PE: файл читается целиком и
    /// разбирается `PeImage::load`, как из байтов.
    pub fn open_path(path: &Path) -> Result<Self, ImageError> {
        Self::open_path_with(path, &Cancel::none())
    }

    /// [`open_path`](Self::open_path), которое можно остановить (R8):
    /// долгие двери rdex (таблицы указателей, семена scope/C++ EH, скрытые
    /// модули дампа) идут с пробой `cancel`, а обход модулей дампа
    /// спрашивает её между модулями. Поднятая проба —
    /// [`ImageError::Cancelled`], образа нет. Без пробы — то же, что
    /// `open_path`, байт в байт (`rdex_parity`).
    pub fn open_path_with(path: &Path, cancel: &Cancel) -> Result<Self, ImageError> {
        let mut magic = [0u8; 4];
        let sniff = std::fs::File::open(path).and_then(|mut f| {
            use std::io::Read as _;
            f.read_exact(&mut magic)
        });
        if let Err(e) = sniff {
            return Err(ImageError::NotAPe(format!("reading {}: {e}", path.display())));
        }
        if &magic == MINIDUMP_MAGIC {
            return Self::open_minidump_path(path, cancel);
        }
        // IMG-12: размер — до чтения. PE читается целиком в память, и
        // многогигабайтный файл (или устройство/символьная ссылка на него)
        // иначе стоил бы всей памяти раньше первой проверки заголовка.
        let len = std::fs::metadata(path)
            .map_err(|e| ImageError::NotAPe(format!("reading {}: {e}", path.display())))?
            .len();
        check_pe_file_size(len).map_err(|e| match e {
            ImageError::NotAPe(why) => ImageError::NotAPe(format!("{}: {why}", path.display())),
            other => other,
        })?;
        let file = std::fs::read(path)
            .map_err(|e| ImageError::NotAPe(format!("reading {}: {e}", path.display())))?;
        Self::open_pe(&file, cancel)
    }

    /// То же, что [`open`](Self::open): байты, не путь. Дамп из байтов не
    /// открывается — rdex отображает файл, а копировать дамп в память ради
    /// разбора значило бы ровно то, от чего эта стадия ушла.
    pub fn open_bytes(file: &[u8]) -> Result<Self, ImageError> {
        Self::open_bytes_with(file, &Cancel::none())
    }

    /// [`open_bytes`](Self::open_bytes) с пробой отмены — как
    /// [`open_path_with`](Self::open_path_with).
    pub fn open_bytes_with(file: &[u8], cancel: &Cancel) -> Result<Self, ImageError> {
        if file.starts_with(MINIDUMP_MAGIC) {
            return Err(ImageError::NotAMinidump(
                "a minidump is opened by path (Image::open_path): rdex maps the file, it does not copy it"
                    .into(),
            ));
        }
        Self::open_pe(file, cancel)
    }

    fn open_minidump_path(path: &Path, cancel: &Cancel) -> Result<Self, ImageError> {
        let (dump, sections, modules, meta) = minidump::open_path(path, cancel)?;
        let read_only = merged_ranges(dump.read_only.clone());
        let mut image = Self {
            inner: Inner::Dump(dump),
            exec: exec_ranges(&sections),
            read_only,
            sections,
            module_index: ModuleIndex::new(&modules),
            modules,
            exports: Vec::new(),
            bounds: Vec::new(),
            // Дамп: таблицы загрузчика семян отдельно не читаем — их
            // структуры лежат в отдельных модулях дампа, а не в едином
            // образе; для B2/D их можно вернуть отдельным проходом.
            seeds: Vec::new(),
            imports: Vec::new(),
            diagnostics: Vec::new(),
            dump_meta: Some(meta),
            pe_directories: None,
        };
        let (exports, bounds, imports, mut diagnostics) = image.dump_directories(cancel)?;
        if let Some(meta) = &image.dump_meta {
            diagnostics.extend(minidump::headerless_lines(&meta.headerless_modules));
        }
        // F26 (R26.3): почему у модуля нет образа с диска — строкой на модуль.
        if let Inner::Dump(d) = &mut image.inner {
            diagnostics.append(&mut d.no_disk_image);
        }
        image.exports = exports;
        image.bounds = bounds;
        image.imports = imports;
        image.diagnostics = diagnostics;
        Ok(image)
    }

    /// Экспорты, `.pdata` и импорты каждого модуля дампа, у которого
    /// читаются заголовки — захваченные или с диска (EXT-1, `minidump.rs`) —
    /// все через rdex. Модуль без них пропускается здесь молча: сколько таких
    /// и почему, говорит одна строка `minidump::headerless_lines`, а не сотня
    /// «does not begin with MZ». В диагностику попадает только
    /// директория, которая есть и отвергнута. Экспорты — по возрастанию
    /// ординала (как у PE); импорты — по возрастанию `iat_addr` (слоты разных
    /// модулей не пересекаются: не пересекаются сами модули).
    ///
    /// R8: модулей у дампа сотни, и каждый — три чтения rdex; проба
    /// `cancel` спрашивается перед каждым модулем.
    fn dump_directories(&self, cancel: &Cancel) -> Result<DumpDirectories, Cancelled> {
        let Inner::Dump(dump) = &self.inner else {
            return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new()));
        };
        let mut exports = Vec::new();
        let mut bounds = Vec::new();
        let mut imports = Vec::new();
        let mut diagnostics = Vec::new();
        // P2c: слоты IAT без таблицы имён rdex называет по адресу через
        // экспорты модулей дампа. Экспорты читаются по требованию — только
        // модуля, в который смотрит такой слот (таких слотов в дампе единицы).
        let modules: Vec<ModuleInfo> = self
            .modules
            .iter()
            .map(|m| ModuleInfo {
                name: m.name.clone(),
                base_address: m.base,
                size: m.size,
                path: Some(m.name.clone()),
            })
            .collect();
        let exports_of =
            |module_base: u64| read_pe_exports_from_memory(dump.memory(), module_base).ok();
        let dump_exports =
            crate::imports::DumpExports { modules: &modules, exports_of: &exports_of };
        for m in &self.modules {
            cancel.check()?;
            if self.bytes_at(m.base, 2).as_deref() != Some(b"MZ") {
                continue;
            }
            let (read, notes) =
                crate::exports::exports_of_dump_module(dump.memory(), &m.name, m.base);
            exports.extend(read.items);
            diagnostics.extend(notes);
            diagnostics.extend(read.refused);
            let read = directories::bounds_of_dump_module(dump.memory(), &m.name, m.base);
            bounds.extend(read.items);
            diagnostics.extend(read.refused);
            let read = crate::imports::imports_of_dump_module(
                dump.memory(),
                &m.name,
                m.base,
                &dump_exports,
            );
            imports.extend(read.items);
            diagnostics.extend(read.refused);
        }
        exports.sort_by_key(|s: &ExportedSymbol| s.ordinal);
        imports.sort_by_key(|i: &crate::imports::Import| i.iat_addr);
        Ok((exports, bounds, imports, diagnostics))
    }

    /// Экспорты образа по возрастанию ординала. PE — через rdex
    /// (форвардеры пропущены, слот с RVA 0 — дыра); модули дампа — по их
    /// отображённым заголовкам. Отказ rdex — в [`diagnostics`](Self::diagnostics).
    /// Без копии (IMG-11): у DLL их тысячи, а вызывающие спрашивают на
    /// каждый запрос; прежний копирующий `exports()` удалён.
    pub fn exports_slice(&self) -> &[ExportedSymbol] {
        &self.exports
    }

    /// Границы функций из директории исключений (x64 `.pdata`) как объявлены;
    /// у x86 пусто. Без копии (IMG-11): у больших x64-образов — десятки
    /// тысяч записей.
    pub fn function_bounds_slice(&self) -> &[FunctionBounds] {
        &self.bounds
    }

    /// Импорты образа — обычные и отложенные (`delay`) — по возрастанию
    /// `iat_addr`, без копии (IMG-11).
    ///
    /// PE: прочитаны один раз при открытии. Образ без директории импорта —
    /// пустой список, не ошибка; таблица, которую rdex не смог прочитать, —
    /// тоже пустой список (для этой директории), а причина — строкой в
    /// [`diagnostics`](Self::diagnostics) (IMG-9). Minidump: импорты каждого
    /// модуля, чья заголовочная страница захвачена, с
    /// [`Import::importer`](crate::Import::importer) (R2).
    pub fn imports_slice(&self) -> &[crate::imports::Import] {
        &self.imports
    }

    /// Семена функций из таблиц загрузчика (TLS-callbacks,
    /// `GuardCFFunctionTable`, `GuardEHContinuationTable`,
    /// `GuardLongJumpTargetTable`, `SEHandlerTable`, `__try`-scope
    /// funclets) — то, до чего обходу от вызовов не дойти самому. У
    /// дампа пусто. Читает `rdex::pe_seeds` в `open_pe`; отказы rdex —
    /// в [`diagnostics`](Self::diagnostics).
    pub fn seed_entries(&self) -> &[SeedEntry] {
        &self.seeds
    }

    /// Что загрузчик обошёл или отказался читать, но без чего образ
    /// разбирается: битая цепочка релокаций (анализ идёт по предпочитаемой
    /// базе, они не нужны), директория экспортов или `.pdata`, которую rdex
    /// отверг, — по строке на причину, текст rdex как есть. Пусто — всё
    /// прочитано. Не ошибка открытия: директория, которая коду не нужна, не
    /// закрывает образ; но и молчать о ней нельзя.
    /// Метаданные писателя дампа (`CommentStreamA/W`, `MiscInfoStream`),
    /// если образ — minidump. Для PE — [`None`]. UI показывает Comment /
    /// PID / times в баннере вкладки, когда это `Some`.
    #[must_use]
    pub fn dump_meta(&self) -> Option<&crate::minidump::DumpMeta> {
        self.dump_meta.as_ref()
    }

    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }

    fn open_pe(file: &[u8], cancel: &Cancel) -> Result<Self, ImageError> {
        let mut diagnostics = Vec::new();
        let pe = match PeImage::load(file) {
            Ok(pe) => pe,
            // IMG-6: типизированный отказ rdex, не текст сообщения.
            Err(e)
                if matches!(
                    e.downcast_ref::<PeLoadError>(),
                    Some(PeLoadError::MalformedRelocations { .. })
                ) =>
            {
                // Дамп, сохранённый как PE: релокации уже применены и цепочка
                // битая. По предпочитаемой базе они не нужны — открываем без них.
                let stripped = crate::relocs::without_relocation_directory(file)
                    .ok_or_else(|| ImageError::NotAPe(e.to_string()))?;
                let pe = PeImage::load(&stripped).map_err(|e2| {
                    ImageError::NotAPe(format!("{e2} (after ignoring the relocation table: {e})"))
                })?;
                diagnostics.push(format!("relocation table ignored: {e}"));
                pe
            }
            Err(e) => return Err(ImageError::NotAPe(e.to_string())),
        };
        let base = pe.base();

        // Арифметика адресов секций — checked, и это не педантизм.
        // `base` — это `OptionalHeader.ImageBase`, взятый из файла как есть:
        // нижележащий загрузчик его величину ничем не ограничивает. Образ,
        // объявивший базу у самого потолка `u64`, при обычном `+` роняет нас
        // паникой переполнения в debug и молча заворачивает адреса в release.
        // Спек §6.5 не оставляет тут выбора: паника в `vect-image` — баг
        // уровня CVE.
        //
        // Отказ целиком, а не пропуск отдельной секции: секция, чей диапазон
        // не помещается в адресное пространство, недостижима, и молчаливое
        // выбрасывание заставило бы `is_executable` врать про остальной файл.
        let mut sections = Vec::with_capacity(pe.sections().len());
        let (mut ro, mut rw) = (Vec::new(), Vec::new());
        for s in pe.sections() {
            let start = base.checked_add(u64::from(s.rva)).ok_or_else(|| {
                ImageError::NotAPe(format!(
                    "section {:?} starts past the end of the address space",
                    s.name
                ))
            })?;
            let end = start.checked_add(u64::from(s.mapped_size)).ok_or_else(|| {
                ImageError::NotAPe(format!(
                    "section {:?} ends past the end of the address space",
                    s.name
                ))
            })?;
            if s.characteristics & IMAGE_SCN_MEM_WRITE != 0 {
                rw.push((start, end));
            } else {
                ro.push((start, end));
            }
            sections.push(Section {
                name: s.name.clone(),
                start,
                end,
                executable: s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
            });
        }
        let read_only = ranges_minus(&merged_ranges(ro), &merged_ranges(rw));

        let size = pe.image().len() as u64;
        // IMG-7: конец образа — тоже из файла (`ImageBase + SizeOfImage`);
        // `end()` и `bytes_at` полагаются на то, что он помещается в `u64`.
        if base.checked_add(size).is_none() {
            return Err(ImageError::NotAPe(format!(
                "image at {base:#x} of {size:#x} bytes ends past the end of the address space"
            )));
        }
        let modules = vec![Module { name: String::new(), base, size }];
        // IMG-5: каждая директория — один раз; читатели ниже делят результат.
        let dirs = directories::PeDirectories::read(&pe);
        cancel.check()?;
        let exports = directories::exports_of_pe(&pe, &dirs.exports);
        let export_notes = directories::export_note_lines(&dirs.export_notes, "export directory");
        let bounds = directories::bounds_of_pe(&pe, &dirs.pdata);
        // R1: читатели семян rdex берут директории из `dirs`, не читая их
        // снова. `parsed` занимает `pe` и `dirs` — живёт только в этом блоке:
        // ниже `pe` переезжает в `Inner::Pe`.
        let (seeds, ptr_seeds) = {
            let parsed = dirs.parsed(&pe);
            let seeds = seeds::seeds_of_pe(&parsed, &dirs, cancel)?;
            let ptr_seeds = seeds::pointer_table_seeds_of_pe(&parsed, &dirs, cancel)?;
            // Не `debug_assert!`: `never_panics` и fuzz `image_open` идут в
            // debug, и на враждебном входе rdex вправе отбросить таблицу.
            // Строка диагностики; `rdex_parity` и корпус требуют её отсутствия.
            if !parsed.discarded().is_empty() {
                diagnostics.push(format!(
                    "rdex discarded the exception table VectRE read: {}",
                    parsed.discarded().join("; ")
                ));
            }
            (seeds, ptr_seeds)
        };
        let imports = crate::imports::imports_of_pe(base, &dirs);
        diagnostics.extend(export_notes);
        diagnostics.extend(exports.refused);
        diagnostics.extend(bounds.refused);
        diagnostics.extend(seeds.refused);
        diagnostics.extend(ptr_seeds.refused);
        diagnostics.extend(imports.refused);
        // F12b: что сказал обход цепочки релокаций — заметки rdex (`PE1015`,
        // `PE1001`, … — все, с кодом) и отказ (`SitesPastFile` и прочие) —
        // строками здесь, а не только в `PointerRelocations::refused`,
        // которого баннер не видит. Обход ограничен половиной файла (rdex).
        cancel.check()?;
        let bits = if pe.is_64_bit() { 64 } else { 32 };
        let mut scratch = Vec::new();
        for line in crate::relocs::pointer_sites(base, &pe, bits, &mut scratch) {
            diagnostics.push(format!("relocation directory: {line}"));
        }
        drop(scratch);
        // Заметки самой загрузки (`PE1011`, …), кроме `PE1003` («цепочка не
        // читалась» — у загрузки по предпочитаемой базе она всегда такая, а
        // читает её обход выше, со своими заметками).
        diagnostics.extend(
            pe.load_notes()
                .iter()
                .filter(|n| !matches!(n, LoadNote::RelocationsNotWalked { .. }))
                .map(|n| format!("image load: {n}")),
        );
        let merged = merge_seeds(seeds.items, ptr_seeds.items);
        Ok(Self {
            inner: Inner::Pe(Box::new(pe)),
            exec: exec_ranges(&sections),
            read_only,
            sections,
            module_index: ModuleIndex::new(&modules),
            modules,
            exports: exports.items,
            bounds: bounds.items,
            seeds: merged,
            imports: imports.items,
            diagnostics,
            dump_meta: None,
            pe_directories: Some(Box::new(dirs)),
        })
    }

    pub fn base(&self) -> u64 {
        match &self.inner {
            Inner::Pe(pe) => pe.base(),
            Inner::Dump(d) => d.base(),
        }
    }

    /// Ширина указателя в битах — 32 или 64.
    ///
    /// Число, а не перечисление: этот крейт не знает и не должен знать, какая
    /// архитектура за этой шириной стоит. Своё перечисление здесь означало бы
    /// ровно то знание, которое живёт в `vect-disasm`.
    pub fn bits(&self) -> u32 {
        match &self.inner {
            Inner::Pe(pe) => {
                if pe.is_64_bit() {
                    64
                } else {
                    32
                }
            }
            Inner::Dump(d) => d.bits(),
        }
    }

    pub fn entry_point(&self) -> Option<u64> {
        match &self.inner {
            Inner::Pe(pe) => pe.entry_point(),
            Inner::Dump(d) => d.entry_point(),
        }
    }

    /// `IMAGE_FILE_HEADER.Characteristics & IMAGE_FILE_DLL`. У minidump
    /// не выставляется — там нет одного «файла», а сам процесс это
    /// исполняемый образ. Используется UI-панелью Экспортов, чтобы
    /// назвать синтетическую строку entry point'а `DllEntryPoint` vs
    /// `EntryPoint` (как в IDA).
    pub fn is_dll(&self) -> bool {
        match &self.inner {
            Inner::Pe(pe) => pe.is_dll(),
            Inner::Dump(_) => false,
        }
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// Секции для листинга и навигатора: у PE — [`Self::sections`]; у дампа
    /// регион модуля режется по таблице секций модуля (его заголовки в
    /// захваченной памяти), и исполняемость куска — по `Characteristics`
    /// секции, а не по правам страниц: у дампа без `MemoryInfoListStream`
    /// права угаданы (исполняемо всё), и `.rdata` модуля иначе читается
    /// как код. Кусок региона внутри модуля, но вне его секций (заголовки,
    /// зазоры), — данные; регион вне модулей — как есть. Анализ
    /// (discovery, [`Self::is_executable`]) этим не пользуется. По
    /// возрастанию адреса.
    pub fn listing_sections(&self) -> Vec<Section> {
        let Inner::Dump(d) = &self.inner else {
            return self.sections.clone();
        };
        // Модули с прочитанной таблицей секций: (база, конец, [(начало,
        // конец, исполняемая)]) по возрастанию базы.
        let mut tables: Vec<(u64, u64, Vec<SectionSpan>)> = self
            .modules
            .iter()
            .filter(|m| m.size > 0)
            .filter_map(|m| {
                let spans = module_section_spans(self, d, m.base)?;
                Some((m.base, m.base.saturating_add(m.size), spans))
            })
            .collect();
        tables.sort_by_key(|t| t.0);
        let mut out = Vec::with_capacity(self.sections.len());
        for s in &self.sections {
            let i = tables.partition_point(|t| t.0 <= s.start);
            let Some((_, me, spans)) = i.checked_sub(1).map(|i| &tables[i]) else {
                out.push(s.clone());
                continue;
            };
            if s.start >= *me {
                out.push(s.clone());
                continue;
            }
            // Режем [s.start, s.end) по границам секций модуля и его концу.
            let mut at = s.start;
            while at < s.end {
                let (stop, exec) = region_piece(s, *me, spans, at);
                let stop = stop.max(at + 1);
                out.push(Section { name: s.name.clone(), start: at, end: stop, executable: exec });
                at = stop;
            }
        }
        out.sort_by_key(|s| s.start);
        out
    }

    /// Модули: сам PE (один) или список из minidump.
    pub fn modules(&self) -> &[Module] {
        &self.modules
    }

    /// Модуль, содержащий `addr`: из содержащих — с наибольшей базой, при
    /// равных базах — первый по списку. Двоичный поиск (у дампа модулей
    /// сотни, а спрашивают на каждую строку листинга); у битого дампа с
    /// вложенными модулями адрес за концом вложенного — объемлющий модуль.
    pub fn module_at(&self, addr: u64) -> Option<&Module> {
        self.module_index.find(&self.modules, addr).map(|i| &self.modules[i])
    }

    /// Первый адрес за отображённым образом: `bytes_at(addr, len)` отвечает
    /// ровно тогда, когда `addr + len <= end()`.
    ///
    /// У minidump это конец последнего захваченного диапазона, а не «дырка
    /// до потолка»: страницы, которых в дампе нет, `bytes_at` не выдумывает.
    pub fn end(&self) -> u64 {
        match &self.inner {
            // Сложение проверено в `open_pe` (IMG-7).
            Inner::Pe(pe) => self.base().saturating_add(pe.image().len() as u64),
            Inner::Dump(d) => d.end(),
        }
    }

    /// `len` байт по адресу `addr`, или `None`, если диапазон не помещается
    /// целиком в образ или в нём есть байт, которого у образа нет.
    ///
    /// Отдельно проверяется, что *конец* внутри: диапазон, начинающийся у
    /// последнего байта, — самый частый способ уронить парсер. У minidump
    /// «внутри» значит внутри одного захваченного диапазона: дырка между
    /// страницами — `None`, не hang и не нули.
    ///
    /// F12 (rdex 12, `SparseImage`): PE хранит только байты файла. Ответ —
    /// заём, когда весь диапазон лежит в одном куске, и копия, когда он
    /// заходит в заполнение нулями (хвост секции за её сырыми данными:
    /// загрузчик отображает его нулями, так что это байты — `.bss`, хвост
    /// окна инструкции у конца `.text`) или из секции в соседнюю встык.
    /// Байт, который не покрывает ни заголовок, ни секция (`Unmapped`), и
    /// сырые данные за концом короткого файла (`Truncated`) — `None`: хост
    /// на них отказывает, и нули здесь были бы байтами, которых никто не
    /// видел. Только заём, без копии, — [`Self::bytes_lent`].
    pub fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        match &self.inner {
            Inner::Pe(pe) => {
                let rva = addr.checked_sub(self.base())?;
                match pe.slice(rva, len as u64) {
                    Ok(bytes) => Some(Cow::Borrowed(bytes)),
                    Err(gap) if gap_is_readable(gap.kind) => {
                        let mut buf = vec![0u8; len];
                        pe.read_into(rva, &mut buf).ok()?;
                        Some(Cow::Owned(buf))
                    }
                    Err(_) => None,
                }
            }
            Inner::Dump(d) => d.bytes_at(addr, len).map(Cow::Borrowed),
        }
    }

    /// [`Self::bytes_at`] без копии: `len` байт по `addr`, если образ
    /// держит их одним куском — PE: внутри одного отрезка сырых данных или
    /// целиком в заполнении нулями (не длиннее окна нулей rdex); дамп:
    /// внутри одного захваченного диапазона. Иначе `None`, даже если
    /// [`Self::bytes_at`] их прочтёт. Для страниц кода (`vect_db::PageMap`),
    /// которые ссылаются на образ, пока их не патчили.
    pub fn bytes_lent(&self, addr: u64, len: usize) -> Option<&[u8]> {
        match &self.inner {
            Inner::Pe(pe) => {
                let rva = addr.checked_sub(self.base())?;
                match pe.slice(rva, len as u64) {
                    Ok(bytes) => Some(bytes),
                    // Целиком в заполнении нулями: нули одалживает rdex
                    // (`SparseImage::get`), но только там, где `ByteSource`
                    // говорит `Zero`, а не `Unmapped`/`Truncated`.
                    Err(gap) if gap.kind == GapKind::Zero && gap.at == rva => {
                        let start = usize::try_from(rva).ok()?;
                        let end = start.checked_add(len)?;
                        match pe.chunk_at(rva, len as u64) {
                            Chunk::Zero(n) if n >= len as u64 => {
                                match pe.image().get(start..end)? {
                                    Cow::Borrowed(bytes) => Some(bytes),
                                    Cow::Owned(_) => None,
                                }
                            }
                            _ => None,
                        }
                    }
                    Err(_) => None,
                }
            }
            Inner::Dump(d) => d.bytes_at(addr, len),
        }
    }

    /// Сплошной кусок байт с `addr`: сколько есть подряд, но не больше
    /// `max`, — у PE до конца куска, где лежит `addr` (сырые данные секции;
    /// заполнение нулями — окном нулей rdex), у minidump до конца
    /// захваченного диапазона. `None` — по `addr` байт нет (дырка между
    /// диапазонами дампа, за концом образа, байт вне секций). В отличие от
    /// [`Self::bytes_at`] не «всё или ничего»: читатель, которому нужен
    /// диапазон через границу (MCP `bytes`, RV-H 23), идёт кусками.
    pub fn bytes_from(&self, addr: u64, max: usize) -> Option<&[u8]> {
        let run = match &self.inner {
            Inner::Pe(pe) => {
                let rva = addr.checked_sub(self.base())?;
                if rva >= pe.byte_len() {
                    return None;
                }
                match pe.chunk_at(rva, u64::MAX) {
                    Chunk::Held(Cow::Borrowed(bytes)) => bytes,
                    // Слово, записанное после загрузки (у нас — поля
                    // заголовка, которые переписал загрузчик), и нули —
                    // заём `view_at` у `SparseImage`: он отдаёт и то и другое.
                    Chunk::Held(Cow::Owned(_)) | Chunk::Zero(_) => {
                        pe.image().view_at(usize::try_from(rva).ok()?)?
                    }
                    _ => return None,
                }
            }
            Inner::Dump(d) => d.bytes_from(addr)?,
        };
        let run = &run[..run.len().min(max)];
        (!run.is_empty()).then_some(run)
    }

    /// Сколько байт подряд с `addr` [`Self::bytes_at`] прочтёт (не больше
    /// `max`): у PE — пока идут байты файла и заполнение нулями, у дампа —
    /// пока идёт один захваченный диапазон (дальше `bytes_at` дампа не
    /// читает). Обход кусков, без копий.
    pub fn readable_len(&self, addr: u64, max: u64) -> u64 {
        match &self.inner {
            Inner::Pe(pe) => {
                let Some(rva) = addr.checked_sub(self.base()) else { return 0 };
                let mut done = 0;
                for chunk in pe.chunks(rva, max) {
                    match chunk {
                        Chunk::Held(_) | Chunk::Zero(_) => done += chunk.len(),
                        _ => break,
                    }
                }
                done
            }
            Inner::Dump(d) => d.bytes_from(addr).map_or(0, |run| (run.len() as u64).min(max)),
        }
    }

    /// Байты `[addr, addr + len)`, которые образ держит, отрезками по
    /// возрастанию: куски встык слиты (конец `.text` и начало `.rdata` —
    /// один отрезок), за каждым — сколько байт заполнения нулями идёт
    /// следом (`zero_after`). Между двумя отрезками — только нули или байты,
    /// которых у образа нет. Для сканов целых секций (строки, указатели):
    /// образ не собирается в плоский буфер, копия — только там, где куски
    /// стыкуются.
    pub fn stretches(&self, addr: u64, len: u64) -> Vec<ByteStretch<'_>> {
        let mut out: Vec<ByteStretch<'_>> = Vec::new();
        match &self.inner {
            Inner::Pe(pe) => {
                let Some(rva) = addr.checked_sub(self.base()) else { return out };
                let mut at = addr;
                // Последний отрезок ещё можно продолжить куском встык или
                // нулями за ним.
                let mut open = false;
                for chunk in pe.chunks(rva, len) {
                    let n = chunk.len();
                    match chunk {
                        Chunk::Held(bytes) => match out.last_mut() {
                            Some(last) if open && last.zero_after == 0 => {
                                last.bytes.to_mut().extend_from_slice(&bytes);
                            }
                            _ => {
                                out.push(ByteStretch { addr: at, bytes, zero_after: 0 });
                                open = true;
                            }
                        },
                        Chunk::Zero(_) => {
                            if let Some(last) = out.last_mut().filter(|_| open) {
                                last.zero_after += n;
                            }
                        }
                        _ => open = false,
                    }
                    at = at.saturating_add(n);
                }
            }
            Inner::Dump(d) => {
                let end = addr.saturating_add(len);
                let mut at = addr;
                while at < end {
                    let Some(run) = d.bytes_from(at) else {
                        // Дырка: докуда в ней нечего читать, память дампа
                        // знает без чтения (`stretch_at`). С R26.3 и вид с
                        // образами с диска отвечает `Absent { end }` до
                        // следующего захваченного диапазона, куска с диска
                        // или границы модуля — не `Unknown` (F12b обходил
                        // это своим `next_held_after`, F26 его убрал).
                        // `Held` без байт у `bytes_from` — не байты этого
                        // обхода, шаг за него; `Unknown` — конец.
                        match d.memory().stretch_at(at) {
                            Stretch::Absent { end }
                            | Stretch::Zero { end }
                            | Stretch::Held { end }
                                if end > at =>
                            {
                                at = end;
                                continue;
                            }
                            _ => break,
                        }
                    };
                    let take = run.len().min(usize::try_from(end - at).unwrap_or(usize::MAX));
                    out.push(ByteStretch {
                        addr: at,
                        bytes: Cow::Borrowed(&run[..take]),
                        zero_after: 0,
                    });
                    at = at.saturating_add(take as u64);
                }
            }
        }
        out
    }

    /// Сколько байт образ PE держит в памяти (байты файла, без заполнения
    /// нулями; F12 — замер `memory_gate`). У дампа `None`: его байты — в
    /// отображении файла.
    pub fn bytes_present(&self) -> Option<usize> {
        match &self.inner {
            Inner::Pe(pe) => Some(pe.image().bytes_present()),
            Inner::Dump(_) => None,
        }
    }

    /// Разобранный PE-файл — вход читателей rdex, которым нужен весь образ.
    /// Карте функций (R7) — [`parsed`](Self::parsed): там же и директории.
    /// У дампа `None`: у него нет одного файла.
    pub fn pe(&self) -> Option<&PeImage> {
        match &self.inner {
            Inner::Pe(pe) => Some(pe),
            Inner::Dump(_) => None,
        }
    }

    /// Контекст rdex над уже прочитанными директориями PE (`.pdata`,
    /// экспорты, импорты с заметками, отложенные импорты) — вход
    /// `FunctionMap::of_parsed` (R7, FACADE2 B1): карта строится без
    /// второго чтения директорий. Отказ директории не подменяется пустой
    /// таблицей (контекст прочтёт её сам и даст тот же отказ). У дампа
    /// `None`.
    pub fn parsed(&self) -> Option<ParsedImage<'_>> {
        let (Inner::Pe(pe), Some(dirs)) = (&self.inner, &self.pe_directories) else {
            return None;
        };
        let mut parsed = dirs.parsed(pe);
        if let Ok((delay, _)) = &dirs.delay_imports {
            parsed = parsed.with_delay_imports(&delay[..]);
        }
        Some(parsed)
    }

    /// Карта функций rdex PE-файла (R7) над уже прочитанными директориями
    /// ([`parsed`](Self::parsed)): `FunctionMap::of_parsed_with` с пробой
    /// `cancel` (R8: 0,5 с на mshtml.dll, 8,6 с на msedge.dll). `Ok(None)` —
    /// дамп (карты модулей дампа — P7.4); отмена — `Err(Cancelled)`.
    pub fn function_map(&self, cancel: &Cancel) -> Result<Option<FunctionMap>, Cancelled> {
        let Some(parsed) = self.parsed() else { return Ok(None) };
        Ok(Some(FunctionMap::of_parsed_with(&parsed, None, &cancel.map_options())?))
    }

    /// Образ — minidump, а не PE-файл.
    #[must_use]
    pub fn is_dump(&self) -> bool {
        matches!(self.inner, Inner::Dump(_))
    }

    /// Слоты-указатели **в данных** образа по base relocations
    /// ([`crate::PointerRelocations`]): PE — его директория; дамп — каждого
    /// модуля с захваченными заголовками и директорией. Слоты в исполняемых
    /// секциях модуля (по его таблице секций, не по правам страниц: у дампа
    /// без `MemoryInfoListStream` права угаданы и исполняемо всё) отброшены
    /// — там релокации стоят внутри инструкций. Считается на каждый вызов
    /// (у большого дампа — миллионы записей): кэш — у вызывающего
    /// (`vect_db::pointer_relocations`).
    ///
    /// R8: у дампа модуль читается из захваченных страниц
    /// (`PeImage::from_mapped_memory_with`, копия `SizeOfImage` — треть
    /// гигабайта на msedge.dll) с пробой `cancel`, и она же спрашивается
    /// перед каждым модулем. Отмена — [`Cancelled`], не неполный список.
    pub fn pointer_relocations(
        &self,
        cancel: &Cancel,
    ) -> Result<crate::PointerRelocations, Cancelled> {
        self.relocation_sites(cancel, false)
    }

    /// Места base relocations **в коде** — дополнение
    /// [`pointer_relocations`](Self::pointer_relocations): адреса внутри
    /// инструкций исполняемых секций, где лежит абсолютный адрес образа
    /// (`push offset g`, `call [__imp_X]` x86, `mov rcx, imm64` x64). По
    /// ним отпечаток функции (FID-1) маскирует байты, зависящие от базы
    /// загрузки. Отмена и отказы цепочки — как у `pointer_relocations`.
    pub fn code_relocations(
        &self,
        cancel: &Cancel,
    ) -> Result<crate::PointerRelocations, Cancelled> {
        self.relocation_sites(cancel, true)
    }

    /// Места релокаций ширины указателя: в исполняемых секциях модуля
    /// (`in_code`) или вне их.
    fn relocation_sites(
        &self,
        cancel: &Cancel,
        in_code: bool,
    ) -> Result<crate::PointerRelocations, Cancelled> {
        let mut out = crate::PointerRelocations::default();
        let mut read = |base: u64, pe: &PeImage, what: &str| {
            let bits = if pe.is_64_bit() { 64 } else { 32 };
            let mut sites = Vec::new();
            for problem in crate::relocs::pointer_sites(base, pe, bits, &mut sites) {
                out.refused.push(format!("{what}: {problem}"));
            }
            // RV-B (22): слитые диапазоны и двоичный поиск на слот, не обход
            // всех секций (`NumberOfSections` до 65535, слотов — миллионы).
            let code = merged_ranges(
                pe.sections()
                    .iter()
                    .filter(|s| s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0)
                    .map(|s| {
                        let start = base.saturating_add(u64::from(s.rva));
                        (start, start.saturating_add(u64::from(s.mapped_size)))
                    })
                    .collect(),
            );
            out.sites.extend(sites.into_iter().filter(|&a| in_ranges(&code, a) == in_code));
        };
        match &self.inner {
            Inner::Pe(pe) => read(self.base(), pe, "image"),
            Inner::Dump(d) => {
                let options = cancel.read_options();
                for m in &self.modules {
                    cancel.check()?;
                    // Страницы модуля как образ: таблица секций и
                    // директория — по его заголовкам (rdex).
                    let pe = match PeImage::from_mapped_memory_with(d.memory(), m.base, &options) {
                        Ok(pe) => pe,
                        Err(e) if is_cancelled(&e) => return Err(Cancelled),
                        Err(_) => continue,
                    };
                    // F26: как у PE (`relocation directory: …`, F12b), с
                    // модулем и базой — строка готова для диагностики
                    // образа (`vect_db::image_diagnostics`).
                    let what = format!(
                        "relocation directory of {} at {:#x}",
                        minidump::file_name_of(&m.name),
                        m.base
                    );
                    read(m.base, &pe, &what);
                }
            }
        }
        out.sites.sort_unstable();
        out.sites.dedup();
        Ok(out)
    }

    /// Типы модуля с базой `module_base` — vftable'ы и объекты RTTI трёх ABI
    /// (`TypeInfo` rdex) **без карты функций** (R17.2): PE —
    /// `recover_types_with` над самим файлом (база — его), дамп —
    /// `recover_types_from_memory_with` над захваченными страницами модуля,
    /// без копии `SizeOfImage`. `None` — нет такого модуля или rdex отказал
    /// в восстановлении (заголовки, потолки): у прежней карты с RTTI это
    /// тоже было «без vtable'ов». Отмена (R8) — `Err(Cancelled)`, не `None`.
    ///
    /// Замер (release, 2026-09-27): mshtml.dll — 109 мс против 740 мс карты с
    /// восстановлением типов (`FunctionMap::of_with_type_recovery_with`),
    /// combase — 21 против 110. Кэш — у вызывающего (`vect_db::module_layout`).
    pub fn module_types(
        &self,
        module_base: u64,
        cancel: &Cancel,
    ) -> Result<Option<TypeInfo>, Cancelled> {
        let options = cancel.recover_options();
        let recovered = match &self.inner {
            Inner::Pe(pe) => {
                if module_base != self.base() {
                    return Ok(None);
                }
                recover_types_with(pe, None, &options)
            }
            Inner::Dump(d) => {
                recover_types_from_memory_with(d.memory(), module_base, None, &options)
            }
        };
        match recovered {
            Ok(types) => Ok(Some(types)),
            Err(PeRttiError::Cancelled) => Err(Cancelled),
            Err(_) => Ok(None),
        }
    }

    /// Карта функций rdex модуля дампа с базой `module_base` над его
    /// захваченными страницами, с уже восстановленными типами `types`
    /// ([`module_types`](Self::module_types)) — ради именованных структур
    /// без RTTI (конфигурация загрузки, таблицы Guard и SafeSEH, каталог
    /// TLS, каталог экспорта, экспортируемые данные): отдельной двери без
    /// карты у rdex для них нет (просьба R23). У PE те же структуры даёт общая
    /// карта `vect_db::function_map`, и эта функция отвечает `None`. Дорого
    /// (копия `SizeOfImage`, обход): кэш — у вызывающего. Отмена —
    /// `Err(Cancelled)`.
    pub fn dump_module_map(
        &self,
        module_base: u64,
        types: Option<&TypeInfo>,
        cancel: &Cancel,
    ) -> Result<Option<FunctionMap>, Cancelled> {
        let Inner::Dump(d) = &self.inner else { return Ok(None) };
        match FunctionMap::of_mapped_memory_with(
            d.memory(),
            module_base,
            types,
            &cancel.map_options(),
        ) {
            Ok(map) => Ok(Some(map)),
            Err(e) if is_cancelled(&e) => Err(Cancelled),
            Err(_) => Ok(None),
        }
    }

    pub fn is_executable(&self, addr: u64) -> bool {
        in_ranges(&self.exec, addr)
    }

    /// `[addr, addr + len)` целиком в памяти, которую программа писать не
    /// может: секции PE без `IMAGE_SCN_MEM_WRITE` (и не перекрытые
    /// записываемой), регионы дампа без права записи с известными правами.
    pub fn is_read_only(&self, addr: u64, len: u64) -> bool {
        span_in_ranges(&self.read_only, addr, len)
    }
}

/// Образ как источник кода для анализов.
///
/// Направление зависимости именно такое: `vect-image` знает про
/// `vect-analysis`, а не наоборот. Анализ не должен знать, что бывают форматы
/// образов, — иначе его нельзя будет прогнать на голом срезе в тесте.
impl vect_analysis::CodeSource for Image {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        Image::bytes_at(self, addr, len)
    }

    fn is_executable(&self, addr: u64) -> bool {
        Image::is_executable(self, addr)
    }

    fn is_read_only(&self, addr: u64, len: u64) -> bool {
        Image::is_read_only(self, addr, len)
    }

    /// Только «read-only-ish»-секции — там живут vtable-ы и статические
    /// массивы указателей на функции (MSVC/Rust складывают их в `.rdata`,
    /// MinGW — туда же). `.data`/`.bss`/`.tls` из sweep исключены: там
    /// пишущий код и случайные биты дают ложные срабатывания на серединах
    /// функций (arrays-x86 corpus_gate `functions_match_the_pdb_on_every_corpus_binary`).
    fn data_ranges(&self) -> Vec<(u64, u64)> {
        self.sections
            .iter()
            .filter(|s| !s.executable && Self::is_pointer_bearing_section(&s.name))
            .map(|s| (s.start, s.end))
            .collect()
    }
}

impl Image {
    /// Имя секции — из тех, где обычно лежат `[fn]`-таблицы: `.rdata`
    /// (MSVC/Rust/MinGW), `.data.rel.ro` (Clang/LLD), `.rodata`
    /// (кросс-собранные). Плюс варианты с суффиксом (`$zz`, `$00`).
    fn is_pointer_bearing_section(name: &str) -> bool {
        name.starts_with(".rdata")
            || name.starts_with(".data.rel.ro")
            || name.starts_with(".rodata")
    }
}

/// Образ как память машины оракула 2: каждая секция — сегмент.
///
/// Правило записи — грубое, но честное: **исполняемые секции и `.rdata` —
/// read-only, всё остальное (`.data`, `.bss`, `.idata`, …) — записываемо**.
/// MSVC кладёт константы в `.rdata`, и запись туда — то, что процессор
/// отверг бы; секций с точными флагами `IMAGE_SCN_MEM_WRITE` образ наружу
/// не отдаёт, и до стадии, где это понадобится, имени хватает. Запись в
/// исполняемую секцию (самомодифицирующийся код) обе стороны оракула
/// отказывают одинаково — `read-only memory`; диагностика `SelfModifying`
/// — дело B3.
///
/// Секции идут по возрастанию адреса; секция, залезающая на предыдущую
/// или за конец образа, урезается — сегменты машины не пересекаются.
/// Заголовки PE (до первой секции) не отображаются.
impl From<&Image> for vect_analysis::oracle2::ImageMap {
    fn from(image: &Image) -> Self {
        let mut sections: Vec<&Section> = image.sections().iter().collect();
        sections.sort_by_key(|s| s.start);
        let mut segments = Vec::with_capacity(sections.len());
        let mut floor = 0u64;
        for s in sections {
            let start = s.start.max(floor);
            let end = s.end.min(image.end());
            if start >= end {
                continue;
            }
            // R4: секция дампа — ровно один захваченный регион rdex, секция PE
            // — внутри образа; оба читаются одним `bytes_at`. (IMG-8 резал
            // секцию дампа по регионам: до контракта R4 регион мог быть
            // другим.) `None` у дампа — нарушение контракта rdex: ловим в
            // debug здесь и только здесь — вход прошёл загрузчик rdex, а
            // `never_panics` карту из мутированного PE не строит.
            let Some(bytes) =
                usize::try_from(end - start).ok().and_then(|len| image.bytes_at(start, len))
            else {
                debug_assert!(
                    !image.is_dump(),
                    "section {:?} [{start:#x}, {end:#x}) is not one captured region",
                    s.name
                );
                floor = end;
                continue;
            };
            segments.push(vect_vir_interp::Segment {
                base: start,
                bytes: std::sync::Arc::from(bytes),
                writable: !s.executable && s.name != ".rdata",
            });
            floor = end;
        }
        vect_analysis::oracle2::ImageMap::from_segments(segments)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IMG-4: дубль ищется по исходному срезу, не по дописываемому вектору.
    /// Старый код на этом входе искал `30` в `[10, 30, 5, 20]` двоичным
    /// поиском, не находил и дописывал второй `30`.
    #[test]
    fn merged_seeds_have_no_duplicates_and_loader_kinds_win() {
        let s = |addr, kind| SeedEntry { addr, kind };
        let loader = vec![s(10, crate::SeedKind::GuardCf), s(30, crate::SeedKind::TlsCallback)];
        let pointer: Vec<SeedEntry> =
            [5, 10, 20, 30].iter().map(|&a| s(a, crate::SeedKind::PointerTable)).collect();
        let merged = merge_seeds(loader, pointer);
        assert_eq!(
            merged,
            vec![
                s(5, crate::SeedKind::PointerTable),
                s(10, crate::SeedKind::GuardCf),
                s(20, crate::SeedKind::PointerTable),
                s(30, crate::SeedKind::TlsCallback),
            ]
        );
    }

    /// IMG-2: двоичный поиск по слитым диапазонам отвечает так же, как
    /// линейный `any` по секциям.
    /// RV-H (4): неизменяемая память — секции без `MEM_WRITE` за вычетом
    /// записываемых, что на них налезли; диапазон — целиком внутри.
    #[test]
    fn read_only_ranges_exclude_writable_overlap_and_need_the_whole_span() {
        let ro = merged_ranges(vec![(0x1000, 0x3000), (0x5000, 0x6000)]);
        let rw = merged_ranges(vec![(0x2000, 0x2400), (0x5800, 0x7000)]);
        let r = ranges_minus(&ro, &rw);
        assert_eq!(r, vec![(0x1000, 0x2000), (0x2400, 0x3000), (0x5000, 0x5800)]);
        assert!(span_in_ranges(&r, 0x1000, 0x1000));
        assert!(!span_in_ranges(&r, 0x1ffc, 8), "straddles the writable hole");
        assert!(!span_in_ranges(&r, 0x2100, 4));
        assert!(span_in_ranges(&r, 0x57fc, 4));
        assert!(!span_in_ranges(&r, 0x57fc, 5));
        assert!(!span_in_ranges(&r, u64::MAX, 2));
    }

    #[test]
    fn exec_ranges_answer_like_a_linear_scan() {
        let sec = |start, end, executable| Section { name: String::new(), start, end, executable };
        let sections = vec![
            sec(0x3000, 0x3800, true),
            sec(0x1000, 0x2000, true),
            sec(0x2000, 0x2400, true),
            sec(0x2400, 0x3000, false),
            sec(0x5000, 0x5000, true),
            sec(0x6000, 0x7000, true),
        ];
        let exec = exec_ranges(&sections);
        assert_eq!(exec, vec![(0x1000, 0x2400), (0x3000, 0x3800), (0x6000, 0x7000)]);
        for addr in (0..0x8000u64).step_by(0x80) {
            let linear = sections.iter().any(|s| s.executable && s.contains(addr));
            assert_eq!(in_ranges(&exec, addr), linear, "{addr:#x}");
        }
    }

    /// RV-B (22): фильтр слотов релокаций по коду модуля — слитые
    /// диапазоны и двоичный поиск; пересекающиеся и вложенные секции
    /// (враждебная таблица) отвечают как линейный `any`.
    #[test]
    fn overlapping_code_ranges_answer_like_a_linear_scan() {
        let raw = vec![
            (0x1000, 0x3000),
            (0x1800, 0x2000),
            (0x2800, 0x4000),
            (0x5000, 0x4000),
            (0x6000, 0x6010),
        ];
        let merged = merged_ranges(raw.clone());
        assert_eq!(merged, vec![(0x1000, 0x4000), (0x6000, 0x6010)]);
        for addr in (0..0x7000u64).step_by(0x8) {
            let linear = raw.iter().any(|r: &(u64, u64)| (r.0..r.1).contains(&addr));
            assert_eq!(in_ranges(&merged, addr), linear, "{addr:#x}");
        }
    }

    /// Прежняя нарезка региона (до RV-B 12): линейные `find`/`min` по
    /// отсортированной таблице на каждый кусок.
    fn region_piece_linear(s: &Section, me: u64, spans: &[SectionSpan], at: u64) -> (u64, bool) {
        if at >= me {
            (s.end, s.executable)
        } else if let Some(&(_, e, x)) = spans.iter().find(|x| x.0 <= at && at < x.1) {
            (e.min(s.end), x)
        } else {
            let next = spans.iter().map(|x| x.0).filter(|&a| a > at).min().unwrap_or(me);
            (next.min(me).min(s.end), false)
        }
    }

    fn cut(
        s: &Section,
        me: u64,
        spans: &[SectionSpan],
        piece: fn(&Section, u64, &[SectionSpan], u64) -> (u64, bool),
    ) -> Vec<(u64, u64, bool)> {
        let mut out = Vec::new();
        let mut at = s.start;
        while at < s.end {
            let (stop, exec) = piece(s, me, spans, at);
            let stop = stop.max(at + 1);
            out.push((at, stop, exec));
            at = stop;
        }
        out
    }

    /// RV-B (12): нарезка региона дампа по таблице секций модуля — двоичным
    /// поиском по непересекающимся кускам — режет так же, как прежний
    /// линейный поиск, и на враждебной таблице (пересечения, вложения,
    /// равные начала; пустых `module_section_spans` не отдаёт).
    #[test]
    fn region_pieces_follow_the_first_section_like_the_linear_search() {
        let mut spans: Vec<SectionSpan> = vec![
            (0x1000, 0x3000, true),
            (0x1000, 0x2000, false),
            (0x1800, 0x5000, false),
            (0x2800, 0x2900, true),
            (0x7000, 0x8000, true),
            (0x7800, 0x9000, false),
            (0xB000, 0xC000, true),
        ];
        spans.sort_unstable();
        let region = Section { name: "m".into(), start: 0x800, end: 0xE000, executable: true };
        for me in [0xD000, 0xA000, 0x7400] {
            assert_eq!(
                cut(&region, me, &disjoint_spans(spans.clone()), region_piece),
                cut(&region, me, &spans, region_piece_linear),
                "module end {me:#x}"
            );
        }
        // 65535 секций (`NumberOfSections` без потолка) — двоичный поиск.
        let many: Vec<SectionSpan> = (0..0xFFFFu64)
            .map(|i| (0x1000 + i * 0x10, 0x1000 + i * 0x10 + 8, i % 2 == 0))
            .collect();
        let big = Section { name: "m".into(), start: 0, end: 0x20_0000, executable: false };
        assert_eq!(cut(&big, 0x20_0000, &disjoint_spans(many), region_piece).len(), 2 * 0xFFFF + 1);
    }

    /// IMG-12: файл больше потолка — отказ по имени, до чтения.
    #[test]
    fn a_pe_file_over_the_cap_is_refused_by_size_before_reading() {
        assert!(check_pe_file_size(0).is_ok());
        assert!(check_pe_file_size(MAX_PE_FILE_SIZE).is_ok());
        let err = check_pe_file_size(MAX_PE_FILE_SIZE + 1).unwrap_err().to_string();
        assert!(err.contains("cap for a PE file"), "{err}");
    }
}
