//! Директории PE, которые читает rdex: экспорты и `.pdata`.
//!
//! Здесь только отображение `rdex → vect-image` и текст отказа для
//! [`Image::diagnostics`](crate::Image::diagnostics). Сам разбор — в rdex: у
//! него за каждой директорией стоит host-оракул, у копии парсера здесь его
//! не было бы (handoff §2).

use rdex::pe_exception::{
    PeRuntimeFunction, chain_parent, read_pe_exception_directory,
    read_pe_exception_directory_from_memory,
};
use rdex::pe_exports::{PeExport, PeExportTarget, read_pe_exports};
use rdex::pe_image::PeImage;
use rdex::pe_imports::{PeImport, read_pe_delay_imports, read_pe_imports};
use remu64::memory::MemoryTrait;

/// Экспортированный символ: имя (или `ord_N`, если в Name Pointer Table
/// записи нет), адрес и ординал (`Base` + индекс в AddressOfFunctions).
#[derive(Debug, Clone)]
pub struct ExportedSymbol {
    pub name: String,
    pub addr: u64,
    pub ordinal: u16,
}

/// Что rdex прочитал — и одна строка, если отказал. Отказ не закрывает
/// образ: директория, которая коду не нужна, не должна этого делать; но и
/// молчать о ней нельзя.
pub(crate) struct Read<T> {
    pub items: Vec<T>,
    pub refused: Option<String>,
}

impl<T> Read<T> {
    fn refused(text: String) -> Self {
        Read { items: Vec::new(), refused: Some(text) }
    }
}

/// Директории PE, которые нужны нескольким читателям (экспорты — списку
/// экспортов и именам обработчиков; `.pdata` — границам, семенам scope/C++ и
/// таблицам указателей; импорты — списку импортов и именам обработчиков).
/// IMG-5: каждая читается rdex **один раз** в `open_pe`; отказ хранится
/// текстом (`{e:#}`), чтобы каждый читатель назвал его по-своему.
pub(crate) struct PeDirectories {
    pub exports: Result<Vec<PeExport>, String>,
    pub pdata: Result<Vec<PeRuntimeFunction>, String>,
    pub imports: Result<Vec<PeImport>, String>,
    pub delay_imports: Result<Vec<PeImport>, String>,
}

impl PeDirectories {
    pub(crate) fn read(pe: &PeImage) -> Self {
        Self {
            exports: read_pe_exports(pe).map_err(|e| format!("{e:#}")),
            pdata: read_pe_exception_directory(pe).map_err(|e| format!("{e:#}")),
            imports: read_pe_imports(pe).map_err(|e| format!("{e:#}")),
            delay_imports: read_pe_delay_imports(pe).map_err(|e| format!("{e:#}")),
        }
    }
}

/// Экспорты PE-файла. Форвардеры — не код, пропускаются (отдельный список
/// — roadmap «позже»). Слот с RVA 0 — дыра в AddressOfFunctions, не функция;
/// фильтруем сами, на `object` не полагаемся. Порядок — по ординалу.
pub(crate) fn exports_of_pe(
    pe: &PeImage,
    raw: &Result<Vec<PeExport>, String>,
) -> Read<ExportedSymbol> {
    let base = pe.base();
    let raw = match raw {
        Ok(raw) => raw,
        Err(e) => return Read::refused(format!("export directory: {e}")),
    };
    let mut items: Vec<ExportedSymbol> = raw
        .iter()
        .filter_map(|e| {
            let PeExportTarget::Address { rva } = e.target else {
                return None;
            };
            if rva == 0 {
                return None;
            }
            // checked: база — из файла и ничем не ограничена.
            let addr = base.checked_add(u64::from(rva))?;
            let name = e.name.clone().unwrap_or_else(|| format!("ord_{}", e.ordinal));
            Some(ExportedSymbol { name, addr, ordinal: e.ordinal })
        })
        .collect();
    items.sort_by_key(|s| s.ordinal);
    Read { items, refused: None }
}

/// Границы функции, как их объявил компилятор (`RUNTIME_FUNCTION`).
/// `parent` заполнен у записи-фрагмента (`UNW_FLAG_CHAININFO`): её код
/// исполняется как продолжение функции, начинающейся по этому адресу
/// (POGO/BBT переезд). Discovery не сеет фрагменты, но `Owner` их
/// диапазоны видит — иначе `tail_jumps` в перекладной блок принял бы
/// его за хвостовой вызов новой функции.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionBounds {
    pub start: u64,
    pub end: u64,
    pub parent: Option<u64>,
}

/// `.pdata` PE-файла. rdex гарантирует кратность 12 и сортировку по `begin`,
/// но не `end > begin` — этот фильтр наш. У x86 rdex отдаёт пусто: `.pdata`
/// есть только там, где его требует x64 ABI.
pub(crate) fn bounds_of_pe(
    pe: &PeImage,
    table: &Result<Vec<PeRuntimeFunction>, String>,
) -> Read<FunctionBounds> {
    match table {
        Ok(table) => {
            let memory = pe.as_memory();
            Read { items: bounds_from_table(pe.base(), table, &memory), refused: None }
        }
        Err(e) => Read::refused(format!("exception directory: {e}")),
    }
}

/// `.pdata` модуля, отображённого в памяти дампа. Вызывать только для модуля,
/// у которого захвачена заголовочная страница: для остальных отказ rdex —
/// шум, не диагностика.
pub(crate) fn bounds_of_dump_module(
    memory: &dyn MemoryTrait,
    name: &str,
    base: u64,
) -> Read<FunctionBounds> {
    match read_pe_exception_directory_from_memory(memory, base) {
        Ok(table) => Read { items: bounds_from_table(base, &table, memory), refused: None },
        Err(e) => Read::refused(format!("exception directory of {name} at {base:#x}: {e:#}")),
    }
}

fn bounds_from_table(
    base: u64,
    table: &[PeRuntimeFunction],
    memory: &dyn MemoryTrait,
) -> Vec<FunctionBounds> {
    table
        .iter()
        .enumerate()
        .filter_map(|(i, f)| {
            if f.end <= f.begin {
                return None;
            }
            // Запись, указывающая за край адресного пространства, — не
            // функция; следующая запись может быть в порядке.
            let start = base.checked_add(u64::from(f.begin))?;
            let end = base.checked_add(u64::from(f.end))?;
            // C4: цепочка `UNW_FLAG_CHAININFO` — фрагмент читает свой
            // UNWIND_INFO у родителя. `chain_parent` возвращает индекс
            // родителя в той же таблице (`Ok(None)` — не фрагмент,
            // `Err` — цепочка либо битая, либо на страницу без
            // headers; трактуем как «не знаем родителя», диагностику
            // не раздуваем — rdex уже пишет свой отчёт по цепочкам).
            let parent = chain_parent(table, memory, base, i)
                .ok()
                .flatten()
                .and_then(|pi| base.checked_add(u64::from(table[pi].begin)));
            Some(FunctionBounds { start, end, parent })
        })
        .collect()
}
