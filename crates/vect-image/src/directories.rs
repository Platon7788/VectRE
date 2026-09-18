//! Директории PE, которые читает rdex: экспорты и `.pdata`.
//!
//! Здесь только отображение `rdex → vect-image` и текст отказа для
//! [`Image::diagnostics`](crate::Image::diagnostics). Сам разбор — в rdex: у
//! него за каждой директорией стоит host-оракул, у копии парсера здесь его
//! не было бы (handoff §2).

use rdex::pe_exception::{
    PeRuntimeFunction, read_pe_exception_directory, read_pe_exception_directory_from_memory,
};
use rdex::pe_exports::{PeExportTarget, read_pe_exports};
use rdex::pe_image::PeImage;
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

/// Экспорты PE-файла. Форвардеры — не код, пропускаются (отдельный список
/// — roadmap «позже»). Слот с RVA 0 — дыра в AddressOfFunctions, не функция;
/// фильтруем сами, на `object` не полагаемся. Порядок — по ординалу.
pub(crate) fn exports_of_pe(pe: &PeImage) -> Read<ExportedSymbol> {
    let base = pe.base();
    let raw = match read_pe_exports(pe) {
        Ok(raw) => raw,
        Err(e) => return Read::refused(format!("export directory: {e:#}")),
    };
    let mut items: Vec<ExportedSymbol> = raw
        .into_iter()
        .filter_map(|e| {
            let PeExportTarget::Address { rva } = e.target else {
                return None;
            };
            if rva == 0 {
                return None;
            }
            // checked: база — из файла и ничем не ограничена.
            let addr = base.checked_add(u64::from(rva))?;
            let name = e.name.unwrap_or_else(|| format!("ord_{}", e.ordinal));
            Some(ExportedSymbol { name, addr, ordinal: e.ordinal })
        })
        .collect();
    items.sort_by_key(|s| s.ordinal);
    Read { items, refused: None }
}

/// Границы функции, как их объявил компилятор (`RUNTIME_FUNCTION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionBounds {
    pub start: u64,
    pub end: u64,
}

/// `.pdata` PE-файла. rdex гарантирует кратность 12 и сортировку по `begin`,
/// но не `end > begin` — этот фильтр наш. У x86 rdex отдаёт пусто: `.pdata`
/// есть только там, где его требует x64 ABI.
pub(crate) fn bounds_of_pe(pe: &PeImage) -> Read<FunctionBounds> {
    match read_pe_exception_directory(pe) {
        Ok(table) => Read { items: bounds_from_table(pe.base(), &table), refused: None },
        Err(e) => Read::refused(format!("exception directory: {e:#}")),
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
        Ok(table) => Read { items: bounds_from_table(base, &table), refused: None },
        Err(e) => Read::refused(format!("exception directory of {name} at {base:#x}: {e:#}")),
    }
}

fn bounds_from_table(base: u64, table: &[PeRuntimeFunction]) -> Vec<FunctionBounds> {
    table
        .iter()
        .filter_map(|f| {
            if f.end <= f.begin {
                return None;
            }
            // Запись, указывающая за край адресного пространства, — не
            // функция; следующая запись может быть в порядке.
            Some(FunctionBounds {
                start: base.checked_add(u64::from(f.begin))?,
                end: base.checked_add(u64::from(f.end))?,
            })
        })
        .collect()
}
