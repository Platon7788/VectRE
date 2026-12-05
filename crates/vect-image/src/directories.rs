//! Директории PE, которые читает rdex: экспорты и `.pdata`.
//!
//! Здесь только отображение `rdex → vect-image` и текст отказа для
//! [`Image::diagnostics`](crate::Image::diagnostics). Сам разбор — в rdex: у
//! него за каждой директорией стоит host-оракул, у копии парсера здесь его
//! не было бы (handoff §2).

use rdex::facts::{
    Diagnostics, FrameFactsError, HandlerKind, ImportNote, LoadNote, MemoryTrait, ParsedImage,
    PeExceptionError, PeExport, PeExportTarget, PeExportsError, PeImage, PeImport, PeImportsError,
    PeRuntimeFunction, RUNTIME_FUNCTION_INDIRECT, UnwindInfo, UnwindInfoError, chain_parent,
    frame_facts, mapped_headers, read_pe_delay_imports_with_diagnostics,
    read_pe_exception_directory_from_memory_typed, read_pe_exception_directory_typed,
    read_pe_exports_with_notes_typed, read_pe_imports_with_notes_typed, read_unwind_info_typed,
};

/// Экспортированный символ: имя (или `ord_N`, если в Name Pointer Table
/// записи нет), адрес и ординал (`Base` + индекс в AddressOfFunctions).
///
/// F14 (rdex 14): слот, названный несколькими записями таблицы имён, —
/// один символ: `name` — первое имя в порядке таблицы (главное: им
/// называется функция), `aliases` — остальные в том же порядке. Поиск по
/// имени смотрит все ([`names`](Self::names)): `GetProcAddress` отвечает
/// этим слотом на любое из них.
#[derive(Clone)]
pub struct ExportedSymbol {
    pub name: String,
    /// Остальные имена слота; пусто у слота с одним именем и у безымянного.
    pub aliases: Vec<String>,
    pub addr: u64,
    pub ordinal: u16,
}

/// `Debug` — все поля, но `aliases` — только непустой: запись слота с одним
/// именем та же, что до F14, и отпечатки над ней (`rdex_parity`,
/// `discovery_facts`) меняются только там, где у слота правда есть
/// псевдонимы.
impl std::fmt::Debug for ExportedSymbol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("ExportedSymbol");
        s.field("name", &self.name);
        if !self.aliases.is_empty() {
            s.field("aliases", &self.aliases);
        }
        s.field("addr", &self.addr).field("ordinal", &self.ordinal).finish()
    }
}

impl ExportedSymbol {
    /// Все имена слота: главное, затем псевдонимы в порядке таблицы.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.name.as_str()).chain(self.aliases.iter().map(String::as_str))
    }

    /// Назван ли слот этим именем (любым из [`names`](Self::names)).
    #[must_use]
    pub fn is_named(&self, name: &str) -> bool {
        self.names().any(|n| n == name)
    }

    /// Символ из записи rdex с локальным адресом; форвардер и дыра
    /// (RVA 0) — `None`. `base` — из файла или дампа, ничем не ограничена:
    /// адрес через край адресного пространства — тоже `None`.
    pub(crate) fn of_rdex(base: u64, e: &PeExport) -> Option<Self> {
        let PeExportTarget::Address { rva } = e.target else {
            return None;
        };
        if rva == 0 {
            return None;
        }
        let addr = base.checked_add(u64::from(rva))?;
        let name = e.name.clone().unwrap_or_else(|| format!("ord_{}", e.ordinal));
        Some(ExportedSymbol { name, aliases: e.aliases.clone(), addr, ordinal: e.ordinal })
    }
}

/// Что rdex прочитал — и что сказал: отказы и замечания, **по строке на
/// каждое** (SYNC-FIX). Склеенные, они получали бы один уровень — по первому
/// коду строки (`vect_db::diagnostic_level`), и отказ показался бы
/// предупреждением или наоборот. Отказ не закрывает образ: директория,
/// которая коду не нужна, не должна этого делать; но и молчать о ней нельзя.
pub(crate) struct Read<T> {
    pub items: Vec<T>,
    pub refused: Vec<String>,
}

impl<T> Read<T> {
    fn refused(text: String) -> Self {
        Read { items: Vec::new(), refused: vec![text] }
    }
}

/// Директории PE, которые нужны нескольким читателям (экспорты — списку
/// экспортов и именам обработчиков; `.pdata` — границам, семенам scope/C++ и
/// таблицам указателей; импорты — списку импортов и именам обработчиков).
/// IMG-5: каждая читается rdex **один раз** в `open_pe`; отказ хранится
/// типизированным (R1): его `Display` — прежний текст (`anyhow`-двери rdex —
/// ровно `typed.map_err(anyhow::Error::from)`, `source()` у ошибок нет), а
/// сам отказ уходит в [`ParsedImage`] как отказ, не как пустая таблица.
pub(crate) struct PeDirectories {
    pub exports: Result<Vec<PeExport>, PeExportsError>,
    /// Заметки обхода экспорта (`PE1004`…`PE1016`, F14). У отказа их нет:
    /// типизированная дверь rdex отдаёт только отказ.
    pub export_notes: Vec<LoadNote>,
    pub pdata: Result<Vec<PeRuntimeFunction>, PeExceptionError>,
    /// Обычные импорты с заметками. У файла, загруженного `PeImage::load`,
    /// заметок по документации rdex нет (они бывают у образа из памяти).
    pub imports: Result<(Vec<PeImport>, Vec<ImportNote>), PeImportsError>,
    pub delay_imports: Result<(Vec<PeImport>, Diagnostics), PeImportsError>,
}

impl PeDirectories {
    pub(crate) fn read(pe: &PeImage) -> Self {
        let (exports, export_notes) = match read_pe_exports_with_notes_typed(pe) {
            Ok((exports, notes)) => (Ok(exports), notes),
            Err(e) => (Err(e), Vec::new()),
        };
        Self {
            exports,
            export_notes,
            pdata: read_pe_exception_directory_typed(pe),
            imports: read_pe_imports_with_notes_typed(pe),
            delay_imports: read_pe_delay_imports_with_diagnostics(pe),
        }
    }

    /// Контекст для трёх читателей rdex (`scope`/`cxx`/`pointer_tables`
    /// `_from_parsed`), который ничего не читает заново (R1). Правила
    /// HANDOFF §0 (R1):
    /// - отказ не подменяется пустой таблицей: экспорты/импорты на `Err` не
    ///   передаются (контекст прочтёт сам и даст тот же отказ), отказ
    ///   `.pdata` передаётся отказом;
    /// - в `with_imports` — только обычные импорты: старая дверь
    ///   `pointer_tables_with_diagnostics` видела лишь `read_pe_imports`;
    ///   склейка с delay (IMG-3) — только в `HandlerNames` (`seeds.rs`);
    /// - `.pdata` — полная таблица (как и срез функций `pointer_tables`,
    ///   R13): контекст сверяет её длину и концы с директорией.
    pub(crate) fn parsed<'a>(&'a self, pe: &'a PeImage) -> ParsedImage<'a> {
        let mut parsed =
            ParsedImage::new(pe).with_exception_directory_result(self.pdata.as_deref());
        if let Ok(exports) = &self.exports {
            parsed = parsed.with_exports(&exports[..]);
        }
        if let Ok((imports, notes)) = &self.imports {
            parsed = parsed.with_imports(&imports[..], &notes[..]);
        }
        parsed
    }
}

/// Экспорты PE-файла. Форвардеры — не код, пропускаются (отдельный список
/// — roadmap «позже»). Слот с RVA 0 — дыра в AddressOfFunctions, не функция;
/// фильтруем сами, на `object` не полагаемся. Порядок — по ординалу.
pub(crate) fn exports_of_pe(
    pe: &PeImage,
    raw: &Result<Vec<PeExport>, PeExportsError>,
) -> Read<ExportedSymbol> {
    let base = pe.base();
    let raw = match raw {
        Ok(raw) => raw,
        Err(e) => return Read::refused(format!("export directory: {e}")),
    };
    let mut items: Vec<ExportedSymbol> =
        raw.iter().filter_map(|e| ExportedSymbol::of_rdex(base, e)).collect();
    items.sort_by_key(|s| s.ordinal);
    Read { items, refused: Vec::new() }
}

/// F14: заметки обхода экспорта (`PE1004`…`PE1016` — всё, что rdex принял
/// по правилу загрузчика) — строками `<who>: PE10xx: …` (`Display` rdex
/// несёт код), как заметки релокаций (F12b), в порядке rdex, без выбора по
/// коду.
pub(crate) fn export_note_lines(notes: &[LoadNote], who: &str) -> Vec<String> {
    notes.iter().map(|n| format!("{who}: {n}")).collect()
}

/// Границы функции, как их объявил компилятор (`RUNTIME_FUNCTION`).
/// `parent` заполнен у записи-фрагмента (`UNW_FLAG_CHAININFO`): её код
/// исполняется как продолжение функции, начинающейся по этому адресу
/// (POGO/BBT переезд). Discovery не сеет фрагменты, но `Owner` их
/// диапазоны видит — иначе `tail_jumps` в перекладной блок принял бы
/// его за хвостовой вызов новой функции.
///
/// `handler` — у первичной записи есть обработчик исключений
/// (`UNW_FLAG_EHANDLER`/`UHANDLER`, кроме голой проверки `/GS`, см.
/// `has_handler`): `__try`/`catch` в функции, и управление может
/// вернуться в неё из обработчика, мимо дуг CFG. Неясный ответ
/// (UNWIND_INFO не читается) — `true`:
/// читатель (`noreturn` в `vect-analysis`) по нему только отказывается от
/// вывода. У фрагмента — `false`: обработчик у родителя.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionBounds {
    pub start: u64,
    pub end: u64,
    pub parent: Option<u64>,
    pub handler: bool,
    /// Адрес `UNWIND_INFO` записи (x64 `UnwindInfoAddress` от базы модуля),
    /// `None` — поле пустое или с битом `RUNTIME_FUNCTION_INDIRECT`
    /// (тогда это RVA другой записи `.pdata`). Листингу — метка структуры
    /// (`vect_db::unwind_infos`), у PE и у модулей дампа одинаково.
    pub unwind_info: Option<u64>,
}

/// `.pdata` PE-файла. rdex гарантирует кратность 12 и сортировку по `begin`,
/// но не `end > begin` — этот фильтр наш. У x86 rdex отдаёт пусто: `.pdata`
/// есть только там, где его требует x64 ABI.
pub(crate) fn bounds_of_pe(
    pe: &PeImage,
    table: &Result<Vec<PeRuntimeFunction>, PeExceptionError>,
) -> Read<FunctionBounds> {
    match table {
        Ok(table) => {
            let memory = pe.as_memory();
            Read { items: bounds_from_table(pe.base(), table, &memory), refused: Vec::new() }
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
    match read_pe_exception_directory_from_memory_typed(memory, base) {
        Ok(table) => Read { items: bounds_from_table(base, &table, memory), refused: Vec::new() },
        // F22: PE32+ не AMD64 (ARM64, ARM64EC-модуль в дампе) — `.pdata`
        // другой формы, rdex её не читает. Это не изъян модуля: границы
        // функций берутся из кода, как у x86 (у PE32 `.pdata` нет вовсе, и
        // rdex отвечает пустой таблицей — строки нет). Своя фраза, уровень
        // Info (`vect_db::OWN_LEVELS`).
        Err(PeExceptionError::UnsupportedMachine { machine, .. }) => Read::refused(format!(
            "exception directory of {name} at {base:#x}: {NOT_THIS_MACHINE} {machine:#06x} \
             (.pdata is read for AMD64 modules only; function bounds come from the code)"
        )),
        Err(e) => Read::refused(format!("exception directory of {name} at {base:#x}: {e:#}")),
    }
}

/// Фраза строки о директории, которую rdex не читает для машины модуля
/// (F22): `.pdata` PE32+ не AMD64, восстановление типов не x86/AMD64. По
/// ней `vect_db::OWN_LEVELS` даёт строке уровень Info: это не изъян модуля.
pub const NOT_THIS_MACHINE: &str = "not read for this module's machine";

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
            let handler = parent.is_none() && has_handler(memory, base, f);
            // `UnwindInfoAddress` без бита `RUNTIME_FUNCTION_INDIRECT` (с ним
            // поле — RVA другой записи `.pdata`, не `UNWIND_INFO`).
            let unwind_info = (f.unwind_info != 0
                && f.unwind_info & RUNTIME_FUNCTION_INDIRECT == 0)
                .then(|| base.checked_add(u64::from(f.unwind_info)))
                .flatten();
            Some(FunctionBounds { start, end, parent, handler, unwind_info })
        })
        .collect()
}

/// `IMAGE_DIRECTORY_ENTRY_EXCEPTION`.
const DIR_EXCEPTION: usize = 3;

impl crate::Image {
    /// Директория исключений (`.pdata`) модуля, содержащего `addr`:
    /// `[начало, конец)` в адресах, или `None`, когда её нет. Место — из
    /// заголовков, не по имени секции (`/MERGE` и упаковщики кладут таблицу
    /// куда угодно): у PE — `data_directory(3)` rdex, у модуля дампа — слот
    /// директории по `mapped_headers(..).directory_slot_rva(3)` (дверь
    /// `mapped_data_directory` вне фасада — просьба после F30).
    #[must_use]
    pub fn exception_directory_at(&self, addr: u64) -> Option<(u64, u64)> {
        self.directory_at(addr, DIR_EXCEPTION)
    }

    /// Директория `index` модуля, содержащего `addr`, — так же.
    pub(crate) fn directory_at(&self, addr: u64, index: usize) -> Option<(u64, u64)> {
        let (base, rva, size) = match &self.inner {
            crate::pe::Inner::Pe(pe) => {
                let (rva, size) = pe.data_directory(index)?;
                (pe.base(), rva, size)
            }
            crate::pe::Inner::Dump(d) => {
                let base = self.module_at(addr)?.base;
                let headers = mapped_headers(d.memory(), base).ok()?;
                let slot = base.checked_add(u64::from(headers.directory_slot_rva(index)?))?;
                let mut raw = [0u8; 8];
                d.memory().read(slot, &mut raw).ok()?;
                let rva = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let size = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                if rva == 0 || size == 0 {
                    return None;
                }
                (base, rva, size)
            }
        };
        let start = base.checked_add(u64::from(rva))?;
        Some((start, start.checked_add(u64::from(size))?))
    }

    /// `UNWIND_INFO` x64 по адресу `at` в модуле с базой `module_base`,
    /// разобранный rdex (`read_unwind_info_typed`, FACTS 27) — один
    /// декодер слотов `UWOP_*` на всех; отказ — с кодом rdex. Листинг
    /// (`vect-ui`, структура `UNWIND_INFO`) пишет по нему строки полей.
    pub fn unwind_info(&self, module_base: u64, at: u64) -> Result<UnwindInfo, UnwindInfoError> {
        let rva = u32::try_from(at.wrapping_sub(module_base)).unwrap_or(u32::MAX);
        match &self.inner {
            crate::pe::Inner::Pe(pe) => read_unwind_info_typed(&pe.as_memory(), module_base, rva),
            crate::pe::Inner::Dump(d) => read_unwind_info_typed(d.memory(), module_base, rva),
        }
    }
}

/// См. [`FunctionBounds::handler`]: у первичной записи цепочки есть
/// обработчик, и он не голая проверка куки `/GS`.
///
/// F30 (rdex FACTS 27, R19′): ответ — `rdex::facts::frame_facts`
/// (`UNWIND_INFO` с распутанным `RUNTIME_FUNCTION_INDIRECT` и цепочкой,
/// вид обработчика по форме кода, `identify_handler_by_code`). Прежний
/// байт заголовка и «`/GS` тоже обработчик» удалены. `__GSHandlerCheck`
/// только проверяет куку и в функцию не возвращает — `false`; вид не
/// опознан (`kind: None`, напр. thunk импорта `__C_specific_handler`) —
/// `true`. Пустое `UnwindInfoAddress` (`PE0317`) — обработчика нет; любой
/// иной отказ — `true`: ошибка в эту сторону безопасна, `noreturn` лишь
/// не выводится.
fn has_handler(memory: &dyn MemoryTrait, base: u64, f: &PeRuntimeFunction) -> bool {
    match frame_facts(memory, base, f) {
        Ok(facts) => {
            facts.handler.is_some_and(|h| !matches!(h.kind, Some(HandlerKind::GsHandlerCheck)))
        }
        Err(FrameFactsError::NoUnwindInfo { .. }) => false,
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Запись `Debug` слота с одним именем — та же, что до F14 (на ней
    /// стоят отпечатки `rdex_parity`); псевдонимы видны, когда они есть.
    #[test]
    fn debug_of_a_one_name_slot_is_what_it_was_before_aliases() {
        let one = ExportedSymbol { name: "A".into(), aliases: Vec::new(), addr: 16, ordinal: 1 };
        assert_eq!(format!("{one:?}"), r#"ExportedSymbol { name: "A", addr: 16, ordinal: 1 }"#);
        let two = ExportedSymbol { aliases: vec!["B".into()], ..one };
        assert_eq!(
            format!("{two:?}"),
            r#"ExportedSymbol { name: "A", aliases: ["B"], addr: 16, ordinal: 1 }"#
        );
    }

    fn corpus(name: &str) -> Option<Vec<u8>> {
        let p =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
        crate::test_input::present(&p).then(|| std::fs::read(&p).expect("read the corpus sample"))
    }

    /// Файловое смещение поля `Size` директории исключений PE32+.
    fn exception_size_at(file: &[u8]) -> usize {
        let nt = u32::from_le_bytes(file[0x3C..0x40].try_into().unwrap()) as usize;
        nt + 4 + 20 + 0x70 + 3 * 8 + 4
    }

    /// R1: отказ `.pdata` уходит в контекст отказом, не пустой таблицей —
    /// читатели rdex видят тот же `PeExceptionError`, а текст границ прежний.
    #[test]
    fn a_refused_pdata_is_handed_in_as_a_refusal_not_an_empty_table() {
        let Some(mut file) = corpus("calls-x64-Od.exe") else { return };
        let at = exception_size_at(&file);
        let size = u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
        file[at..at + 4].copy_from_slice(&(size + 4).to_le_bytes()); // не кратно 12
        let pe = PeImage::load(&file).expect("the image itself loads");
        let dirs = PeDirectories::read(&pe);
        let refusal = dirs.pdata.as_ref().expect_err("a size that is not whole entries");
        let bounds = bounds_of_pe(&pe, &dirs.pdata);
        assert_eq!(bounds.refused, [format!("exception directory: {refusal}")]);
        let parsed = dirs.parsed(&pe);
        let got = parsed.exception_directory().expect_err("the refusal, not an empty table");
        assert_eq!(got.to_string(), refusal.to_string());
        assert!(parsed.discarded().is_empty(), "{:?}", parsed.discarded());
    }

    /// Контекст получает только обычные импорты: delay — лишь в
    /// `HandlerNames` (IMG-3), как видела их прежняя дверь `pointer_tables`.
    #[test]
    fn delay_imports_are_not_handed_to_the_parsed_context() {
        let path = r"C:\Windows\System32\shell32.dll";
        if !crate::test_input::present(path) {
            return;
        }
        let file = std::fs::read(path).expect("read shell32.dll");
        let pe = PeImage::load(&file).expect("shell32 loads");
        let dirs = PeDirectories::read(&pe);
        assert!(
            dirs.delay_imports.as_ref().is_ok_and(|(d, _)| !d.is_empty()),
            "shell32 delay-loads"
        );
        let (imports, notes) = dirs.imports.as_ref().expect("shell32 imports");
        let parsed = dirs.parsed(&pe);
        let (got, got_notes) = parsed.imports_with_notes().expect("handed in");
        assert_eq!(got, &imports[..]);
        assert_eq!(got_notes, &notes[..]);
        assert!(parsed.discarded().is_empty());
    }
}
