use rdex::facts::{
    ExportsOf, ImportName, ImportNote, MemoryTrait, ModuleInfo, PeImport, PeImportsRebuildError,
    read_pe_delay_imports_from_memory_typed, read_pe_imports_from_memory_with_notes_typed,
    rebuild_delay_imports_from_memory_with, rebuild_imports_from_memory_with,
};

use crate::cancel::{Cancel, Cancelled};

use crate::directories::{PeDirectories, Read};
use crate::minidump::file_name_of;

/// Один импорт: из какой DLL, под каким именем или ординалом, и адрес его
/// ячейки в таблице адресов импорта (IAT) — тот, через который код зовёт.
///
/// Ровно одно из `name`/`ordinal` — `Some`: импорт по имени ординала в
/// файле не несёт, импорт по ординалу — имени.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    /// Имя библиотеки как его пишет дескриптор, например `"KERNEL32.dll"`;
    /// регистр — как в образе.
    pub dll: String,
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    /// Адрес ячейки IAT — `base + rva`, в адресах образа, не в RVA. У
    /// отложенного импорта — ячейка delay-load IAT: до первого вызова в ней
    /// адрес заглушки загрузчика, после — адрес функции, и код зовёт через
    /// неё так же, как через обычную.
    pub iat_addr: u64,
    /// Импорт из директории отложенной загрузки (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`,
    /// `/DELAYLOAD`), а не из обычной (IMG-3).
    pub delay: bool,
    /// Модуль-импортёр — имя файла модуля дампа, чья это таблица (R2).
    /// У PE `None`: импортёр один, сам образ. Без него импорты сотни
    /// модулей дампа слились бы в одну группу `KERNEL32.dll`.
    pub importer: Option<String>,
}

/// Импорты PE-файла из уже прочитанных директорий: обычные и отложенные,
/// по возрастанию `iat_addr`. Отказ каждой директории — своя строка.
pub(crate) fn imports_of_pe(base: u64, dirs: &PeDirectories) -> Read<Import> {
    let mut refused = Vec::new();
    let mut out: Vec<Import> = Vec::new();
    match &dirs.imports {
        Ok((raw, notes)) => {
            out.extend(raw.iter().filter_map(|i| import_of(base, i, false, None)));
            // У файла заметок не бывает (rdex: они — у образа из памяти);
            // если будут — каждая строкой, а не молча.
            refused.extend(notes.iter().map(|n| format!("import directory: {n}")));
        }
        Err(e) => refused.push(format!("import directory: {e}")),
    }
    match &dirs.delay_imports {
        Ok((raw, found)) => {
            out.extend(raw.iter().filter_map(|i| import_of(base, i, true, None)));
            // F12b: что нашёл обход (`PE0016` — чтение из обнулённого хвоста
            // секции), каждая запись с кодом; прежде дверь без них.
            refused
                .extend(found.entries.iter().map(|e| format!("delay-load import directory: {e}")));
        }
        Err(e) => refused.push(format!("delay-load import directory: {e}")),
    }
    out.sort_by_key(|i| i.iat_addr);
    let refused = (!refused.is_empty()).then(|| refused.join("; "));
    Read { items: out, refused }
}

fn import_of(base: u64, i: &PeImport, delay: bool, importer: Option<&str>) -> Option<Import> {
    // `checked`: база — из файла и ничем не ограничена.
    let iat_addr = base.checked_add(u64::from(i.iat_rva))?;
    let (name, ordinal) = match &i.name {
        ImportName::Named(name) => (Some(name.clone()), None),
        ImportName::Ordinal(ordinal) => (None, Some(*ordinal)),
    };
    Some(Import {
        dll: i.library.clone(),
        name,
        ordinal,
        iat_addr,
        delay,
        importer: importer.map(str::to_owned),
    })
}

/// Модули дампа для переименования слотов по адресу (P2c): список модулей
/// и их экспорты по базе — то, чем rdex (`rebuild_imports_from_memory`)
/// называет слот, в котором лежит адрес экспорта.
pub(crate) struct DumpExports<'a> {
    pub modules: &'a [ModuleInfo],
    pub exports_of: &'a ExportsOf<'a>,
}

/// Импорты одного модуля дампа, чья заголовочная страница захвачена (R2):
/// обычные и отложенные, через rdex по отображённым заголовкам. `importer`
/// — имя файла модуля. Отказ каждой директории — своя строка с именем и
/// базой модуля (как у экспортов и `.pdata` дампа).
///
/// Дескриптор без таблицы имён (`PE0120`: в памяти его IAT уже
/// перезаписана адресами, имён в ней нет) — P2c: его слоты rdex
/// восстанавливает по адресу через экспорты модулей дампа
/// (`rebuild_imports_from_memory_with` по `ImportNote::iat_range`); слот,
/// адрес которого ничей экспорт, остаётся безымянным. Итог — **одна**
/// строка на модуль (сколько слотов названо, сколько нет), не по строке на
/// дескриптор: сторонних модулей в полном дампе десятки. Отложенные
/// импорты, которые rdex прочитать отказался, — та же сборка по адресу
/// (`rebuild_delay_imports_from_memory_with`), и строка отказа говорит,
/// сколько слотов она назвала. С rdex ARCH-AUDIT-3c сборка читает
/// директорию тем же обходом, и его отказ — её отказ
/// (`PeImportsRebuildError::DelayDirectory`): строка говорит это одной
/// фразой, без второй копии отказа (F22).
///
/// F30 (rdex FACTS 27): обе сборки по адресу — отменяемые двери `_with`;
/// отмена — отказ всего открытия (`Err(Cancelled)`), не строка «rebuild
/// refused».
pub(crate) fn imports_of_dump_module(
    memory: &dyn MemoryTrait,
    name: &str,
    base: u64,
    dump: &DumpExports<'_>,
    cancel: &Cancel,
) -> Result<Read<Import>, Cancelled> {
    let options = cancel.read_options();
    let importer = file_name_of(name);
    let mut refused = Vec::new();
    let mut out: Vec<Import> = Vec::new();
    match read_pe_imports_from_memory_with_notes_typed(memory, base) {
        Ok((raw, notes)) => {
            out.extend(raw.iter().filter_map(|i| import_of(base, i, false, Some(importer))));
            let (mut descriptors, mut slots, mut named) = (0usize, 0u64, 0u64);
            let mut rebuild_refused: Vec<String> = Vec::new();
            for note in &notes {
                match note {
                    ImportNote::NoNameTable { slots: n, .. } => {
                        descriptors += 1;
                        slots += u64::from(*n);
                        let Some(iat) = note.iat_range() else { continue };
                        match rebuild_imports_from_memory_with(
                            memory,
                            base,
                            iat,
                            dump.modules,
                            dump.exports_of,
                            &options,
                        ) {
                            Ok(rebuilt) => {
                                named += rebuilt.imports.len() as u64;
                                out.extend(
                                    rebuilt
                                        .imports
                                        .iter()
                                        .filter_map(|i| import_of(base, i, false, Some(importer))),
                                );
                            }
                            Err(PeImportsRebuildError::Cancelled) => return Err(Cancelled),
                            Err(e) => rebuild_refused.push(e.to_string()),
                        }
                    }
                    // `#[non_exhaustive]`: заметка нового рода — своей строкой.
                    other => refused.push(format!("{name}: {other}")),
                }
            }
            if descriptors > 0 {
                let unnamed = slots.saturating_sub(named);
                let mut line = format!(
                    "{name}: {descriptors} import descriptors without a name table (PE0120), \
                     {slots} IAT slots: {named} named by address through the dump's module \
                     exports, {unnamed} unnamed"
                );
                if !rebuild_refused.is_empty() {
                    line.push_str(&format!(" (rebuild refused: {})", rebuild_refused.join("; ")));
                }
                refused.push(line);
            }
        }
        Err(e) => refused.push(format!("import directory of {name} at {base:#x}: {e}")),
    }
    match read_pe_delay_imports_from_memory_typed(memory, base) {
        Ok(raw) => out.extend(raw.iter().filter_map(|i| import_of(base, i, true, Some(importer)))),
        Err(e) => {
            let mut line = format!("delay-load import directory of {name} at {base:#x}: {e}");
            match rebuild_delay_imports_from_memory_with(
                memory,
                base,
                dump.modules,
                dump.exports_of,
                &options,
            ) {
                Ok(rebuilt) => {
                    line.push_str(&format!(
                        "; rebuilt by address through the dump's module exports: {} slots named, \
                         {} unnamed",
                        rebuilt.imports.len(),
                        rebuilt.unresolved.len()
                    ));
                    out.extend(
                        rebuilt
                            .imports
                            .iter()
                            .filter_map(|i| import_of(base, i, true, Some(importer))),
                    );
                }
                // F22 (ARCH-AUDIT-3c): сборка читает директорию тем же
                // обходом и отказывает его отказом — повторять фразу незачем.
                Err(PeImportsRebuildError::DelayDirectory(inner))
                    if inner.to_string() == e.to_string() =>
                {
                    line.push_str("; not rebuilt by address: the rebuild reads the directory through the same walk");
                }
                Err(PeImportsRebuildError::Cancelled) => return Err(Cancelled),
                Err(e) => line.push_str(&format!("; rebuild refused: {e}")),
            }
            refused.push(line);
        }
    }
    let refused = (!refused.is_empty()).then(|| refused.join("; "));
    Ok(Read { items: out, refused })
}
