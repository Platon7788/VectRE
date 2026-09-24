use rdex::facts::{
    ImportName, ImportNote, MemoryTrait, PeImport, read_pe_delay_imports_from_memory_typed,
    read_pe_imports_from_memory_with_notes_typed,
};

use crate::Image;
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

impl Image {
    /// Импорты образа — обычные и отложенные (`delay`) — по возрастанию
    /// `iat_addr`.
    ///
    /// Над `rdex::pe_imports::read_pe_imports` и `read_pe_delay_imports`,
    /// прочитанными один раз при открытии. Образ без директории импорта —
    /// пустой список, не ошибка; таблица, которую rdex не смог прочитать, —
    /// тоже пустой список (для этой директории), а причина — строкой в
    /// [`diagnostics`](Image::diagnostics) (IMG-9): открывать образ из-за
    /// директории, которая коду не нужна, не отказываемся, но и молча
    /// «импортов нет» не говорим. У minidump — импорты каждого модуля, чья
    /// заголовочная страница захвачена (rdex читает их по отображённым
    /// заголовкам), с [`Import::importer`]; модуль без захваченной таблицы
    /// импорта назван строкой в диагностике.
    pub fn imports(&self) -> Vec<Import> {
        self.imports_slice().to_vec()
    }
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
        Ok(raw) => out.extend(raw.iter().filter_map(|i| import_of(base, i, true, None))),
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

/// Импорты одного модуля дампа, чья заголовочная страница захвачена (R2):
/// обычные и отложенные, через rdex по отображённым заголовкам. `importer`
/// — имя файла модуля. Отказ каждой директории — своя строка с именем и
/// базой модуля (как у экспортов и `.pdata` дампа). Дескрипторы без
/// таблицы имён (`PE0120`: rdex не именует слоты из привязанной IAT) —
/// **одна** строка на модуль, не по строке на дескриптор: сторонних
/// модулей в полном дампе десятки.
pub(crate) fn imports_of_dump_module(
    memory: &dyn MemoryTrait,
    name: &str,
    base: u64,
) -> Read<Import> {
    let importer = file_name_of(name);
    let mut refused = Vec::new();
    let mut out: Vec<Import> = Vec::new();
    match read_pe_imports_from_memory_with_notes_typed(memory, base) {
        Ok((raw, notes)) => {
            out.extend(raw.iter().filter_map(|i| import_of(base, i, false, Some(importer))));
            let (mut descriptors, mut slots) = (0usize, 0u64);
            for note in &notes {
                match note {
                    ImportNote::NoNameTable { slots: n, .. } => {
                        descriptors += 1;
                        slots += u64::from(*n);
                    }
                    // `#[non_exhaustive]`: заметка нового рода — своей строкой.
                    other => refused.push(format!("{name}: {other}")),
                }
            }
            if descriptors > 0 {
                refused.push(format!(
                    "{name}: {descriptors} import descriptors without a name table (PE0120), \
                     {slots} IAT slots unnamed"
                ));
            }
        }
        Err(e) => refused.push(format!("import directory of {name} at {base:#x}: {e}")),
    }
    match read_pe_delay_imports_from_memory_typed(memory, base) {
        Ok(raw) => out.extend(raw.iter().filter_map(|i| import_of(base, i, true, Some(importer)))),
        Err(e) => refused.push(format!("delay-load import directory of {name} at {base:#x}: {e}")),
    }
    let refused = (!refused.is_empty()).then(|| refused.join("; "));
    Read { items: out, refused }
}
