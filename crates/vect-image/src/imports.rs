use rdex::pe_imports::{ImportName, PeImport};

use crate::Image;
use crate::directories::{PeDirectories, Read};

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
    /// «импортов нет» не говорим. У minidump пусто: IAT-страницы модулей в
    /// дампе могут отсутствовать.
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
        Ok(raw) => out.extend(raw.iter().filter_map(|i| import_of(base, i, false))),
        Err(e) => refused.push(format!("import directory: {e}")),
    }
    match &dirs.delay_imports {
        Ok(raw) => out.extend(raw.iter().filter_map(|i| import_of(base, i, true))),
        Err(e) => refused.push(format!("delay-load import directory: {e}")),
    }
    out.sort_by_key(|i| i.iat_addr);
    let refused = (!refused.is_empty()).then(|| refused.join("; "));
    Read { items: out, refused }
}

fn import_of(base: u64, i: &PeImport, delay: bool) -> Option<Import> {
    // `checked`: база — из файла и ничем не ограничена.
    let iat_addr = base.checked_add(u64::from(i.iat_rva))?;
    let (name, ordinal) = match &i.name {
        ImportName::Named(name) => (Some(name.clone()), None),
        ImportName::Ordinal(ordinal) => (None, Some(*ordinal)),
    };
    Some(Import { dll: i.library.clone(), name, ordinal, iat_addr, delay })
}
