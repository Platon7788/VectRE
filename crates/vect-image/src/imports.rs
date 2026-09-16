use rdex::pe_imports::{ImportName, read_pe_imports};

use crate::Image;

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
    /// Адрес ячейки IAT — `base + rva`, в адресах образа, не в RVA.
    pub iat_addr: u64,
}

impl Image {
    /// Импорты образа по возрастанию `iat_addr`.
    ///
    /// Над `rdex::pe_imports::read_pe_imports`. Образ без директории
    /// импорта — пустой список, не ошибка; таблица, которую rdex не смог
    /// прочитать (обрезанная, с указателями за край образа), — тоже пустой
    /// список: у этого крейта нет ни одного вызывающего, которому «импортов
    /// не прочитать» отличалось бы от «импортов нет», а паниковать или
    /// отказывать в открытии из-за директории, которая коду не нужна, было
    /// бы хуже обоих.
    pub fn imports(&self) -> Vec<Import> {
        let Some(pe) = self.pe() else {
            // Minidump: mapped IAT pages may be absent; empty, not a hang.
            return Vec::new();
        };
        let base = self.base();
        let mut out: Vec<Import> = read_pe_imports(pe)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|i| {
                // `checked`: база — из файла и ничем не ограничена.
                let iat_addr = base.checked_add(u64::from(i.iat_rva))?;
                let (name, ordinal) = match i.name {
                    ImportName::Named(name) => (Some(name), None),
                    ImportName::Ordinal(ordinal) => (None, Some(ordinal)),
                };
                Some(Import { dll: i.library, name, ordinal, iat_addr })
            })
            .collect();
        out.sort_by_key(|i| i.iat_addr);
        out
    }
}
