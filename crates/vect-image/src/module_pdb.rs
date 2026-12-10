//! SYM-2: PDB модулей дампа — имена функций системных DLL в листинге и в
//! стеках нитей (`ntdll!RtlUserThreadStart+0x21`).
//!
//! У дампа один образ и много модулей, у каждого свой ключ PDB
//! ([`Image::module_pdb_key`]). Найти и прочитать PDB — дело вызывающего
//! (`vect-db`: те же места, что у PE, и скачивание для модулей Windows);
//! сюда он отдаёт уже проверенные имена ([`Image::attach_module_symbols`]),
//! пока образ ещё не ушёл в базу.

use std::path::{Path, PathBuf};

use rdex::facts::{PdbInfo, PeImage};

use crate::Image;

/// Функция модуля дампа из его PDB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleSymbol {
    /// Виртуальный адрес начала в дампе.
    pub addr: u64,
    /// Длина тела в байтах (`0` — неизвестна: публичный символ).
    pub len: u32,
    /// Имя, как в PDB.
    pub name: String,
}

/// Модуль дампа, у которого есть ключ PDB.
#[derive(Debug, Clone)]
pub struct ModulePdbKey {
    pub base: u64,
    /// Путь модуля, как его записал дамп (текст гостя).
    pub recorded: String,
    pub key: PdbInfo,
}

impl Image {
    /// Добавить строку диагностики, найденную при открытии вне разбора
    /// (где искали PDB) — до того, как образ уйдёт в базу.
    pub fn push_diagnostic(&mut self, line: String) {
        self.diagnostics.push(line);
    }

    /// Ключи PDB модулей дампа (у PE — пусто), по возрастанию базы.
    #[must_use]
    pub fn module_pdb_keys(&self) -> Vec<ModulePdbKey> {
        if !self.is_dump() {
            return Vec::new();
        }
        self.modules()
            .iter()
            .filter_map(|m| {
                let key = self.module_pdb_key(m.base).ok().flatten()?;
                Some(ModulePdbKey { base: m.base, recorded: m.name.clone(), key })
            })
            .collect()
    }

    /// Положить имена из PDB модулей дампа (SYM-2); у PE — ничего.
    pub fn attach_module_symbols(&mut self, mut symbols: Vec<ModuleSymbol>) {
        if let Some(meta) = self.dump_meta.as_mut() {
            symbols.sort_by_key(|s| s.addr);
            symbols.dedup_by_key(|s| s.addr);
            meta.module_symbols = symbols;
        }
    }

    /// Имена из PDB модулей дампа, по возрастанию адреса.
    #[must_use]
    pub fn module_symbols(&self) -> &[ModuleSymbol] {
        self.dump_meta.as_ref().map_or(&[], |m| &m.module_symbols)
    }
}

/// Ближайшее имя не выше `addr`, внутри тела символа (или, у символа без
/// длины, в пределах 64 КиБ): `(имя, смещение)`.
#[must_use]
pub fn symbol_at(symbols: &[ModuleSymbol], addr: u64) -> Option<(&str, u64)> {
    let i = symbols.partition_point(|s| s.addr <= addr).checked_sub(1)?;
    let s = &symbols[i];
    let off = addr - s.addr;
    let inside = if s.len == 0 { off < 0x1_0000 } else { off < u64::from(s.len) };
    inside.then_some((s.name.as_str(), off))
}

/// Модуль дампа — компонент Windows, который есть и на этой машине: файл по
/// пути, записанному в дампе, существует, лежит внутри `%SystemRoot%` и
/// ссылается на PDB с тем же именем файла (`wntdll.pdb`). Сборка может
/// быть другой — дамп снят до обновления Windows или на другой машине;
/// скачивается всё равно PDB ключа модуля из дампа, и он сверяется с ним.
/// Путь из дампа — текст гостя; доказательство — системный файл с тем же
/// PDB, а не префикс строки.
///
/// 32-битный процесс записывает свои модули под `System32`, а на диске они
/// в `SysWOW64` (WoW64 перенаправляет): при `bits == 32` сначала смотрится
/// `SysWOW64`.
#[must_use]
pub fn is_this_machines_windows_module(
    m: &ModulePdbKey,
    bits: u32,
    inside_windows: impl Fn(&Path) -> bool,
) -> bool {
    let recorded = PathBuf::from(&m.recorded);
    let mut candidates = Vec::with_capacity(2);
    if bits == 32
        && let Some(wow) = wow64_path(&recorded)
    {
        candidates.push(wow);
    }
    candidates.push(recorded);
    candidates.iter().any(|path| same_component(path, &m.key, &inside_windows))
}

/// `…\System32\x.dll` → `…\SysWOW64\x.dll` (регистр любой); иначе `None`.
fn wow64_path(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    let mut swapped = false;
    for part in path.components() {
        if !swapped && part.as_os_str().eq_ignore_ascii_case("system32") {
            out.push("SysWOW64");
            swapped = true;
        } else {
            out.push(part);
        }
    }
    swapped.then_some(out)
}

fn same_component(path: &Path, key: &PdbInfo, inside_windows: &impl Fn(&Path) -> bool) -> bool {
    if !path.is_absolute() || !inside_windows(path) {
        return false;
    }
    let Ok(bytes) = vect_perf::recorded_path::read_own(path) else { return false };
    let Ok((pe, _)) = PeImage::load_lenient(&bytes) else { return false };
    crate::debug_dir::key_of_pe(&pe).is_some_and(|k| {
        (k.guid == key.guid && k.age == key.age)
            || pdb_file_name(&k.filename).eq_ignore_ascii_case(pdb_file_name(&key.filename))
    })
}

/// Имя файла PDB из пути компоновщика (любой разделитель).
fn pdb_file_name(recorded: &str) -> &str {
    recorded.rsplit(['\\', '/']).next().unwrap_or(recorded)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{pdb_file_name, wow64_path};

    #[test]
    fn a_system32_path_has_a_syswow64_twin() {
        assert_eq!(
            wow64_path(Path::new(r"C:\WINDOWS\SYSTEM32\ntdll.dll")),
            Some(PathBuf::from(r"C:\WINDOWS\SysWOW64\ntdll.dll"))
        );
        assert_eq!(wow64_path(Path::new(r"C:\Program Files\x.dll")), None);
    }

    #[test]
    fn the_pdb_name_drops_the_build_path() {
        assert_eq!(pdb_file_name(r"d:\os\obj\x86fre\wntdll.pdb"), "wntdll.pdb");
        assert_eq!(pdb_file_name("wntdll.pdb"), "wntdll.pdb");
    }
}
