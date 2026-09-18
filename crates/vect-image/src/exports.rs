//! Reader экспортов **модулей дампа** по их отображённым заголовкам.
//!
//! Временно: rdex читает экспорты модуля из памяти только внутри
//! `PeSymbolizer` (приватно). Запрошено у remu64:
//! `read_pe_exports_from_memory(&dyn MemoryTrait, base)` — после этого этот
//! reader удаляется вместе с `mapped_headers`/`mapped_data_directory`.
//! Экспорты PE-файла читает rdex (`directories`).

use crate::Image;
use crate::directories::ExportedSymbol;

/// `IMAGE_DIRECTORY_ENTRY_EXPORT`.
const DIR_EXPORT: usize = 0;
/// Насколько далеко ищется терминирующий ноль имени, прежде чем сдаться.
const MAX_NAME: usize = 512;

impl Image {
    /// Экспорты модулей дампа по их отображённым заголовкам, по возрастанию
    /// ординала. Вызывается только из `open_minidump`: у PE-файла
    /// `pe_views()` для этого reader'а не предназначен.
    ///
    /// Форвардеры (запись, чей адрес указывает внутрь самой директории
    /// экспортов) пропускаются: это не код, а строка `"OTHER.dll.Name"`.
    /// Слот AddressOfFunctions без имени в Name Pointer Table остаётся
    /// затравкой: имя тогда `ord_{ordinal}`.
    pub(crate) fn dump_exports(&self) -> Vec<ExportedSymbol> {
        let mut out = Vec::new();
        for view in self.pe_views() {
            out.extend(self.exports_of(&view));
        }
        out.sort_by_key(|s| s.ordinal);
        out
    }

    fn exports_of(&self, view: &crate::pe::PeView) -> Vec<ExportedSymbol> {
        let Some((dir_rva, dir_size)) = self.data_directory(view, DIR_EXPORT) else {
            return Vec::new();
        };
        let base = view.base;
        let Some(dir) = self.entry(base, dir_rva, 0, 0, 40) else {
            return Vec::new();
        };

        let (
            Some(export_base),
            Some(n_funcs_decl),
            Some(n_names_decl),
            Some(addr_rva),
            Some(names_rva),
            Some(ordinals_rva),
        ) = (
            read32(dir, 16), // Base
            read32(dir, 20), // NumberOfFunctions
            read32(dir, 24), // NumberOfNames
            read32(dir, 28), // AddressOfFunctions
            read32(dir, 32), // AddressOfNames
            read32(dir, 36), // AddressOfNameOrdinals
        )
        else {
            return Vec::new();
        };

        // Потолок на объявленные числа: `Vec` ниже резервирует столько
        // `ExportedSymbol`, и вот суммарный резерв не должен превышать размер
        // самого образа. Поэтому делим на размер резервируемого элемента, а
        // не на размер читаемого поля-указателя: объявленное число под
        // `u32::MAX` иначе означало бы резерв на многие размеры образа по
        // одному полю из файла.
        let max_syms = view.cap / std::mem::size_of::<ExportedSymbol>();
        let n_funcs = (n_funcs_decl as usize).min(max_syms);
        let n_names = (n_names_decl as usize).min(max_syms);

        // Оба слагаемых — `u32`, расширенные до `u64`: их сумма не переполняет
        // `u64` никогда, поэтому здесь обычный `+`, а не `checked_add`, — в
        // отличие от адресных сложений ниже, где база из файла ничем не
        // ограничена.
        let forwarder = u64::from(dir_rva)..u64::from(dir_rva) + u64::from(dir_size);
        let mut named = vec![false; n_funcs];
        let mut out = Vec::with_capacity(n_funcs.max(n_names));

        for i in 0..n_names {
            let i = i as u64;
            let Some(name_ptr) = self.entry(base, names_rva, i, 4, 4) else {
                break;
            };
            let Some(index_bytes) = self.entry(base, ordinals_rva, i, 2, 2) else {
                break;
            };
            let index = u64::from(u16::from_le_bytes([index_bytes[0], index_bytes[1]]));

            let Some(name_rva) = read32(name_ptr, 0) else {
                continue;
            };
            let Some(name) =
                base.checked_add(u64::from(name_rva)).and_then(|at| self.read_c_string(at))
            else {
                continue;
            };
            if let Ok(slot) = usize::try_from(index)
                && let Some(seen) = named.get_mut(slot)
            {
                *seen = true;
            }

            let Some((addr, ordinal)) =
                self.export_slot(base, addr_rva, index, export_base, &forwarder)
            else {
                continue;
            };
            out.push(ExportedSymbol { name, addr, ordinal });
        }

        for (index, seen) in named.iter().enumerate() {
            if *seen {
                continue;
            }
            let Some((addr, ordinal)) =
                self.export_slot(base, addr_rva, index as u64, export_base, &forwarder)
            else {
                continue;
            };
            out.push(ExportedSymbol { name: format!("ord_{ordinal}"), addr, ordinal });
        }

        out
    }

    /// Адрес и ординал слота AddressOfFunctions, если это код, а не дыра
    /// и не форвардер.
    fn export_slot(
        &self,
        base: u64,
        addr_rva: u32,
        index: u64,
        export_base: u32,
        forwarder: &std::ops::Range<u64>,
    ) -> Option<(u64, u16)> {
        let func = self.entry(base, addr_rva, index, 4, 4)?;
        let func_rva = u64::from(read32(func, 0)?);
        if func_rva == 0 || forwarder.contains(&func_rva) {
            return None;
        }
        let addr = base.checked_add(func_rva)?;
        let ordinal = ordinal_number(export_base, index)?;
        Some((addr, ordinal))
    }

    /// `len` байт элемента `index` таблицы, начинающейся с `rva`, с шагом
    /// `stride`.
    ///
    /// Существует потому, что каждое из этих сложений берёт слагаемые из файла:
    /// `base` — это `ImageBase`, ничем не ограниченный, `rva` и `index` тоже
    /// пришли из разбираемых байтов. Обычный `+` здесь роняет нас паникой
    /// переполнения в debug и молча заворачивает адрес в release. Переполнение
    /// и выход за край образа — одно и то же событие для вызывающего: такого
    /// элемента нет.
    fn entry(&self, base: u64, rva: u32, index: u64, stride: u64, len: usize) -> Option<&[u8]> {
        let at = base.checked_add(u64::from(rva))?.checked_add(index.checked_mul(stride)?)?;
        self.bytes_at(at, len)
    }

    /// Строка до нулевого байта, не длиннее [`MAX_NAME`].
    ///
    /// Предел не косметический: у враждебного образа строка может «не
    /// кончаться» до конца образа, и без него один экспорт стоил бы мегабайта.
    fn read_c_string(&self, addr: u64) -> Option<String> {
        let bytes = (0..MAX_NAME)
            .map_while(|i| {
                // checked: `addr` уже собран из величин файла и может стоять у
                // самого потолка адресного пространства.
                let at = addr.checked_add(i as u64)?;
                self.bytes_at(at, 1).map(|b| b[0])
            })
            .take_while(|&b| b != 0)
            .collect::<Vec<u8>>();
        if bytes.is_empty() {
            return None;
        }
        String::from_utf8(bytes).ok()
    }
}

/// Ординал экспорта: `Base +` индекс в AddressOfFunctions. Не влезает в
/// `u16` — такого ординала в PE нет.
fn ordinal_number(base: u32, index: u64) -> Option<u16> {
    u16::try_from(u64::from(base).checked_add(index)?).ok()
}

/// Прочитать little-endian `u32` по смещению `at`, или `None`, если четырёх
/// байт там нет.
///
/// `Option`, а не индексация: этот крейт обязан не паниковать ни на каком
/// входе, а голое `bytes[at]` — паника по форме, даже если сегодня все
/// вызывающие передают достаточно длинный срез. `None` тут — то же событие,
/// что и неудавшееся чтение у вызывающего.
fn read32(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let b = bytes.get(at..end)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
