use crate::Image;

/// Экспортированное имя и адрес, на который оно указывает.
#[derive(Debug, Clone)]
pub struct ExportedSymbol {
    pub name: String,
    pub addr: u64,
}

/// `IMAGE_DIRECTORY_ENTRY_EXPORT`.
const DIR_EXPORT: usize = 0;
/// Насколько далеко ищется терминирующий ноль имени, прежде чем сдаться.
const MAX_NAME: usize = 512;

impl Image {
    /// Экспорты по имени — вторая после `.pdata` группа затравок для поиска
    /// функций, и единственная на x86.
    ///
    /// Форвардеры (запись, чей адрес указывает внутрь самой директории
    /// экспортов) пропускаются: это не код, а строка `"OTHER.dll.Name"`.
    pub fn exports(&self) -> Vec<ExportedSymbol> {
        let Some((dir_rva, dir_size)) = self.pe().data_directory(DIR_EXPORT) else {
            return Vec::new();
        };
        let base = self.base();
        let Some(dir) = self.entry(base, dir_rva, 0, 0, 40) else {
            return Vec::new();
        };

        let (Some(declared), Some(addr_rva), Some(names_rva), Some(ordinals_rva)) = (
            read32(dir, 24), // NumberOfNames
            read32(dir, 28), // AddressOfFunctions
            read32(dir, 32), // AddressOfNames
            read32(dir, 36), // AddressOfNameOrdinals
        ) else {
            return Vec::new();
        };
        let declared = declared as usize;

        // Потолок на `NumberOfNames`: `Vec::with_capacity(count)` ниже
        // резервирует `count` штук `ExportedSymbol`, и вот суммарный резерв не
        // должен превышать размер самого образа. Поэтому делим на размер
        // резервируемого элемента, а не на размер читаемого поля-указателя:
        // объявленное число под `u32::MAX` иначе означало бы резерв на многие
        // размеры образа по одному полю из файла.
        let count = declared.min(self.pe().image().len() / std::mem::size_of::<ExportedSymbol>());

        // Оба слагаемых — `u32`, расширенные до `u64`: их сумма не переполняет
        // `u64` никогда, поэтому здесь обычный `+`, а не `checked_add`, — в
        // отличие от адресных сложений ниже, где база из файла ничем не
        // ограничена.
        let forwarder = u64::from(dir_rva)..u64::from(dir_rva) + u64::from(dir_size);
        let mut out = Vec::with_capacity(count);

        for i in 0..count {
            let i = i as u64;
            let Some(name_ptr) = self.entry(base, names_rva, i, 4, 4) else {
                break;
            };
            let Some(ordinal) = self.entry(base, ordinals_rva, i, 2, 2) else {
                break;
            };
            let ordinal = u64::from(u16::from_le_bytes([ordinal[0], ordinal[1]]));

            let Some(func) = self.entry(base, addr_rva, ordinal, 4, 4) else {
                continue;
            };
            let Some(func_rva) = read32(func, 0) else {
                continue;
            };
            let func_rva = u64::from(func_rva);
            if func_rva == 0 || forwarder.contains(&func_rva) {
                continue;
            }

            let Some(name_rva) = read32(name_ptr, 0) else {
                continue;
            };
            let Some(name) = base
                .checked_add(u64::from(name_rva))
                .and_then(|at| self.read_c_string(at))
            else {
                continue;
            };
            let Some(addr) = base.checked_add(func_rva) else {
                continue;
            };
            out.push(ExportedSymbol { name, addr });
        }

        out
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
        let at = base
            .checked_add(u64::from(rva))?
            .checked_add(index.checked_mul(stride)?)?;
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
