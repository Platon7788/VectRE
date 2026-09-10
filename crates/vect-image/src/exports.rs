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

        let declared = read32(dir, 24) as usize; // NumberOfNames
        let addr_rva = read32(dir, 28); // AddressOfFunctions
        let names_rva = read32(dir, 32); // AddressOfNames
        let ordinals_rva = read32(dir, 36); // AddressOfNameOrdinals

        // Потолок на `NumberOfNames`: каждое имя стоит минимум четырёх байт в
        // таблице указателей, так что больше, чем образ вмещает таких записей,
        // их быть не может. Без потолка объявленное число под `u32::MAX`
        // означало бы резерв на гигабайты по одному полю из файла.
        let count = declared.min(self.pe().image().len() / 4);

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
            let func_rva = u64::from(read32(func, 0));
            if func_rva == 0 || forwarder.contains(&func_rva) {
                continue;
            }

            let Some(name) = base
                .checked_add(u64::from(read32(name_ptr, 0)))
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

fn read32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}
