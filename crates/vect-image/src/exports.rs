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
        let Some(dir) = self.bytes_at(base + u64::from(dir_rva), 40) else {
            return Vec::new();
        };

        let count = read32(dir, 24) as usize; // NumberOfNames
        let addr_rva = read32(dir, 28); // AddressOfFunctions
        let names_rva = read32(dir, 32); // AddressOfNames
        let ordinals_rva = read32(dir, 36); // AddressOfNameOrdinals

        let forwarder = u64::from(dir_rva)..u64::from(dir_rva) + u64::from(dir_size);
        let mut out = Vec::with_capacity(count);

        for i in 0..count {
            let Some(name_ptr) = self.bytes_at(base + u64::from(names_rva) + (i * 4) as u64, 4)
            else {
                break;
            };
            let Some(ordinal) =
                self.bytes_at(base + u64::from(ordinals_rva) + (i * 2) as u64, 2)
            else {
                break;
            };
            let ordinal = u16::from_le_bytes([ordinal[0], ordinal[1]]) as u64;

            let Some(func) = self.bytes_at(base + u64::from(addr_rva) + ordinal * 4, 4) else {
                continue;
            };
            let func_rva = u64::from(read32(func, 0));
            if func_rva == 0 || forwarder.contains(&func_rva) {
                continue;
            }

            let Some(name) = self.read_c_string(base + u64::from(read32(name_ptr, 0))) else {
                continue;
            };
            out.push(ExportedSymbol { name, addr: base + func_rva });
        }

        out
    }

    /// Строка до нулевого байта, не длиннее [`MAX_NAME`].
    ///
    /// Предел не косметический: у враждебного образа строка может «не
    /// кончаться» до конца образа, и без него один экспорт стоил бы мегабайта.
    fn read_c_string(&self, addr: u64) -> Option<String> {
        let bytes = (0..MAX_NAME)
            .map_while(|i| self.bytes_at(addr + i as u64, 1).map(|b| b[0]))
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
