//! Минимальный, но настоящий PE — тот, который `rdex::PeImage` принимает.
//!
//! Всё расположение зафиксировано константами, а не вычисляется. Фикстура, у
//! которой поехала раскладка, делает каждый рукописный адрес в тестах неверным
//! так, что это выглядит багом анализатора.

#![allow(dead_code)]

pub const SECTION_ALIGNMENT: u32 = 0x1000;
pub const FILE_ALIGNMENT: u32 = 0x200;
pub const SIZE_OF_HEADERS: u32 = 0x400;

/// Где лежит исполняемый код. Точка входа = начало этой секции.
pub const TEXT_RVA: u32 = 0x1000;
/// Где лежит таблица `RUNTIME_FUNCTION`.
pub const PDATA_RVA: u32 = 0x2000;
/// Где лежит директория экспортов.
pub const EDATA_RVA: u32 = 0x3000;
pub const SIZE_OF_IMAGE: u32 = 0x4000;

pub const PREFERRED_BASE_64: u64 = 0x0001_4000_0000;
pub const PREFERRED_BASE_32: u64 = 0x1000_0000;

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;

pub const DIR_EXPORT: usize = 0;
pub const DIR_EXCEPTION: usize = 3;
pub const DIR_BASERELOC: usize = 5;

/// Одна запись `RUNTIME_FUNCTION` (x64): начало, конец, ссылка на unwind-данные.
#[derive(Clone, Copy)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
}

/// Один экспорт. Пустое `name` — только ординал: слот в AddressOfFunctions
/// без записи в Name Pointer Table. `forward = Some("OTHER.dll.Name")` —
/// форвардер: слот указывает на эту строку внутри директории, `rva`
/// тогда не используется.
#[derive(Clone)]
pub struct Export {
    pub name: &'static str,
    pub rva: u32,
    pub forward: Option<&'static str>,
}

impl Export {
    pub fn code(name: &'static str, rva: u32) -> Self {
        Export { name, rva, forward: None }
    }

    pub fn forward(name: &'static str, target: &'static str) -> Self {
        Export { name, rva: 0, forward: Some(target) }
    }
}

pub struct Fixture {
    bits64: bool,
    base: u64,
    text: Vec<u8>,
    pdata: Vec<RuntimeFunction>,
    exports: Vec<Export>,
    /// F14: ещё имена слотов — `(индекс слота, имя)`: записи таблицы имён
    /// с ординалом слота; таблица сортируется по имени, и из имён слота
    /// главное у rdex 14 — первое по ней, остальные — псевдонимы.
    export_aliases: Vec<(usize, &'static str)>,
    /// F14: сколько раз повторить первую запись таблицы имён сразу за ней —
    /// тот же указатель на имя и тот же ординал (`PE1016` у rdex 14).
    export_name_repeats: usize,
    /// `IMAGE_OPTIONAL_HEADER.Subsystem`. Native (1) is a `.sys`, not a
    /// different format — [`Image::open`] must not refuse it.
    subsystem: u16,
    /// Директория релокаций `(rva, size)`; байты по `rva` — как есть в
    /// образе (нули → «Invalid PE reloc block size» у загрузчика).
    reloc_dir: Option<(u32, u32)>,
}

/// 64-битная фикстура: точка входа `ret`, ничего лишнего.
pub fn x64() -> Fixture {
    Fixture {
        bits64: true,
        base: PREFERRED_BASE_64,
        text: vec![0xC3], // ret
        pdata: Vec::new(),
        exports: Vec::new(),
        export_aliases: Vec::new(),
        export_name_repeats: 0,
        subsystem: 3, // IMAGE_SUBSYSTEM_WINDOWS_CUI
        reloc_dir: None,
    }
}

/// 32-битная фикстура. У x86-образов `.pdata` не бывает — это часть контракта,
/// который проверяет `pdata_test.rs`.
pub fn x86() -> Fixture {
    Fixture {
        bits64: false,
        base: PREFERRED_BASE_32,
        text: vec![0xC3],
        pdata: Vec::new(),
        exports: Vec::new(),
        export_aliases: Vec::new(),
        export_name_repeats: 0,
        subsystem: 3,
        reloc_dir: None,
    }
}

impl Fixture {
    /// Заменить содержимое `.text`. Байты кладутся по [`TEXT_RVA`].
    pub fn with_text(mut self, text: Vec<u8>) -> Self {
        self.text = text;
        self
    }

    pub fn with_pdata(mut self, entries: Vec<RuntimeFunction>) -> Self {
        self.pdata = entries;
        self
    }

    /// F14: ещё одно имя слоту `slot` (индекс в `with_exports`): запись
    /// таблицы имён с тем же ординалом.
    pub fn with_export_alias(mut self, slot: usize, name: &'static str) -> Self {
        self.export_aliases.push((slot, name));
        self
    }

    /// F14: первая (по имени) запись таблицы имён повторена `n` раз сразу
    /// за собой.
    pub fn with_export_name_repeats(mut self, n: usize) -> Self {
        self.export_name_repeats = n;
        self
    }

    pub fn with_exports(mut self, exports: Vec<Export>) -> Self {
        self.exports = exports;
        self
    }

    /// Переопределить предпочитаемую базу образа.
    ///
    /// Существует ради одного теста — про базу у потолка адресного
    /// пространства, где обычное сложение переполняется.
    pub fn with_base(mut self, base: u64) -> Self {
        self.base = base;
        self
    }

    /// `IMAGE_SUBSYSTEM_*`. Native (1) — то, что у `.sys`.
    pub fn with_subsystem(mut self, subsystem: u16) -> Self {
        self.subsystem = subsystem;
        self
    }

    /// Директория релокаций, указывающая на `rva` внутри образа. Байты там
    /// остаются нулями — первый же блок объявляет размер 0, и загрузчик
    /// называет цепочку битой.
    pub fn with_reloc_dir(mut self, rva: u32, size: u32) -> Self {
        self.reloc_dir = Some((rva, size));
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let optional_size: u16 = if self.bits64 { 0xF0 } else { 0xE0 };
        let section_count: u16 = 3;

        let text_raw = SIZE_OF_HEADERS;
        let pdata_raw = text_raw + FILE_ALIGNMENT;
        let edata_raw = pdata_raw + FILE_ALIGNMENT;
        let file_len = (edata_raw + FILE_ALIGNMENT) as usize;

        let mut f = vec![0u8; file_len];

        // ── DOS header ───────────────────────────────────────────────────────
        f[0] = b'M';
        f[1] = b'Z';
        write32(&mut f, 0x3C, 0x80); // e_lfanew

        let nt = 0x80usize;
        f[nt] = b'P';
        f[nt + 1] = b'E';

        // ── IMAGE_FILE_HEADER ────────────────────────────────────────────────
        let fh = nt + 4;
        write16(&mut f, fh, if self.bits64 { 0x8664 } else { 0x014C }); // Machine
        write16(&mut f, fh + 2, section_count);
        write16(&mut f, fh + 16, optional_size);
        // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        write16(&mut f, fh + 18, 0x0022);

        // ── IMAGE_OPTIONAL_HEADER ────────────────────────────────────────────
        let oh = fh + 20;
        write16(&mut f, oh, if self.bits64 { 0x020B } else { 0x010B }); // Magic
        write32(&mut f, oh + 0x04, FILE_ALIGNMENT); // SizeOfCode
        write32(&mut f, oh + 0x10, TEXT_RVA); // AddressOfEntryPoint
        write32(&mut f, oh + 0x14, TEXT_RVA); // BaseOfCode

        // Дальше раскладка расходится: у PE32 после BaseOfCode идёт BaseOfData
        // (u32), а ImageBase — тоже u32; у PE32+ ImageBase — u64 и BaseOfData
        // нет вовсе. Отсюда сдвиг на 4 байта во всём хвосте.
        let tail = if self.bits64 {
            write64(&mut f, oh + 0x18, self.base);
            oh + 0x20
        } else {
            write32(&mut f, oh + 0x18, 0); // BaseOfData
            write32(&mut f, oh + 0x1C, self.base as u32);
            oh + 0x20
        };

        write32(&mut f, tail, SECTION_ALIGNMENT);
        write32(&mut f, tail + 4, FILE_ALIGNMENT);
        write16(&mut f, tail + 8, 6); // MajorOperatingSystemVersion
        write16(&mut f, tail + 16, 6); // MajorSubsystemVersion
        write32(&mut f, tail + 24, SIZE_OF_IMAGE);
        write32(&mut f, tail + 28, SIZE_OF_HEADERS);
        write16(&mut f, tail + 36, self.subsystem);

        // Числовые поля стека и кучи — четыре значения указательной ширины,
        // затем LoaderFlags (u32) и NumberOfRvaAndSizes (u32). Отсюда и вся
        // разница в смещениях: у PE32+ эта четвёрка занимает 32 байта, у PE32 —
        // 16, так что директории начинаются на 16 байт раньше.
        //
        // Абсолютные смещения от начала optional header, для сверки с SDM:
        //   PE32+ : 0x68 LoaderFlags, 0x6C NumberOfRvaAndSizes, 0x70 DataDirectory
        //   PE32  : 0x58 LoaderFlags, 0x5C NumberOfRvaAndSizes, 0x60 DataDirectory
        // `tail` = oh + 0x20 в обоих случаях.
        let dirs = if self.bits64 {
            write32(&mut f, tail + 0x4C, 16); // NumberOfRvaAndSizes @ oh+0x6C
            tail + 0x50 // DataDirectory @ oh+0x70
        } else {
            write32(&mut f, tail + 0x3C, 16); // NumberOfRvaAndSizes @ oh+0x5C
            tail + 0x40 // DataDirectory @ oh+0x60
        };

        if !self.pdata.is_empty() {
            write32(&mut f, dirs + DIR_EXCEPTION * 8, PDATA_RVA);
            write32(&mut f, dirs + DIR_EXCEPTION * 8 + 4, (self.pdata.len() * 12) as u32);
        }
        if !self.exports.is_empty() {
            write32(&mut f, dirs + DIR_EXPORT * 8, EDATA_RVA);
            write32(&mut f, dirs + DIR_EXPORT * 8 + 4, FILE_ALIGNMENT);
        }
        if let Some((rva, size)) = self.reloc_dir {
            write32(&mut f, dirs + DIR_BASERELOC * 8, rva);
            write32(&mut f, dirs + DIR_BASERELOC * 8 + 4, size);
        }

        // ── Таблица секций ───────────────────────────────────────────────────
        let sections = dirs + 16 * 8;
        put_section(
            &mut f,
            sections,
            b".text",
            TEXT_RVA,
            text_raw,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        );
        put_section(
            &mut f,
            sections + 40,
            b".pdata",
            PDATA_RVA,
            pdata_raw,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        put_section(
            &mut f,
            sections + 80,
            b".edata",
            EDATA_RVA,
            edata_raw,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );

        // ── Содержимое секций ────────────────────────────────────────────────
        let text_at = text_raw as usize;
        f[text_at..text_at + self.text.len()].copy_from_slice(&self.text);

        for (i, entry) in self.pdata.iter().enumerate() {
            let at = pdata_raw as usize + i * 12;
            write32(&mut f, at, entry.begin_rva);
            write32(&mut f, at + 4, entry.end_rva);
            write32(&mut f, at + 8, 0); // UnwindInfoAddress — нам не нужен
        }

        if !self.exports.is_empty() {
            self.put_export_directory(&mut f, edata_raw as usize);
        }

        f
    }

    /// `IMAGE_EXPORT_DIRECTORY` с таблицами адресов, имён и ординалов подряд.
    ///
    /// Пустое имя не попадает в AddressOfNames: `NumberOfFunctions` считает
    /// все слоты, `NumberOfNames` — только именованные.
    fn put_export_directory(&self, f: &mut [u8], at: usize) {
        let n_funcs = self.exports.len() as u32;
        // Записи таблицы имён по порядку: `(ординал-индекс, имя, повтор
        // предыдущей)` — имена слотов, первая повторена, затем псевдонимы.
        // Таблица отсортирована по имени (байтами), как у линкера и как её
        // ищет `LdrpNameToOrdinal` (иначе rdex 14 пишет `PE1008`); ничьи —
        // в порядке объявления.
        let mut entries: Vec<(u16, &str, bool)> = Vec::new();
        for (i, export) in self.exports.iter().enumerate() {
            if !export.name.is_empty() {
                entries.push((i as u16, export.name, false));
            }
        }
        for &(slot, name) in &self.export_aliases {
            entries.push((slot as u16, name, false));
        }
        entries.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
        if let Some(&(first_ordinal, first_name, _)) = entries.first() {
            for _ in 0..self.export_name_repeats {
                entries.insert(1, (first_ordinal, first_name, true));
            }
        }
        let n_names = entries.len() as u32;
        let addr_rva = EDATA_RVA + 40;
        let names_rva = addr_rva + n_funcs * 4;
        let ordinals_rva = names_rva + n_names * 4;
        let strings_rva = ordinals_rva + n_names * 2;

        write32(f, at + 16, 1); // Base (первый ординал)
        write32(f, at + 20, n_funcs); // NumberOfFunctions
        write32(f, at + 24, n_names); // NumberOfNames
        write32(f, at + 28, addr_rva);
        write32(f, at + 32, names_rva);
        write32(f, at + 36, ordinals_rva);

        // Адреса кода — сразу; форвардеры получат адрес своей строки ниже,
        // когда та будет записана вслед за именами.
        for (i, export) in self.exports.iter().enumerate() {
            let off = at + (addr_rva - EDATA_RVA) as usize + i * 4;
            write32(f, off, export.rva);
        }

        let mut string_at = strings_rva;
        let mut last_name_at = strings_rva;
        for (name_i, &(ordinal_index, name, repeat)) in entries.iter().enumerate() {
            let name_off = at + (names_rva - EDATA_RVA) as usize + name_i * 4;
            let ord_off = at + (ordinals_rva - EDATA_RVA) as usize + name_i * 2;
            write16(f, ord_off, ordinal_index);
            if repeat {
                write32(f, name_off, last_name_at);
                continue;
            }
            write32(f, name_off, string_at);
            last_name_at = string_at;

            let bytes = name.as_bytes();
            let dst = at + (string_at - EDATA_RVA) as usize;
            f[dst..dst + bytes.len()].copy_from_slice(bytes);
            string_at += bytes.len() as u32 + 1;
        }

        // `Name` — имя DLL (без него rdex 14 пишет `PE1005`).
        let dll_name = b"fixture.dll";
        write32(f, at + 12, string_at);
        let dst = at + (string_at - EDATA_RVA) as usize;
        f[dst..dst + dll_name.len()].copy_from_slice(dll_name);
        string_at += dll_name.len() as u32 + 1;

        // Строки форвардеров лежат внутри директории (`[EDATA_RVA, EDATA_RVA +
        // FILE_ALIGNMENT)`): именно по этому признаку загрузчик отличает
        // форвардер от кода.
        for (i, export) in self.exports.iter().enumerate() {
            let Some(target) = export.forward else {
                continue;
            };
            let off = at + (addr_rva - EDATA_RVA) as usize + i * 4;
            write32(f, off, string_at);
            let bytes = target.as_bytes();
            let dst = at + (string_at - EDATA_RVA) as usize;
            f[dst..dst + bytes.len()].copy_from_slice(bytes);
            string_at += bytes.len() as u32 + 1;
        }
    }
}

/// Файловое смещение поля `Size` у директории исключений в 64-битной фикстуре.
///
/// Существует ради одного теста — про объявленный размер, которому нельзя
/// верить. Считается из той же раскладки, что и `build`, а не переписывается
/// числом: константа здесь разъехалась бы с раскладкой молча.
pub fn exception_directory_size_offset() -> usize {
    let nt = 0x80usize;
    let oh = nt + 4 + 20;
    let dirs = oh + 0x70; // PE32+: DataDirectory
    dirs + DIR_EXCEPTION * 8 + 4 // +4 — поле Size, после Rva
}

/// Файловое смещение поля `Size` у директории экспорта в 64-битной фикстуре.
/// Та же раскладка, что у `exception_directory_size_offset`.
pub fn export_directory_size_offset() -> usize {
    let nt = 0x80usize;
    let oh = nt + 4 + 20;
    let dirs = oh + 0x70;
    dirs + DIR_EXPORT * 8 + 4
}

fn put_section(f: &mut [u8], at: usize, name: &[u8], rva: u32, raw: u32, characteristics: u32) {
    f[at..at + name.len()].copy_from_slice(name);
    write32(f, at + 8, SECTION_ALIGNMENT); // VirtualSize
    write32(f, at + 12, rva); // VirtualAddress
    write32(f, at + 16, FILE_ALIGNMENT); // SizeOfRawData
    write32(f, at + 20, raw); // PointerToRawData
    write32(f, at + 36, characteristics);
}

pub fn write16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

pub fn write32(f: &mut [u8], at: usize, v: u32) {
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn write64(f: &mut [u8], at: usize, v: u64) {
    f[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
