//! Дамп-фикстуры тестов `vect-image`: компактный minidump (SystemInfo +
//! MemoryList + ModuleList) и файл на диске для `Image::open_path`.
//! Общие для `minidump_test` и `dump_read_bench` (R5).

#![allow(dead_code)]

use std::path::PathBuf;

/// Байты, адрес и модуль фикстур `minidump_test` и `minidump_disk_test`.
pub const PAYLOAD: &[u8] = b"vect-minidump-payload";
pub const PAYLOAD_ADDR: u64 = 0x0001_4000_1000;
pub const MODULE_BASE: u64 = 0x0001_4000_0000;
pub const MODULE_SIZE: u32 = 0x2000;
pub const MODULE_NAME: &str = r"C:\app.exe";

/// Фикстура дампа на диске: rdex отображает файл (mmap), а не читает байты —
/// поэтому путь. Файл удаляется при drop.
pub struct DumpFile(pub PathBuf);

impl DumpFile {
    pub fn write(bytes: &[u8]) -> Self {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        // Счётчик вдобавок к времени: тесты идут параллельно, а часы Windows
        // грубее наносекунды — два фикстура с одним именем перезаписывали
        // друг друга (флейки на соседних тестах).
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("vect-image-test-{}-{n}-{seq}.dmp", std::process::id()));
        std::fs::write(&path, bytes).expect("write dump fixture");
        DumpFile(path)
    }
}

impl Drop for DumpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub const MDMP: u32 = 0x504d_444d;
pub const MDMP_VERSION: u32 = 42899;
pub const MODULE_LIST_STREAM: u32 = 4;
pub const MEMORY_LIST_STREAM: u32 = 5;
pub const SYSTEM_INFO_STREAM: u32 = 7;
pub const ARCH_AMD64: u16 = 9;

/// Один `MINIDUMP_MEMORY_DESCRIPTOR` на диапазон: StartOfMemoryRange (u64),
/// DataSize (u32), Rva (u32) — 16 байт; данные всех диапазонов лежат подряд
/// сразу за каталогом потоков.
pub fn minidump_with_ranges(
    ranges: &[(u64, &[u8])],
    module_base: u64,
    module_size: u32,
    module_name: &str,
) -> Vec<u8> {
    minidump_with_modules(ranges, &[(module_base, module_size, module_name)])
}

/// То же, что [`minidump_with_ranges`], но модулей несколько: `(база,
/// размер, имя)` — по записи `MINIDUMP_MODULE` (108 байт) на каждый, имена
/// (`MINIDUMP_STRING`) подряд за списком.
pub fn minidump_with_modules(ranges: &[(u64, &[u8])], modules: &[(u64, u32, &str)]) -> Vec<u8> {
    minidump_with_info(ranges, modules, &[])
}

/// `MEMORY_INFO_LIST_STREAM`: права страниц записаны, а не угаданы.
pub const MEMORY_INFO_LIST_STREAM: u32 = 16;
/// `PAGE_READONLY` / `PAGE_EXECUTE_READ`.
pub const PAGE_READONLY: u32 = 0x02;
pub const PAGE_EXECUTE_READ: u32 = 0x20;

/// То же, что [`minidump_with_modules`], и `MemoryInfoListStream` с
/// записью `(база, размер, Protect)` (`MEM_COMMIT`, `MEM_PRIVATE`) на каждый
/// элемент `info`; пустой `info` — поток не пишется, байты те же, что у
/// [`minidump_with_modules`] (на них стоят семена fuzz).
pub fn minidump_with_info(
    ranges: &[(u64, &[u8])],
    modules: &[(u64, u32, &str)],
    info: &[(u64, u64, u32)],
) -> Vec<u8> {
    minidump_with_threads(ranges, modules, info, &[])
}

/// `THREAD_LIST_STREAM`.
pub const THREAD_LIST_STREAM: u32 = 3;

/// То же, что [`minidump_with_info`], и `ThreadListStream` с записью
/// `MINIDUMP_THREAD` (48 байт: id и TEB; стека и контекста нет) на каждую
/// пару `(id, TEB)` из `threads`; пустой — поток не пишется, байты те же.
pub fn minidump_with_threads(
    ranges: &[(u64, &[u8])],
    modules: &[(u64, u32, &str)],
    info: &[(u64, u64, u32)],
    threads: &[(u32, u64)],
) -> Vec<u8> {
    let mut names: Vec<Vec<u8>> = Vec::new();
    for (_, _, module_name) in modules {
        let mut name = Vec::new();
        let units: Vec<u16> = module_name.encode_utf16().collect();
        name.extend_from_slice(&((units.len() * 2) as u32).to_le_bytes());
        for u in units {
            name.extend_from_slice(&u.to_le_bytes());
        }
        names.push(name);
    }

    let stream_count = 3u32 + u32::from(!info.is_empty()) + u32::from(!threads.is_empty());
    let dir_rva = 32u32;
    let body_rva = dir_rva + stream_count * 12;

    let payload_rva = body_rva;
    let payload_len: usize = ranges.iter().map(|(_, b)| b.len()).sum();
    let sys_rva = payload_rva + payload_len as u32;
    let sys_size = 56u32;
    let mem_rva = sys_rva + sys_size;
    let mem_size = 4 + 16 * ranges.len() as u32;
    let mod_rva = mem_rva + mem_size;
    let mod_size = 4 + 108 * modules.len() as u32;
    let name_rva = mod_rva + mod_size;
    let names_len: usize = names.iter().map(Vec::len).sum();

    let info_rva = name_rva + names_len as u32;
    let info_size = if info.is_empty() { 0 } else { 16 + 48 * info.len() as u32 };

    let thread_rva = info_rva + info_size;
    let thread_size = if threads.is_empty() { 0 } else { 4 + 48 * threads.len() as u32 };

    let mut f = vec![0u8; (thread_rva + thread_size) as usize];
    put32(&mut f, 0, MDMP);
    put32(&mut f, 4, MDMP_VERSION);
    put32(&mut f, 8, stream_count);
    put32(&mut f, 12, dir_rva);

    put32(&mut f, dir_rva as usize, SYSTEM_INFO_STREAM);
    put32(&mut f, dir_rva as usize + 4, sys_size);
    put32(&mut f, dir_rva as usize + 8, sys_rva);

    put32(&mut f, dir_rva as usize + 12, MEMORY_LIST_STREAM);
    put32(&mut f, dir_rva as usize + 16, mem_size);
    put32(&mut f, dir_rva as usize + 20, mem_rva);

    put32(&mut f, dir_rva as usize + 24, MODULE_LIST_STREAM);
    put32(&mut f, dir_rva as usize + 28, mod_size);
    put32(&mut f, dir_rva as usize + 32, mod_rva);

    put32(&mut f, mem_rva as usize, ranges.len() as u32);
    let mut at = payload_rva as usize;
    for (i, (addr, bytes)) in ranges.iter().enumerate() {
        f[at..at + bytes.len()].copy_from_slice(bytes);
        let d = mem_rva as usize + 4 + i * 16;
        put64(&mut f, d, *addr);
        put32(&mut f, d + 8, bytes.len() as u32);
        put32(&mut f, d + 12, at as u32);
        at += bytes.len();
    }

    put16(&mut f, sys_rva as usize, ARCH_AMD64);
    put16(&mut f, sys_rva as usize + 2, 6);
    f[sys_rva as usize + 6] = 8;
    f[sys_rva as usize + 7] = 1;
    put32(&mut f, sys_rva as usize + 8, 10);
    put32(&mut f, sys_rva as usize + 16, 22631);
    put32(&mut f, sys_rva as usize + 20, 2);

    put32(&mut f, mod_rva as usize, modules.len() as u32);
    let mut at = name_rva as usize;
    for (i, ((module_base, module_size, _), name)) in modules.iter().zip(&names).enumerate() {
        let m = mod_rva as usize + 4 + i * 108;
        put64(&mut f, m, *module_base);
        put32(&mut f, m + 8, *module_size);
        put32(&mut f, m + 20, at as u32);
        f[at..at + name.len()].copy_from_slice(name);
        at += name.len();
    }
    if !info.is_empty() {
        put32(&mut f, dir_rva as usize + 36, MEMORY_INFO_LIST_STREAM);
        put32(&mut f, dir_rva as usize + 40, info_size);
        put32(&mut f, dir_rva as usize + 44, info_rva);
        let at = info_rva as usize;
        put32(&mut f, at, 16);
        put32(&mut f, at + 4, 48);
        put64(&mut f, at + 8, info.len() as u64);
        for (i, &(base, size, protect)) in info.iter().enumerate() {
            let e = at + 16 + i * 48;
            put64(&mut f, e, base);
            put64(&mut f, e + 8, base);
            put32(&mut f, e + 16, protect);
            put64(&mut f, e + 24, size);
            put32(&mut f, e + 32, 0x1000); // MEM_COMMIT
            put32(&mut f, e + 36, protect);
            put32(&mut f, e + 40, 0x2_0000); // MEM_PRIVATE
        }
    }
    if !threads.is_empty() {
        let entry = dir_rva as usize + 12 * (3 + usize::from(!info.is_empty()));
        put32(&mut f, entry, THREAD_LIST_STREAM);
        put32(&mut f, entry + 4, thread_size);
        put32(&mut f, entry + 8, thread_rva);
        put32(&mut f, thread_rva as usize, threads.len() as u32);
        for (i, &(id, teb)) in threads.iter().enumerate() {
            let t = thread_rva as usize + 4 + i * 48;
            put32(&mut f, t, id);
            put64(&mut f, t + 16, teb);
        }
    }
    f
}

pub fn put16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

pub fn put32(f: &mut [u8], at: usize, v: u32) {
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn put64(f: &mut [u8], at: usize, v: u64) {
    f[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// Файл образа модуля для дампа — на диске, по drive-absolute пути (такой
/// путь rdex открывает сам); удаляется при drop.
pub struct ModuleFile(pub std::path::PathBuf);

impl ModuleFile {
    pub fn write(bytes: &[u8]) -> Self {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("vect-image-test-module-{}-{seq}.dll", std::process::id()));
        std::fs::write(&path, bytes).expect("write module file");
        Self(path)
    }
}

impl Drop for ModuleFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
