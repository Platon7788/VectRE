//! Дамп-фикстуры тестов `vect-image`: компактный minidump (SystemInfo +
//! MemoryList + ModuleList) и файл на диске для `Image::open_path`.
//! Общие для `minidump_test` и `dump_read_bench` (R5).

#![allow(dead_code)]

use std::path::PathBuf;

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

    let stream_count = 3u32;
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

    let mut f = vec![0u8; name_rva as usize + names_len];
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
