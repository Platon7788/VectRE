//! Format boundary controls; no synthetic thread context is presented as real.
use super::minidump::{SYSTEM_INFO_STREAM, minidump_with_modules, put16};

pub const BASE: u64 = 0x40_0000;
pub const CODE: &[u8] = &[0x48, 0xff, 0xc0, 0xc3];

pub fn fixture(bits: u32, wow64: bool) -> Vec<u8> {
    assert!(matches!(bits, 32 | 64));
    let mut modules = vec![(BASE, 0x1000, r"X:\vect-fixture\app.exe")];
    if wow64 {
        modules.push((0x70_0000, 0x1000, r"X:\vect-fixture\wow64cpu.dll"));
    }
    let mut bytes = minidump_with_modules(&[(BASE, CODE)], &modules);
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let directory = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let info = (0..count)
        .map(|i| directory + 12 * i)
        .find(|&at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) == SYSTEM_INFO_STREAM)
        .expect("fixture has system info");
    let rva = u32::from_le_bytes(bytes[info + 8..info + 12].try_into().unwrap()) as usize;
    put16(&mut bytes, rva, if bits == 32 { 0 } else { 9 });
    bytes
}
