//! A single executable section, without the small fixture's fixed data layout.
pub fn image(text: Vec<u8>) -> Vec<u8> {
    let mut file = super::pe_fixture::x64().build();
    let raw = super::pe_fixture::SIZE_OF_HEADERS as usize;
    let size = text.len().div_ceil(0x200) * 0x200;
    let write = |file: &mut [u8], at, value: u32| {
        file[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    file[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    write(&mut file, 0x98 + 4, size as u32); // SizeOfCode
    write(&mut file, 0x98 + 56, (0x1000 + text.len().div_ceil(0x1000) * 0x1000) as u32);
    write(&mut file, 0x188 + 8, text.len() as u32); // VirtualSize
    write(&mut file, 0x188 + 16, size as u32); // SizeOfRawData
    file.resize(raw + size, 0);
    file[raw..raw + size].fill(0);
    file[raw..raw + text.len()].copy_from_slice(&text);
    file
}
