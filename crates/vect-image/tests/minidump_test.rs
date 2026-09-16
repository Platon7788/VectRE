//! Minidump as a read-only [`Image`]: sniff `MDMP`, load through rdex, never panic.
//!
//! The dump bytes are a compact header+streams fixture — not a copy of rdex's
//! thousand-line CONTEXT builder. Opening goes through [`Image::open`], which
//! must call rdex's public loader rather than reimplement it.

use vect_image::Image;

const MDMP: u32 = 0x504d_444d;
const MDMP_VERSION: u32 = 42899;
const MODULE_LIST_STREAM: u32 = 4;
const MEMORY_LIST_STREAM: u32 = 5;
const SYSTEM_INFO_STREAM: u32 = 7;
const ARCH_AMD64: u16 = 9;

const PAYLOAD: &[u8] = b"vect-minidump-payload";
const PAYLOAD_ADDR: u64 = 0x0001_4000_1000;
const MODULE_BASE: u64 = 0x0001_4000_0000;
const MODULE_SIZE: u32 = 0x2000;
const MODULE_NAME: &str = r"C:\app.exe";

#[test]
fn a_truncated_minidump_is_an_error_not_a_panic() {
    let err = match Image::open(b"MDMP") {
        Ok(_) => panic!("four bytes of MDMP are not a dump"),
        Err(e) => e,
    };
    let text = err.to_string();
    assert!(text.contains("minidump"), "sniffed dump path must name minidump: {text}");

    let mut header = vec![0u8; 32];
    header[0..4].copy_from_slice(&MDMP.to_le_bytes());
    header[4..8].copy_from_slice(&MDMP_VERSION.to_le_bytes());
    let err = match Image::open(&header) {
        Ok(_) => panic!("header without streams is not a dump"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("minidump"), "{err}");

    let mut garbage = vec![0u8; 128];
    garbage[0..4].copy_from_slice(b"MDMP");
    garbage[4..8].copy_from_slice(&MDMP_VERSION.to_le_bytes());
    assert!(Image::open(&garbage).is_err());
    assert!(Image::open_bytes(b"MDMP").is_err());
}

#[test]
fn a_minidump_fixture_yields_mapped_bytes() {
    let dump =
        minidump_with_mapped_bytes(PAYLOAD_ADDR, PAYLOAD, MODULE_BASE, MODULE_SIZE, MODULE_NAME);
    let image = Image::open(&dump).expect("rdex must accept this dump");

    assert_eq!(image.bytes_at(PAYLOAD_ADDR, PAYLOAD.len()), Some(PAYLOAD));
    assert_eq!(image.bytes_at(PAYLOAD_ADDR + PAYLOAD.len() as u64, 1), None);
    assert_eq!(image.bytes_at(0, 1), None);

    let modules = image.modules();
    assert!(
        modules.iter().any(|m| m.base == MODULE_BASE && m.size == u64::from(MODULE_SIZE)),
        "dump modules: {modules:?}"
    );
    assert!(modules.iter().any(|m| m.name.ends_with("app.exe")), "dump modules: {modules:?}");
    assert!(
        image.sections().iter().any(|s| s.contains(PAYLOAD_ADDR)),
        "sections: {:?}",
        image.sections()
    );
    assert_eq!(image.bits(), 64);
}

/// Compact minidump: SystemInfo + MemoryList + ModuleList. Not rdex's CONTEXT builder.
fn minidump_with_mapped_bytes(
    addr: u64,
    payload: &[u8],
    module_base: u64,
    module_size: u32,
    module_name: &str,
) -> Vec<u8> {
    let mut name = Vec::new();
    let units: Vec<u16> = module_name.encode_utf16().collect();
    name.extend_from_slice(&((units.len() * 2) as u32).to_le_bytes());
    for u in units {
        name.extend_from_slice(&u.to_le_bytes());
    }

    let stream_count = 3u32;
    let dir_rva = 32u32;
    let body_rva = dir_rva + stream_count * 12;

    let payload_rva = body_rva;
    let sys_rva = payload_rva + payload.len() as u32;
    let sys_size = 56u32;
    let mem_rva = sys_rva + sys_size;
    let mem_size = 4 + 16;
    let mod_rva = mem_rva + mem_size;
    let mod_size = 4 + 108;
    let name_rva = mod_rva + mod_size;

    let mut f = vec![0u8; name_rva as usize + name.len()];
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

    f[payload_rva as usize..payload_rva as usize + payload.len()].copy_from_slice(payload);

    put16(&mut f, sys_rva as usize, ARCH_AMD64);
    put16(&mut f, sys_rva as usize + 2, 6);
    f[sys_rva as usize + 6] = 8;
    f[sys_rva as usize + 7] = 1;
    put32(&mut f, sys_rva as usize + 8, 10);
    put32(&mut f, sys_rva as usize + 16, 22631);
    put32(&mut f, sys_rva as usize + 20, 2);

    put32(&mut f, mem_rva as usize, 1);
    put64(&mut f, mem_rva as usize + 4, addr);
    put32(&mut f, mem_rva as usize + 12, payload.len() as u32);
    put32(&mut f, mem_rva as usize + 16, payload_rva);

    put32(&mut f, mod_rva as usize, 1);
    let m = mod_rva as usize + 4;
    put64(&mut f, m, module_base);
    put32(&mut f, m + 8, module_size);
    put32(&mut f, m + 20, name_rva);

    f[name_rva as usize..name_rva as usize + name.len()].copy_from_slice(&name);
    f
}

fn put16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(f: &mut [u8], at: usize, v: u32) {
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(f: &mut [u8], at: usize, v: u64) {
    f[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
