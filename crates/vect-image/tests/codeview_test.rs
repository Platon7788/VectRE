//! Fixed PE32/PE32+ byte layouts check RSDS without invoking the adapter to build it.
use vect_image::{CodeView, Image, codeview, pdb_basename};
mod pe_fixture;
use pe_fixture as fixture;

fn pe(bits: u32, size: u32) -> Vec<u8> {
    let mut file = if bits == 64 { fixture::x64() } else { fixture::x86() }.build();
    let directory = 0x98 + if bits == 64 { 112 } else { 96 } + 6 * 8;
    file[directory..directory + 4].copy_from_slice(&0x3000u32.to_le_bytes());
    file[directory + 4..directory + 8].copy_from_slice(&size.to_le_bytes());
    file[0x800 + 12..0x800 + 16].copy_from_slice(&2u32.to_le_bytes());
    file[0x800 + 16..0x800 + 20].copy_from_slice(&34u32.to_le_bytes());
    file[0x800 + 20..0x800 + 24].copy_from_slice(&0x3040u32.to_le_bytes());
    file[0x840..0x844].copy_from_slice(b"RSDS");
    file[0x844..0x854].copy_from_slice(&[0x12; 16]);
    file[0x854..0x858].copy_from_slice(&7u32.to_le_bytes());
    file[0x858..0x862].copy_from_slice(b"test.pdb\0\0");
    file
}

#[test]
fn rsds_file_byte_order_and_filename_are_exact_in_both_modes() {
    for bits in [32, 64] {
        let image = Image::open(&pe(bits, 28)).unwrap();
        assert_eq!(
            codeview(&image).unwrap(),
            Some(CodeView { guid: [0x12; 16], age: 7, filename: "test.pdb".into() })
        );
    }
}

#[test]
fn absent_truncated_over_budget_and_ambiguous_identities_are_distinct() {
    assert_eq!(codeview(&Image::open(&fixture::x64().build()).unwrap()).unwrap(), None);
    for size in [1, 27, 29, 28 * 4097] {
        if size == 28 * 4097 {
            assert!(Image::open(&pe(64, size)).is_err(), "PE geometry rejects this before RSDS");
        } else {
            assert!(codeview(&Image::open(&pe(64, size)).unwrap()).is_err());
        }
    }
    let mut file = pe(64, 56);
    file.copy_within(0x800..0x81c, 0x81c);
    file[0x81c + 20..0x81c + 24].copy_from_slice(&0x3080u32.to_le_bytes());
    file.copy_within(0x840..0x862, 0x880);
    file[0x884] = 0x13;
    assert!(codeview(&Image::open(&file).unwrap()).unwrap_err().contains("ambiguous"));
}

#[test]
fn invalid_payloads_never_become_missing_symbols() {
    for (offset, bytes) in [(0x810, 24u32.to_le_bytes()), (0x814, 0xfffffff0u32.to_le_bytes())] {
        let mut file = pe(64, 28);
        file[offset..offset + 4].copy_from_slice(&bytes);
        assert!(codeview(&Image::open(&file).unwrap()).is_err());
    }
    let mut file = pe(64, 28);
    file[0x858..0x862].fill(b'x');
    assert!(codeview(&Image::open(&file).unwrap()).is_err());
}

#[test]
fn recorded_paths_only_select_a_valid_local_basename() {
    assert_eq!(pdb_basename(r"D:\build\NxT.pdb"), Some("NxT.pdb"));
    assert_eq!(pdb_basename(r"\\host\share\NxT.pdb"), Some("NxT.pdb"));
    for bad in [
        "..",
        ".",
        "",
        "file.pdb:stream",
        "file.pdb.",
        "file.pdb ",
        "NUL.pdb",
        "COM1.pdb",
        "COM¹.pdb",
        "com².pdb",
        "COM³.extra.pdb",
        "LPT¹.pdb",
        "lpt².pdb",
        "LPT³.pdb",
        "file.exe",
        "a\nb.pdb",
    ] {
        assert_eq!(pdb_basename(bad), None, "{bad:?}");
    }
}
