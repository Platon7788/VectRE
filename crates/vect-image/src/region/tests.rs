//! Имя файла региона, ответ, ключ, отказы и открытие одного региона.

use std::path::{Path, PathBuf};

use super::*;
use crate::{Image, ImageError};

/// Каталог теста под `TMP` (у сборок VectRE — на D:).
fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vectre-rgn3-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

/// `push ebp; mov ebp, esp; call +5…`: код x86 с прологом, ret в конце.
fn code32() -> Vec<u8> {
    let mut v = vec![0x55, 0x8B, 0xEC, 0x5D, 0xC3];
    v.resize(0x1000, 0xCC);
    v
}

#[test]
fn names_of_the_dumper_parse_and_others_do_not() {
    let n = parse_region_name("region_0000000006CD0000_02DF2000_RX.bin").unwrap();
    assert_eq!((n.base, n.size, n.protection.as_str()), (0x6CD_0000, 0x2DF_2000, "RX"));
    assert!(n.executable());
    let n = parse_region_name("REGION_00007FF6A0000000_00001000_rw.BIN").unwrap();
    assert_eq!((n.base, n.protection.as_str()), (0x7FF6_A000_0000, "RW"));
    assert!(!n.executable());
    assert!(parse_region_name("region_0000000000390000_00001000_WCX.bin").unwrap().executable());
    for bad in [
        "region_6CD0000_02DF2000_RX.bin",
        "region_0000000006CD0000_2DF2000_RX.bin",
        "region_0000000006CD0000_02DF2000_.bin",
        "region_0000000006CD0000_02DF2000_RX.dmp",
        "region_000000000GCD0000_02DF2000_RX.bin",
        "region_0000000006CD0000_02DF2000_R1.bin",
        "L2.bin",
        "",
    ] {
        assert_eq!(parse_region_name(bad), None, "{bad:?}");
    }
}

#[test]
fn answers_read_back_from_their_text() {
    for p in [
        RegionParams { base: 0x6CD_0000, bits: 32, code: true },
        RegionParams { base: u64::MAX, bits: 64, code: false },
    ] {
        assert_eq!(RegionParams::parse_text(&p.to_text()), Some(p));
    }
    assert_eq!(RegionParams::parse_text("0x10:16:code"), None);
    assert_eq!(RegionParams::parse_text("0x10:32:both"), None);
    assert_eq!(RegionParams::parse_text("0x10:32:code:x"), None);
    assert_eq!(parse_hex("0x7ff6`a0000000"), Some(0x7FF6_A000_0000));
    assert_eq!(parse_hex("6cd0000"), Some(0x6CD_0000));
    assert_eq!(parse_hex("0x"), None);
    assert_eq!(parse_hex("zz"), None);
}

#[test]
fn the_key_holds_base_bitness_and_kind() {
    let sha = [7u8; 32];
    let p = RegionParams { base: 0x1000, bits: 32, code: true };
    let k = region_identity(&sha, p);
    assert_eq!(k, region_identity(&sha, p));
    assert_ne!(k, region_identity(&sha, RegionParams { base: 0x2000, ..p }));
    assert_ne!(k, region_identity(&sha, RegionParams { bits: 64, ..p }));
    assert_ne!(k, region_identity(&sha, RegionParams { code: false, ..p }));
    assert_ne!(k, region_identity(&[8u8; 32], p));
}

#[test]
fn a_named_code_region_opens_at_its_base() {
    let d = dir("named");
    let path = write(&d, "region_0000000006CD0000_00001000_RX.bin", &code32());
    assert!(matches!(raw_region(&path), RawRegion::Region(ref s) if !s.answered));
    let image = Image::open_path(&path).unwrap();
    assert!(image.is_region() && image.is_dump() && !image.is_snapshot());
    assert_eq!((image.base(), image.bits(), image.end()), (0x6CD_0000, 32, 0x6CD_1000));
    assert_eq!(image.entry_point(), Some(0x6CD_0000));
    assert!(image.is_executable(0x6CD_0000) && !image.is_executable(0x6CD_1000));
    assert!(image.is_read_only(0x6CD_0000, 4), "RX has no write");
    assert_eq!(image.bytes_at(0x6CD_0000, 3).as_deref(), Some(&[0x55, 0x8B, 0xEC][..]));
    assert_eq!(image.bytes_at(0x6CD_0FFF, 2), None, "past the end");
    assert!(image.modules().is_empty() && image.imports_slice().is_empty());
    assert!(image.exports_slice().is_empty());
    let info = image.region().unwrap();
    assert!(info.from_name);
    assert_eq!(info.bits_from, BitsFrom::Assumed);
    assert_eq!(info.protection.as_deref(), Some("RX"));
    assert!(
        image.diagnostics().iter().any(|l| l.starts_with("RGN0035")),
        "{:?}",
        image.diagnostics()
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_data_region_has_no_entry_and_no_code() {
    let d = dir("data");
    let path = write(&d, "region_0000000000400000_00000010_RW.bin", b"hello, world\0\0\0\0");
    let image = Image::open_path(&path).unwrap();
    assert_eq!(image.entry_point(), None);
    assert!(!image.is_executable(0x40_0000));
    assert!(!image.is_read_only(0x40_0000, 1));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_unnamed_file_needs_an_answer_and_takes_it() {
    let d = dir("answer");
    let path = write(&d, "piece.bin", &code32());
    assert_eq!(raw_region(&path), RawRegion::NeedsAnswer);
    match Image::open_path(&path) {
        Err(ImageError::RegionNeedsParams(why)) => {
            assert!(why.starts_with("RGN0030") && why.contains("--base") && why.contains("bits"));
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    let p = RegionParams { base: 0x1_4000_0000, bits: 64, code: true };
    remember_region(&path, p);
    assert_eq!(region_answer(&d.join(".").join("piece.bin")), Some(p), "same file, other spelling");
    let image = Image::open_path(&path).unwrap();
    assert_eq!((image.base(), image.bits()), (0x1_4000_0000, 64));
    assert!(!image.region().unwrap().from_name);
    forget_region(&path);
    assert_eq!(raw_region(&path), RawRegion::NeedsAnswer);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_answer_beats_the_name_and_says_so() {
    let d = dir("beats");
    let path = write(&d, "region_0000000000400000_00001000_RW.bin", &code32());
    remember_region(&path, RegionParams { base: 0x50_0000, bits: 32, code: true });
    let image = Image::open_path(&path).unwrap();
    assert_eq!(image.base(), 0x50_0000);
    assert!(image.is_executable(0x50_0000), "the choice «code» wins over RW");
    assert!(image.diagnostics().iter().any(|l| l.starts_with("RGN0037")));
    forget_region(&path);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn refusals_have_codes_and_never_panic() {
    let d = dir("refuse");
    let empty = write(&d, "region_0000000000400000_00000000_RW.bin", b"");
    let why = |p: &Path| match Image::open_path(p) {
        Err(ImageError::NotARegion(why)) => why,
        other => panic!("{:?}", other.map(|_| ())),
    };
    assert!(why(&empty).starts_with("RGN0031"));
    let high = write(&d, "region_00000000FFFFF000_00002000_RX.bin", &[0x90; 0x2000]);
    remember_region(&high, RegionParams { base: 0xFFFF_F000, bits: 32, code: true });
    assert!(why(&high).starts_with("RGN0032"), "past 4 GiB in 32 bits");
    remember_region(&high, RegionParams { base: u64::MAX - 0x10, bits: 64, code: true });
    assert!(why(&high).starts_with("RGN0032"), "past 2^64");
    remember_region(&high, RegionParams { base: 0x1000, bits: 16, code: true });
    assert!(why(&high).starts_with("RGN0033"));
    forget_region(&high);
    // Без ответа имя выше 4 ГиБ даёт 64 бита, а не отказ.
    let image = Image::open_path(&high).unwrap();
    assert_eq!((image.bits(), image.region().unwrap().bits_from), (64, BitsFrom::AboveFourGiB));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_size_that_disagrees_with_the_name_is_a_line_not_a_refusal() {
    let d = dir("size");
    let short = write(&d, "region_0000000000400000_00002000_R.bin", &[1; 0x1000]);
    let image = Image::open_path(&short).unwrap();
    assert_eq!(image.end(), 0x40_1000, "only the bytes the file has");
    assert!(image.diagnostics().iter().any(|l| l.starts_with("RGN0034")));
    let long = write(&d, "region_0000000000500000_00001000_R.bin", &[1; 0x1800]);
    let image = Image::open_path(&long).unwrap();
    assert_eq!(image.end(), 0x50_1000, "bytes past the region are not its bytes");
    assert!(image.is_read_only(0x50_0000, 0x1000));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_region_in_a_dump_folder_takes_its_bitness_and_points_at_it() {
    let d = dir("folder");
    // Папка, которую дверь rdex открывает: v1, файл регионов называет этот
    // регион (файла главного модуля нет — строка, не отказ).
    std::fs::write(
        d.join(crate::MANIFEST_NAME),
        br#"{"schema_version":1,"process":{"name":"x.exe","bitness":64},"main":{"file":"x.exe"},
            "loose_regions_manifest":"regions_manifest.json"}"#,
    )
    .unwrap();
    std::fs::write(
        d.join("regions_manifest.json"),
        br#"{"schema_version":1,"bitness":64,"regions":[{"base":"0x400000","size":4096,
            "protection":"RX","file":"region_0000000000400000_00001000_RX.bin",
            "non_resident_bytes":0,"hints":[]}]}"#,
    )
    .unwrap();
    let path = write(&d, "region_0000000000400000_00001000_RX.bin", &code32());
    let image = Image::open_path(&path).unwrap();
    assert_eq!((image.bits(), image.region().unwrap().bits_from), (64, BitsFrom::Manifest));
    assert_eq!(image.region().unwrap().dump_folder.as_deref(), Some(d.as_path()));
    assert!(image.diagnostics().iter().any(|l| l.starts_with("RGN0036")));
    let _ = std::fs::remove_dir_all(&d);
}

/// Разрядность написана в манифесте, даже если папку открыть нельзя: здесь в
/// ней нет ни одного байта процесса.
#[test]
fn a_region_in_a_refused_dump_folder_keeps_the_manifests_bitness() {
    let d = dir("refused");
    std::fs::write(
        d.join(crate::MANIFEST_NAME),
        br#"{"schema_version":1,"process":{"name":"x.exe","bitness":64},"main":{"file":"x.exe"}}"#,
    )
    .unwrap();
    let path = write(&d, "region_0000000000400000_00001000_RX.bin", &code32());
    assert!(Image::open_path(&d).is_err(), "the folder is refused");
    let image = Image::open_path(&path).unwrap();
    assert_eq!((image.bits(), image.region().unwrap().bits_from), (64, BitsFrom::Manifest));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn pe_and_minidump_files_are_not_raw_regions() {
    let d = dir("notraw");
    let pe = write(&d, "a.exe", b"MZ\x90\0rest");
    let mdmp = write(&d, "a.dmp", b"MDMP....");
    assert_eq!(raw_region(&pe), RawRegion::NotRaw);
    assert_eq!(raw_region(&mdmp), RawRegion::NotRaw);
    // Не `.bin` без ответа — не повод спрашивать базу; с ответом — регион.
    let text = write(&d, "notes.txt", b"hello");
    assert_eq!(raw_region(&text), RawRegion::NotRaw);
    assert_eq!(raw_region(&d.join("missing.bin")), RawRegion::NotRaw);
    remember_region(&text, RegionParams { base: 0x1000, bits: 32, code: false });
    assert!(matches!(raw_region(&text), RawRegion::Region(_)));
    forget_region(&text);
    // `MZ` в начале региона с именем — PE в раскладке памяти, всё равно регион.
    let named = write(&d, "region_0000000000400000_00000008_R.bin", b"MZ\x90\0rest");
    assert!(matches!(raw_region(&named), RawRegion::Region(_)));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn protections_of_the_dumper_map_to_permissions() {
    use rdex::facts::Permission;
    let bits = |s: &str| name::protection(s).map(|p| p.bits());
    let rw = Permission::READ | Permission::WRITE;
    assert_eq!(bits("R"), Some(Permission::READ.bits()));
    assert_eq!(bits("RW"), Some(rw.bits()));
    assert_eq!(bits("rx"), Some((Permission::READ | Permission::EXEC).bits()));
    assert_eq!(bits("RWX"), Some((rw | Permission::EXEC).bits()));
    assert_eq!(bits("WC"), Some(rw.bits()), "write-copy reads and writes");
    assert_eq!(bits("WCX"), Some((rw | Permission::EXEC).bits()));
    assert_eq!(bits("NA"), Some(Permission::NONE.bits()));
    assert_eq!(bits(""), None);
    assert_eq!(bits("RQ"), None);
}
