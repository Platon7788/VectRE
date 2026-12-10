use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use super::rows::{Section, Value};
use super::{Refusal, of_bytes, of_file};
use crate::Image;

fn corpus(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name)
}

fn opened(name: &str) -> (Image, Vec<u8>) {
    let file = std::fs::read(corpus(name)).unwrap();
    (Image::open(&file).unwrap(), file)
}

#[test]
fn an_msvc_exe_has_every_section_and_its_own_hashes() {
    let (image, file) = opened("lua-x64-O2.exe");
    let t = of_file(&image, &corpus("lua-x64-O2.exe")).unwrap();
    let sha: [u8; 32] = Sha256::digest(&file).into();
    assert_eq!(t.hashes.sha256, sha);
    assert_eq!(t.hashes.file_len, file.len() as u64);
    assert!(matches!(t.hashes.imphash, Ok(Some(_))), "{:?}", t.hashes.imphash);
    assert_eq!(t.hashes.authentihash_sha256.as_ref().map(Vec::len), Ok(32));
    assert_eq!(t.header.bits, 64);
    let rich = t.rich.as_ref().expect("an MSVC build carries a Rich header");
    assert!(rich.checksum_ok);
    assert!(rich.entries.iter().any(|e| e.kind == "linker"));
    let rows = t.rows();
    for s in Section::ALL {
        assert!(rows.iter().any(|r| r.section == s), "no {} rows", s.name());
    }
    let sha_row = rows.iter().find(|r| r.key == "identity.sha256").unwrap();
    assert_eq!(sha_row.value.display().len(), 64);
    assert!(rows.iter().all(|r| !matches!(r.value, Value::Refused(_))), "{rows:#?}");
}

#[test]
fn another_file_at_the_path_is_refused_by_name() {
    let (image, _) = opened("lua-x64-O2.exe");
    let other = std::fs::read(corpus("lua-x86-Od.exe")).unwrap();
    let err = of_bytes(&image, &other).unwrap_err();
    assert!(matches!(err, Refusal::Changed(ref what) if what.starts_with("machine")), "{err}");
}

#[test]
fn a_missing_file_is_a_read_refusal() {
    let (image, _) = opened("lua-x64-O2.exe");
    let err = of_file(&image, &corpus("no-such-file.exe")).unwrap_err();
    assert!(matches!(err, Refusal::Read(_)), "{err}");
}

/// Секция с именем из управляющих байтов и правами W+X: находка есть, а
/// имя дошло до строки только безопасными символами, с пометкой `~`.
#[test]
fn a_hostile_section_name_reaches_the_rows_filtered() {
    let mut file = std::fs::read(corpus("lua-x64-O2.exe")).unwrap();
    let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let optional = u16::from_le_bytes(file[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let first = pe + 24 + optional;
    file[first..first + 8].copy_from_slice(b"\x1b[2J\xe2\x80\xae\n");
    let flags = &mut file[first + 36..first + 40];
    let wx = u32::from_le_bytes((&*flags).try_into().unwrap()) | 0xA000_0000;
    flags.copy_from_slice(&wx.to_le_bytes());
    let image = Image::open(&file).unwrap();
    let t = of_bytes(&image, &file).unwrap();
    let wx_row = t
        .rows()
        .into_iter()
        .filter(|r| r.section == Section::Findings)
        .map(|r| r.value.display())
        .find(|v| v.starts_with("PE0021"))
        .expect("the W+X section is a finding");
    assert!(wx_row.ends_with('~'), "{wx_row}");
    assert!(wx_row.chars().all(|c| c == ' ' || c.is_ascii_graphic()), "{wx_row:?}");
}

#[test]
fn the_time_stamp_reads_as_a_utc_date() {
    let (image, file) = opened("lua-x64-O2.exe");
    let mut t = of_bytes(&image, &file).unwrap();
    t.header.time_date_stamp = 1_600_000_000;
    let row = t.rows().into_iter().find(|r| r.key == "identity.time_date_stamp").unwrap();
    assert_eq!(row.value.display(), "0x5f5e1000 (2020-09-13 12:26:40 UTC)");
    t.header.time_date_stamp = 0;
    let row = t.rows().into_iter().find(|r| r.key == "identity.time_date_stamp").unwrap();
    assert_eq!(row.value.display(), "0 (unset)");
}
