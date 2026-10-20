//! Байты папки — куски её файлов, отображённые rdex (`PieceMemory`):
//! открытие читает манифесты и страницы заголовков модулей, не регионы;
//! кусок одалживается целиком, сканы видят регион одним отрезком.

use super::*;

/// Размер страницы окна прежней памяти папки — ровно граница, через
/// которую чтение раньше было копией.
const WINDOW: u64 = 256 << 10;

fn big_region_folder(name: &str, len: u64) -> (PathBuf, u64) {
    let dir = v1(name);
    let base = 0x0100_0000;
    let mut bytes = vec![0u8; len as usize];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let file = region_name(base, len, "RW");
    write(&dir, &file, &bytes);
    let mut regions = v1_regions();
    regions["regions"].as_array_mut().unwrap().push(json!({
        "base": format!("{base:#x}"), "size": len, "protection": "RW",
        "category": "DataMemoryWritable", "file": file, "non_resident_bytes": 0, "hints": []
    }));
    write_json(&dir, "regions_manifest.json", &regions);
    (dir, base)
}

#[test]
fn opening_reads_no_region() {
    let len = 16 * WINDOW;
    let (dir, base) = big_region_folder("lazy", len);
    let image = open(&dir).unwrap();
    let at_open = image.snapshot_bytes_read().unwrap();
    assert!(at_open < len / 4, "open read {at_open} bytes of a {len}-byte region and modules");
    assert_eq!(
        image.bytes_at(base + 5 * WINDOW + 3, 1).as_deref(),
        Some(&[((5 * WINDOW + 3) % 251) as u8][..])
    );
}

#[test]
fn a_region_is_lent_whole_and_a_scan_sees_one_stretch() {
    let len = 3 * WINDOW;
    let (dir, base) = big_region_folder("across", len);
    let image = open(&dir).unwrap();
    let at = base + WINDOW - 2;
    let want: Vec<u8> = (WINDOW - 2..WINDOW + 2).map(|i| (i % 251) as u8).collect();
    assert_eq!(image.bytes_at(at, 4).as_deref(), Some(&want[..]));
    assert!(image.can_lend(at, 4) && image.bytes_lent(at, 4).is_some(), "one mapped piece");
    assert_eq!(image.readable_len(base + 10, u64::MAX), len - 10);
    let stretches = image.stretches(base, len);
    assert_eq!(stretches.len(), 1, "one region is one stretch");
    assert_eq!((stretches[0].addr, stretches[0].bytes.len() as u64), (base, len));
    assert_eq!(image.bytes_from(base + 1, usize::MAX).map(<[u8]>::len), Some(len as usize - 1));
}

#[test]
fn bytes_end_at_the_last_piece() {
    let dir = v1("end");
    let image = open(&dir).unwrap();
    assert_eq!(image.end(), DLL + u64::from(pe_fixture::SIZE_OF_IMAGE));
    assert_eq!(image.bytes_at(RX + 0xFFF, 2), None);
    assert!(image.bytes_at(RX + 0xFFF, 1).is_some());
}
